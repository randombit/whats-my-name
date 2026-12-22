//! Civil-time arithmetic and X.509 Time encoding, without a date library.

use crate::der::{self, tlv};

pub const DAY: i64 = 86_400;

/// Days since 1970-01-01 for a proleptic Gregorian date.
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = i64::from((m + 9) % 12);
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

fn num(s: &str, what: &str) -> Result<u32, String> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid {what} {s:?}"));
    }
    s.parse().map_err(|_| format!("invalid {what} {s:?}"))
}

fn date(s: &str) -> Result<i64, String> {
    let parts: Vec<&str> = s.split('-').collect();
    let [y, m, d] = parts[..] else {
        return Err(format!("expected YYYY-MM-DD, got {s:?}"));
    };
    let (y, m, d) = (num(y, "year")?, num(m, "month")?, num(d, "day")?);
    if !(1..=12).contains(&m) || d == 0 || d > 31 {
        return Err(format!("invalid date {s:?}"));
    }
    let days = days_from_civil(i64::from(y), m, d);
    if civil_from_days(days) != (i64::from(y), m, d) {
        return Err(format!("invalid date {s:?}"));
    }
    Ok(days * DAY)
}

/// `YYYY-MM-DD` at midnight UTC, as seconds since the epoch.
pub fn parse_date(s: &str) -> Result<i64, String> {
    date(s.trim())
}

/// `YYYY-MM-DD` or `YYYY-MM-DDTHH:MM:SS` with an optional `Z` or `±HH:MM`
/// offset (UTC when absent), as seconds since the epoch.
pub fn parse_datetime(s: &str) -> Result<i64, String> {
    let s = s.trim();
    let Some((d, t)) = s.split_once(['T', ' ']) else {
        return date(s);
    };
    let base = date(d)?;
    let (clock, offset) = if let Some(c) = t.strip_suffix('Z') {
        (c, 0)
    } else if let Some(i) = t.rfind(['+', '-']) {
        let (c, off) = t.split_at(i);
        let sign = if off.starts_with('-') { -1 } else { 1 };
        let (oh, om) = off[1..].split_once(':').ok_or(format!("invalid UTC offset in {s:?}"))?;
        (c, sign * (i64::from(num(oh, "offset")?) * 3600 + i64::from(num(om, "offset")?) * 60))
    } else {
        (t, 0)
    };
    let hms: Vec<&str> = clock.split(':').collect();
    let [h, m, sec] = hms[..] else {
        return Err(format!("expected HH:MM:SS in {s:?}"));
    };
    let (h, m, sec) = (num(h, "hour")?, num(m, "minute")?, num(sec, "second")?);
    if h > 23 || m > 59 || sec > 60 {
        return Err(format!("invalid time of day in {s:?}"));
    }
    Ok(base + i64::from(h) * 3600 + i64::from(m) * 60 + i64::from(sec) - offset)
}

/// RFC 5280 4.1.2.5: UTCTime through 2049, GeneralizedTime from 2050.
pub fn encode(secs: i64) -> Vec<u8> {
    let (y, mo, d) = civil_from_days(secs.div_euclid(DAY));
    let r = secs.rem_euclid(DAY);
    let (h, mi, s) = (r / 3600, r / 60 % 60, r % 60);
    if (1950..2050).contains(&y) {
        let text = format!("{:02}{mo:02}{d:02}{h:02}{mi:02}{s:02}Z", y % 100);
        tlv(der::UTC_TIME, text.as_bytes())
    } else {
        let text = format!("{y:04}{mo:02}{d:02}{h:02}{mi:02}{s:02}Z");
        tlv(der::GENERALIZED_TIME, text.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        for z in [-800_000, -1, 0, 1, 11_016, 20_454, 29_219, 2_932_896] {
            let (y, m, d) = civil_from_days(z);
            assert_eq!(days_from_civil(y, m, d), z);
        }
    }

    #[test]
    fn encoding() {
        let t = parse_date("2026-01-01").unwrap();
        assert_eq!(encode(t), tlv(der::UTC_TIME, b"260101000000Z"));
        assert_eq!(encode(t + 3650 * DAY), tlv(der::UTC_TIME, b"351230000000Z"));
        assert_eq!(
            encode(parse_date("2050-01-01").unwrap()),
            tlv(der::GENERALIZED_TIME, b"20500101000000Z")
        );
        assert_eq!(
            encode(parse_datetime("2049-12-31T23:59:59+01:00").unwrap()),
            tlv(der::UTC_TIME, b"491231225959Z")
        );
        assert!(parse_date("2026-02-30").is_err());
        assert!(parse_date("2026-1-1x").is_err());
    }
}
