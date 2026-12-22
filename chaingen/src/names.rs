//! Distinguished-name attributes, string types, the DN shorthand, and IP
//! literals.

use crate::der::{self, tlv};
use std::net::IpAddr;

pub const UTF8_STRING: u8 = 0x0c;
pub const NUMERIC_STRING: u8 = 0x12;
pub const PRINTABLE_STRING: u8 = 0x13;
pub const T61_STRING: u8 = 0x14;
pub const IA5_STRING: u8 = 0x16;
pub const VISIBLE_STRING: u8 = 0x1a;
pub const UNIVERSAL_STRING: u8 = 0x1c;
pub const BMP_STRING: u8 = 0x1e;

/// Attribute-type keywords. Lookup is case-insensitive and treats `_` as `-`;
/// any dotted OID is accepted too.
const ATTRS: &[(&[&str], &str)] = &[
    (&["c", "country"], "2.5.4.6"),
    (&["st", "state"], "2.5.4.8"),
    (&["l", "locality"], "2.5.4.7"),
    (&["street"], "2.5.4.9"),
    (&["o", "org", "organization"], "2.5.4.10"),
    (&["ou", "organizational-unit"], "2.5.4.11"),
    (&["cn", "common-name"], "2.5.4.3"),
    (&["sn", "surname"], "2.5.4.4"),
    (&["serial", "serial-number"], "2.5.4.5"),
    (&["title"], "2.5.4.12"),
    (&["postal-code"], "2.5.4.17"),
    (&["gn", "given-name"], "2.5.4.42"),
    (&["dn-qualifier"], "2.5.4.46"),
    (&["pseudonym"], "2.5.4.65"),
    (&["email", "email-address"], "1.2.840.113549.1.9.1"),
    (&["dc", "domain-component"], "0.9.2342.19200300.100.1.25"),
    (&["uid", "user-id"], "0.9.2342.19200300.100.1.1"),
];

/// String-type keywords usable for attribute and otherName values.
pub const STRING_TYPES: &[(&str, u8)] = &[
    ("utf8", UTF8_STRING),
    ("printable", PRINTABLE_STRING),
    ("ia5", IA5_STRING),
    ("bmp", BMP_STRING),
    ("universal", UNIVERSAL_STRING),
    ("t61", T61_STRING),
    ("teletex", T61_STRING),
    ("numeric", NUMERIC_STRING),
    ("visible", VISIBLE_STRING),
];

fn normalize(word: &str) -> String {
    word.to_ascii_lowercase().replace('_', "-")
}

/// OID contents for an attribute keyword or dotted OID.
pub fn attr_oid(word: &str) -> Option<Vec<u8>> {
    let w = normalize(word);
    for (names, oid) in ATTRS {
        if names.contains(&w.as_str()) {
            return der::oid_content(oid);
        }
    }
    der::oid_content(word)
}

pub fn string_type(word: &str) -> Option<u8> {
    STRING_TYPES.iter().find(|(n, _)| *n == word).map(|&(_, t)| t)
}

/// The string type used when an attribute value doesn't name one. These are
/// the X.520/RFC 5280 conventions (and what pyca/cryptography picks, which
/// keeps the converted corpus byte-identical).
pub fn default_string_type(oid: &[u8]) -> u8 {
    let printable = ["2.5.4.6", "1.3.6.1.4.1.311.60.2.1.3", "2.5.4.5", "2.5.4.46"];
    let ia5 = ["1.2.840.113549.1.9.1", "0.9.2342.19200300.100.1.25"];
    let is = |list: &[&str]| list.iter().any(|o| der::oid_content(o).as_deref() == Some(oid));
    if is(&printable) {
        PRINTABLE_STRING
    } else if is(&ia5) {
        IA5_STRING
    } else {
        UTF8_STRING
    }
}

/// Encode a string value as a TLV of the given string type. BMPString and
/// UniversalString transcode from UTF-8 to UTF-16BE / UTF-32BE; every other
/// type takes the bytes exactly as written, with no character-set checks.
pub fn encode_string(tag: u8, value: &[u8]) -> Result<Vec<u8>, String> {
    let content = match tag {
        BMP_STRING | UNIVERSAL_STRING => {
            let s = std::str::from_utf8(value)
                .map_err(|_| "BMPString/UniversalString values must be valid UTF-8 (use der { ... } for raw bytes)")?;
            if tag == BMP_STRING {
                s.encode_utf16().flat_map(u16::to_be_bytes).collect()
            } else {
                s.chars().flat_map(|c| (c as u32).to_be_bytes()).collect()
            }
        }
        _ => value.to_vec(),
    };
    Ok(tlv(tag, &content))
}

/// One AttributeTypeAndValue TLV.
pub fn ava(oid: &[u8], value_tlv: &[u8]) -> Vec<u8> {
    der::seq(&[&tlv(der::OBJECT_IDENTIFIER, oid), value_tlv])
}

#[derive(Clone, Copy)]
struct Ch {
    b: u8,
    escaped: bool,
}

fn split(items: &[Ch], delim: u8) -> Vec<&[Ch]> {
    items.split(|c| c.b == delim && !c.escaped).collect()
}

fn trim(mut items: &[Ch]) -> &[Ch] {
    let ws = |c: &Ch| !c.escaped && c.b.is_ascii_whitespace();
    while items.first().is_some_and(ws) {
        items = &items[1..];
    }
    while items.last().is_some_and(ws) {
        items = &items[..items.len() - 1];
    }
    items
}

/// The DN shorthand: `"C=US,O=Example,CN=Alice"`.
///
/// RDNs are separated by `,` and encoded in the order written (the first
/// one written is the first in the SEQUENCE). `+` joins AVAs into a
/// multi-valued RDN, again in written order. Whitespace around types and
/// values is ignored; `\` escapes the next byte (so `\,` `\+` `\=` `\\` and
/// `\ ` for a significant edge space). Each value gets its attribute's
/// default string type; use the `{ ... }` form for anything more exotic.
/// An empty (or all-whitespace) string is the empty Name.
pub fn parse_dn_string(s: &[u8]) -> Result<Vec<u8>, String> {
    let mut items = Vec::with_capacity(s.len());
    let mut iter = s.iter();
    while let Some(&b) = iter.next() {
        if b == b'\\' {
            let &next = iter.next().ok_or("dangling backslash at end of DN string")?;
            items.push(Ch { b: next, escaped: true });
        } else {
            items.push(Ch { b, escaped: false });
        }
    }
    let items = trim(&items);
    let mut rdns = Vec::new();
    if !items.is_empty() {
        for rdn in split(items, b',') {
            let mut avas = Vec::new();
            for part in split(rdn, b'+') {
                let eq = part
                    .iter()
                    .position(|c| c.b == b'=' && !c.escaped)
                    .ok_or_else(|| format!("DN component lacks '=': {:?}", text(part)))?;
                let key = text(trim(&part[..eq]));
                let oid = attr_oid(&key).ok_or_else(|| format!("unknown attribute type {key:?}"))?;
                let value: Vec<u8> = trim(&part[eq + 1..]).iter().map(|c| c.b).collect();
                avas.push(ava(&oid, &encode_string(default_string_type(&oid), &value)?));
            }
            rdns.push(tlv(der::SET, &avas.concat()));
        }
    }
    Ok(tlv(der::SEQUENCE, &rdns.concat()))
}

fn text(items: &[Ch]) -> String {
    String::from_utf8_lossy(&items.iter().map(|c| c.b).collect::<Vec<_>>()).into_owned()
}

fn octets(a: IpAddr) -> Vec<u8> {
    match a {
        IpAddr::V4(v) => v.octets().to_vec(),
        IpAddr::V6(v) => v.octets().to_vec(),
    }
}

/// iPAddress contents for `ADDR`, `ADDR/PREFIXLEN`, or `ADDR/MASK`.
///
/// Nothing is normalized: host bits after the prefix are kept, and a MASK
/// may be any address of the same family (non-contiguous included).
pub fn parse_ip(text: &str) -> Result<Vec<u8>, String> {
    let addr = |s: &str| s.parse::<IpAddr>().map_err(|_| format!("invalid IP address {s:?}"));
    let Some((a, m)) = text.split_once('/') else {
        return Ok(octets(addr(text)?));
    };
    let a = addr(a)?;
    let mut out = octets(a);
    if !m.is_empty() && m.bytes().all(|b| b.is_ascii_digit()) {
        let bits = out.len() * 8;
        let n: usize = m.parse().map_err(|_| format!("invalid prefix length {m:?}"))?;
        if n > bits {
            return Err(format!("prefix length {n} exceeds {bits} bits"));
        }
        out.extend((0..out.len()).map(|i| {
            let ones = n.saturating_sub(i * 8).min(8);
            (0xff00u16 >> ones) as u8
        }));
    } else {
        let mask = addr(m)?;
        if mask.is_ipv4() != a.is_ipv4() {
            return Err(format!("address and mask families differ in {text:?} (use a hex literal for that)"));
        }
        out.extend(octets(mask));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn dn_shorthand() {
        assert_eq!(hex(&parse_dn_string(b"").unwrap()), "3000");
        assert_eq!(hex(&parse_dn_string(b"  ").unwrap()), "3000");
        // C defaults to PrintableString, CN to UTF8String; written order kept.
        assert_eq!(
            hex(&parse_dn_string(b"C=US, CN=a").unwrap()),
            "3019310b3009060355040613025553310a300806035504030c0161"
        );
        // '+' builds a multi-valued RDN in written order (no DER SET sorting).
        let multi = parse_dn_string(b"OU=b+O=a").unwrap();
        assert_eq!(hex(&multi), "301631143008060355040b0c01623008060355040a0c0161");
        // Escapes keep separators and significant edge spaces.
        let esc = parse_dn_string(br"CN=\ a\,b\+c\  ").unwrap();
        assert!(hex(&esc).ends_with(&hex(b" a,b+c ")));
        assert!(parse_dn_string(b"CN").is_err());
        assert!(parse_dn_string(b"XX=1").is_err());
        assert!(parse_dn_string(b"CN=a\\").is_err());
    }

    #[test]
    fn strings() {
        assert_eq!(encode_string(BMP_STRING, b"A").unwrap(), [0x1e, 2, 0, b'A']);
        assert_eq!(encode_string(UNIVERSAL_STRING, b"A").unwrap(), [0x1c, 4, 0, 0, 0, b'A']);
        assert_eq!(encode_string(PRINTABLE_STRING, b"a_b").unwrap(), [0x13, 3, b'a', b'_', b'b']);
    }

    #[test]
    fn ips() {
        assert_eq!(hex(&parse_ip("192.0.2.1").unwrap()), "c0000201");
        assert_eq!(hex(&parse_ip("192.168.1.1/24").unwrap()), "c0a80101ffffff00");
        assert_eq!(hex(&parse_ip("192.0.2.0/255.0.255.0").unwrap()), "c0000200ff00ff00");
        assert_eq!(hex(&parse_ip("0.0.0.0/0").unwrap()), "0000000000000000");
        assert_eq!(hex(&parse_ip("10.0.0.0/9").unwrap()), "0a000000ff800000");
        assert_eq!(
            hex(&parse_ip("2001:db8::/32").unwrap()),
            "20010db8000000000000000000000000ffffffff000000000000000000000000"
        );
        assert!(parse_ip("10.0.0.0/33").is_err());
        assert!(parse_ip("10.0.0.0/ffff::").is_err());
        assert!(parse_ip("example.com").is_err());
    }
}
