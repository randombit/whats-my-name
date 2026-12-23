//! Minimal DER writer.
//!
//! Every byte chaingen emits is produced here or by the der-ascii evaluator
//! (`ascii.rs`). Nothing is sorted, deduplicated, canonicalized, or
//! validated on the way out: if the DSL says it, it is encoded as written.

use num_bigint::BigUint;

pub const BOOLEAN: u8 = 0x01;
pub const INTEGER: u8 = 0x02;
pub const BIT_STRING: u8 = 0x03;
pub const OCTET_STRING: u8 = 0x04;
pub const NULL: u8 = 0x05;
pub const OBJECT_IDENTIFIER: u8 = 0x06;
pub const UTC_TIME: u8 = 0x17;
pub const GENERALIZED_TIME: u8 = 0x18;
pub const SEQUENCE: u8 = 0x30;
pub const SET: u8 = 0x31;

/// Minimal definite-length encoding of `len`.
pub fn length(len: usize) -> Vec<u8> {
    if len < 0x80 {
        return vec![len as u8];
    }
    let bytes = len.to_be_bytes();
    let skip = bytes.iter().take_while(|&&b| b == 0).count();
    let mut out = vec![0x80 | (bytes.len() - skip) as u8];
    out.extend_from_slice(&bytes[skip..]);
    out
}

/// A complete TLV with a single-byte tag.
pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 6);
    out.push(tag);
    out.extend(length(content.len()));
    out.extend_from_slice(content);
    out
}

/// A SEQUENCE whose contents are the concatenation of `parts`.
pub fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(SEQUENCE, &parts.concat())
}

pub fn octet_string(content: &[u8]) -> Vec<u8> {
    tlv(OCTET_STRING, content)
}

/// BIT STRING with zero unused bits.
pub fn bit_string(data: &[u8]) -> Vec<u8> {
    let mut content = Vec::with_capacity(data.len() + 1);
    content.push(0);
    content.extend_from_slice(data);
    tlv(BIT_STRING, &content)
}

/// Append `value` as base-128 with continuation bits (OID subidentifier).
pub fn base128(out: &mut Vec<u8>, value: u64) {
    let mut groups = 1;
    let mut v = value >> 7;
    while v != 0 {
        groups += 1;
        v >>= 7;
    }
    for i in (0..groups).rev() {
        let mut b = ((value >> (7 * i)) & 0x7f) as u8;
        if i != 0 {
            b |= 0x80;
        }
        out.push(b);
    }
}

/// OBJECT IDENTIFIER contents for a dotted string, or None if it is not a
/// well-formed OID (at least two arcs, first arc 0-2, second arc < 40 under
/// arcs 0 and 1). Arcs may be any size, such as the 128-bit UUID arcs under
/// 2.25 (ITU-T X.667).
pub fn oid_content(dotted: &str) -> Option<Vec<u8>> {
    let mut arcs = Vec::new();
    for part in dotted.split('.') {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        arcs.push(part.parse::<BigUint>().ok()?);
    }
    let small = |v: &BigUint, limit: u32| *v < BigUint::from(limit);
    if arcs.len() < 2 || !small(&arcs[0], 3) || (small(&arcs[0], 2) && !small(&arcs[1], 40)) {
        return None;
    }
    let mut out = Vec::new();
    base128_big(&mut out, &(&arcs[0] * 40u32 + &arcs[1]));
    for arc in &arcs[2..] {
        base128_big(&mut out, arc);
    }
    Some(out)
}

fn base128_big(out: &mut Vec<u8>, value: &BigUint) {
    let digits = value.to_radix_le(128);
    for (i, d) in digits.iter().enumerate().rev() {
        out.push(if i == 0 { *d } else { d | 0x80 });
    }
}

/// OBJECT IDENTIFIER TLV for a known-good dotted constant.
pub fn oid(dotted: &str) -> Vec<u8> {
    tlv(
        OBJECT_IDENTIFIER,
        &oid_content(dotted).unwrap_or_else(|| panic!("bad OID constant {dotted}")),
    )
}

/// Minimal INTEGER contents for a non-negative big-endian magnitude.
pub fn uint_content(be: &[u8]) -> Vec<u8> {
    let skip = be.iter().take_while(|&&b| b == 0).count();
    let trimmed = &be[skip..];
    if trimmed.is_empty() {
        return vec![0];
    }
    let mut out = Vec::with_capacity(trimmed.len() + 1);
    if trimmed[0] & 0x80 != 0 {
        out.push(0);
    }
    out.extend_from_slice(trimmed);
    out
}

/// Minimal two's-complement INTEGER contents for a signed value.
pub fn int_content(value: i64) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let mut start = 0;
    while start < 7 {
        let (b, next) = (bytes[start], bytes[start + 1]);
        if (b == 0x00 && next & 0x80 == 0) || (b == 0xff && next & 0x80 != 0) {
            start += 1;
        } else {
            break;
        }
    }
    bytes[start..].to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths() {
        assert_eq!(length(0), [0]);
        assert_eq!(length(127), [127]);
        assert_eq!(length(128), [0x81, 0x80]);
        assert_eq!(length(256), [0x82, 1, 0]);
    }

    #[test]
    fn oids() {
        assert_eq!(oid("2.5.29.30"), [0x06, 0x03, 0x55, 0x1d, 0x1e]);
        assert_eq!(
            oid("1.2.840.113549.1.9.1"),
            [0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01]
        );
        assert_eq!(oid_content("2.999").unwrap(), [0x88, 0x37]);
        assert_eq!(oid_content("1.2.0").unwrap(), [0x2a, 0x00]);
        // A 35-bit arc and a 128-bit UUID arc (values from Python).
        assert_eq!(oid_content("1.2.36.20151795998.3.1.1.1").unwrap(), b"\x2a\x24\xcb\x89\x90\x82\x1e\x03\x01\x01\x01");
        assert_eq!(
            oid_content("2.25.329800735698586629295641978511506172918").unwrap(),
            b"\x69\x83\xf0\x9d\xa7\xeb\xcf\xde\xe0\xc7\xa1\xa7\xb2\xc0\x94\x8c\xc8\xf9\xd7\x76"
        );
        assert!(oid_content("1.40").is_none());
        assert!(oid_content("3.1").is_none());
        assert!(oid_content("1").is_none());
        assert!(oid_content("1..2").is_none());
    }

    #[test]
    fn integers() {
        assert_eq!(int_content(0), [0]);
        assert_eq!(int_content(127), [0x7f]);
        assert_eq!(int_content(128), [0x00, 0x80]);
        assert_eq!(int_content(-1), [0xff]);
        assert_eq!(int_content(-129), [0xff, 0x7f]);
        assert_eq!(uint_content(&[0, 0, 0x80]), [0, 0x80]);
        assert_eq!(uint_content(&[0, 0]), [0]);
    }
}
