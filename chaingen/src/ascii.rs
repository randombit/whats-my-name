//! der-ascii evaluator.
//!
//! A port of `ascii2der` (github.com/google/der-ascii v0.7.0) that runs
//! over the shared token stream, so raw DER can be written inline in the DSL
//! as `der { ... }` instead of shelling out. Semantics, including the odd
//! corners (length modifiers, long-form tags, `adjust-length`, `indefinite`),
//! follow the Go implementation; `tests/ascii2der.rs` checks the two agree
//! (and `cargo run --example ascii2der` is a drop-in for ad hoc comparison).

use crate::lexer::{err, Cursor, Error, Pos, Result, Tok};

/// Evaluate tokens up to and including the `}` that closes a block whose
/// `{` was already consumed at `open`.
pub fn eval_block(c: &mut Cursor, open: Pos) -> Result<Vec<u8>> {
    eval(c, Some(open))
}

enum LenMod {
    Indefinite,
    LongForm(usize),
}

fn eval(c: &mut Cursor, open: Option<Pos>) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut len_mod: Option<(LenMod, Pos)> = None;
    let mut adjust: Option<(i64, Pos)> = None;

    let no_pending = |len_mod: &Option<(LenMod, Pos)>, adjust: &Option<(i64, Pos)>| -> Result<()> {
        if let Some((m, p)) = len_mod {
            let what = match m {
                LenMod::Indefinite => "indefinite",
                LenMod::LongForm(_) => "long-form",
            };
            return err(*p, format!("{what} token must modify '{{'"));
        }
        if let Some((_, p)) = adjust {
            return err(*p, "adjust-length token must modify '{'");
        }
        Ok(())
    };

    loop {
        let t = c.next();
        let bytes = match t.tok {
            Tok::Str(b) | Tok::Wide(b) | Tok::Hex(b) | Tok::Bits(b) => b,
            Tok::Tag(s) => {
                let tag = decode_tag_string(&s).map_err(|m| Error { pos: t.pos, msg: m })?;
                append_tag(&tag).map_err(|m| Error { pos: t.pos, msg: m })?
            }
            Tok::Word(w) => match word(&w, t.pos)? {
                Atom::Bytes(b) => b,
                Atom::Indefinite | Atom::LongForm(_) if len_mod.is_some() => {
                    return err(t.pos, "found a second length modifier before '{'");
                }
                Atom::Indefinite => {
                    len_mod = Some((LenMod::Indefinite, t.pos));
                    continue;
                }
                Atom::LongForm(n) => {
                    len_mod = Some((LenMod::LongForm(n), t.pos));
                    continue;
                }
                Atom::Adjust(_) if adjust.is_some() => {
                    return err(t.pos, "duplicate adjust-length token");
                }
                Atom::Adjust(n) => {
                    adjust = Some((n, t.pos));
                    continue;
                }
            },
            Tok::LBrace => {
                let child = eval(c, Some(t.pos))?;
                match len_mod.take() {
                    Some((LenMod::Indefinite, _)) => {
                        out.push(0x80);
                        out.extend(child);
                        out.extend([0, 0]);
                    }
                    m => {
                        let mut length = child.len() as i64;
                        if let Some((a, _)) = adjust {
                            length += a;
                            if length < 0 {
                                return err(t.pos, "length adjustment underflowed");
                            }
                            if length > i64::from(i32::MAX) {
                                return err(t.pos, "length adjustment overflowed");
                            }
                        }
                        let (over, mpos) = match m {
                            Some((LenMod::LongForm(n), p)) => (n, p),
                            _ => (0, t.pos),
                        };
                        append_length(&mut out, length as usize, over)
                            .map_err(|msg| Error { pos: mpos, msg })?;
                        out.extend(child);
                    }
                }
                adjust = None;
                continue;
            }
            Tok::RBrace => {
                // As in ascii2der, a dangling modifier before '}' is ignored.
                if open.is_some() {
                    return Ok(out);
                }
                return err(t.pos, "unmatched '}'");
            }
            Tok::Eof => {
                no_pending(&len_mod, &adjust)?;
                if let Some(p) = open {
                    return err(p, "unmatched '{'");
                }
                return Ok(out);
            }
        };
        no_pending(&len_mod, &adjust)?;
        out.extend(bytes);
    }
}

enum Atom {
    Bytes(Vec<u8>),
    Indefinite,
    LongForm(usize),
    Adjust(i64),
}

fn is_integer(w: &str) -> bool {
    let d = w.strip_prefix('-').unwrap_or(w);
    !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit())
}

fn digit_groups(w: &str) -> bool {
    w.split('.').all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

fn is_oid(w: &str) -> bool {
    w.contains('.') && digit_groups(w)
}

fn is_relative_oid(w: &str) -> bool {
    w.len() > 1 && w.starts_with('.') && digit_groups(&w[1..])
}

fn word(w: &str, pos: Pos) -> Result<Atom> {
    if let Some(tag) = tag_by_name(w) {
        return Ok(Atom::Bytes(append_tag(&tag).map_err(|m| Error { pos, msg: m })?));
    }
    if is_integer(w) {
        let v: i64 = w.parse().map_err(|e| Error { pos, msg: format!("{w}: {e}") })?;
        return Ok(Atom::Bytes(crate::der::int_content(v)));
    }
    if is_oid(w) {
        let arcs = arcs_u32(w.split('.'), pos)?;
        if arcs[0] > 2 || (arcs[0] < 2 && arcs[1] > 39) {
            return err(pos, format!("invalid OID {w}"));
        }
        let first = arcs[0].wrapping_mul(40).wrapping_add(arcs[1]);
        if first < arcs[1] {
            return err(pos, format!("invalid OID {w}"));
        }
        let mut out = Vec::new();
        crate::der::base128(&mut out, u64::from(first));
        for &a in &arcs[2..] {
            crate::der::base128(&mut out, u64::from(a));
        }
        return Ok(Atom::Bytes(out));
    }
    if is_relative_oid(w) {
        let mut out = Vec::new();
        for a in arcs_u32(w[1..].split('.'), pos)? {
            crate::der::base128(&mut out, u64::from(a));
        }
        return Ok(Atom::Bytes(out));
    }
    match w {
        "TRUE" => return Ok(Atom::Bytes(vec![0xff])),
        "FALSE" => return Ok(Atom::Bytes(vec![0x00])),
        "indefinite" => return Ok(Atom::Indefinite),
        _ => {}
    }
    if let Some(n) = w.strip_prefix("adjust-length:") {
        let n: i64 = n.parse().map_err(|e| Error { pos, msg: format!("{w}: {e}") })?;
        return Ok(Atom::Adjust(n));
    }
    if w.starts_with("long-form:") {
        return Ok(Atom::LongForm(long_form(w).map_err(|m| Error { pos, msg: m })?));
    }
    err(pos, format!("unrecognized der-ascii symbol `{w}`"))
}

fn arcs_u32<'a>(parts: impl Iterator<Item = &'a str>, pos: Pos) -> Result<Vec<u32>> {
    parts
        .map(|p| p.parse::<u32>().map_err(|e| Error { pos, msg: format!("OID arc {p}: {e}") }))
        .collect()
}

fn long_form(w: &str) -> std::result::Result<usize, String> {
    let n: i64 = w["long-form:".len()..].parse().map_err(|e| format!("{w}: {e}"))?;
    if n <= 0 {
        return Err("invalid long-form override".into());
    }
    Ok(n as usize)
}

struct Tag {
    class: u8,
    number: u32,
    constructed: bool,
    long_form: usize,
}

const UNIVERSAL_TAGS: &[(u32, &str, bool)] = &[
    (1, "BOOLEAN", false),
    (2, "INTEGER", false),
    (3, "BIT_STRING", false),
    (4, "OCTET_STRING", false),
    (5, "NULL", false),
    (6, "OBJECT_IDENTIFIER", false),
    (7, "OBJECT_DESCRIPTOR", false),
    (8, "EXTERNAL", false),
    (9, "REAL", false),
    (10, "ENUMERATED", false),
    (11, "EMBEDDED_PDV", false),
    (12, "UTF8String", false),
    (13, "RELATIVE_OID", false),
    (14, "TIME", false),
    (16, "SEQUENCE", true),
    (17, "SET", true),
    (18, "NumericString", false),
    (19, "PrintableString", false),
    (20, "T61String", false),
    (21, "VideotexString", false),
    (22, "IA5String", false),
    (23, "UTCTime", false),
    (24, "GeneralizedTime", false),
    (25, "GraphicString", false),
    (26, "VisibleString", false),
    (27, "GeneralString", false),
    (28, "UniversalString", false),
    (30, "BMPString", false),
    (31, "DATE", false),
    (32, "TIME-OF-DAY", false),
    (33, "DATE-TIME", false),
    (34, "DURATION", false),
    (35, "OID-IRI", false),
    (36, "RELATIVE-OID-IRI", false),
];

fn tag_by_name(name: &str) -> Option<Tag> {
    UNIVERSAL_TAGS.iter().find(|t| t.1 == name).map(|&(number, _, constructed)| Tag {
        class: 0,
        number,
        constructed,
        long_form: 0,
    })
}

fn decode_tag_string(s: &str) -> std::result::Result<Tag, String> {
    let parts: Vec<&str> = s.split(' ').collect();
    let mut i = 0;
    let mut lf = 0;
    if parts[0].starts_with("long-form:") {
        lf = long_form(parts[0])?;
        i += 1;
    }
    if i >= parts.len() {
        return Err("expected tag component".into());
    }
    let mut tag = if let Some(t) = tag_by_name(parts[i]) {
        i += 1;
        t
    } else {
        let mut t = Tag { class: 0x80, number: 0, constructed: true, long_form: 0 };
        match parts[i] {
            "APPLICATION" => {
                t.class = 0x40;
                i += 1;
            }
            "PRIVATE" => {
                t.class = 0xc0;
                i += 1;
            }
            "UNIVERSAL" => {
                t.class = 0x00;
                i += 1;
            }
            _ => {}
        }
        let Some(num) = parts.get(i) else {
            return Err("expected tag number".into());
        };
        if num.is_empty() || !num.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("invalid tag number {num:?}"));
        }
        t.number = num.parse().map_err(|e| format!("tag number {num}: {e}"))?;
        i += 1;
        t
    };
    tag.long_form = lf;
    if let Some(&p) = parts.get(i) {
        match p {
            "CONSTRUCTED" => tag.constructed = true,
            "PRIMITIVE" => tag.constructed = false,
            other => return Err(format!("unexpected tag component {other:?}")),
        }
        i += 1;
    }
    if let Some(p) = parts.get(i) {
        return Err(format!("excess tag component {p:?}"));
    }
    Ok(tag)
}

fn append_tag(tag: &Tag) -> std::result::Result<Vec<u8>, String> {
    let mut b = tag.class;
    if tag.constructed {
        b |= 0x20;
    }
    if tag.number < 0x1f && tag.long_form == 0 {
        return Ok(vec![b | tag.number as u8]);
    }
    let mut out = vec![b | 0x1f];
    let mut l = 1;
    let mut n = tag.number >> 7;
    while n != 0 {
        l += 1;
        n >>= 7;
    }
    if tag.long_form != 0 {
        if tag.long_form < l {
            return Err(format!(
                "length override of {} is too small, need at least {l} bytes",
                tag.long_form
            ));
        }
        l = tag.long_form;
    }
    for i in (0..l).rev() {
        let mut byte = if 7 * i < 32 { (tag.number >> (7 * i)) as u8 & 0x7f } else { 0 };
        if i > 0 {
            byte |= 0x80;
        }
        out.push(byte);
    }
    Ok(out)
}

fn append_length(out: &mut Vec<u8>, length: usize, override_len: usize) -> std::result::Result<(), String> {
    if length < 0x80 && override_len == 0 {
        out.push(length as u8);
        return Ok(());
    }
    let mut l = 0;
    let mut n = length;
    while n != 0 {
        l += 1;
        n >>= 8;
    }
    if override_len != 0 {
        if override_len > 127 {
            return Err("length override too large".into());
        }
        if override_len < l {
            return Err(format!("length override of {override_len} too small, need at least {l} bytes"));
        }
        l = override_len;
    }
    out.push(0x80 | l as u8);
    for i in (0..l).rev() {
        out.push(if 8 * i < usize::BITS as usize { (length >> (8 * i)) as u8 } else { 0 });
    }
    Ok(())
}

/// Compile a standalone der-ascii text.
pub fn compile(text: &str) -> Result<Vec<u8>> {
    eval(&mut Cursor::new(text)?, None)
}

#[cfg(test)]
mod tests {
    use super::compile;

    fn hex(s: &str) -> Vec<u8> {
        crate::lexer::hex_decode(s).unwrap()
    }

    // Expected values produced by ascii2der v0.7.0.
    #[test]
    fn vectors() {
        let cases = [
            ("SEQUENCE { [0] { SEQUENCE { [2 PRIMITIVE] { \"*.example.com\" } } } }", "3013a011300f820d2a2e6578616d706c652e636f6d"),
            ("[7 PRIMITIVE] { [PRIVATE 0 PRIMITIVE] {} INTEGER {} }", "8704c0000200"),
            ("[APPLICATION 2 PRIMITIVE] {}", "4200"),
            ("[long-form:2 UNIVERSAL 2 PRIMITIVE]", "1f8002"),
            ("INTEGER long-form:1 adjust-length:1 { 5 }", "02810205"),
            ("SEQUENCE indefinite { INTEGER { 1 } }", "30800201010000"),
            ("OBJECT_IDENTIFIER { 1.2.840.113554.4.1.72585 } .4.1", "060b2a864886f712040184b7090401"),
            ("INTEGER { -129 } INTEGER { 128 } BOOLEAN { TRUE }", "0202ff7f020200800101ff"),
            ("u\"\\U0001F600\" U\"A\" b`1010`", "d83dde000000004104a0"),
        ];
        for (src, want) in cases {
            assert_eq!(compile(src).unwrap(), hex(want), "{src}");
        }
    }

    #[test]
    fn errors() {
        for bad in ["SEQUENCE {", "}", "long-form:1 INTEGER", "FOO", "[0 FOO]", "[0 PRIMITIVE x]", "1.40", "[]"] {
            assert!(compile(bad).is_err(), "{bad}");
        }
    }
}
