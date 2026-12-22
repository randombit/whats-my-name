//! Differential test of `chaingen::ascii` against Google's reference
//! `ascii2der` (github.com/google/der-ascii). For every input both must
//! succeed with identical bytes, or both must fail.
//!
//! Skipped (with a note on stderr) when `ascii2der` is not found via
//! `$ASCII2DER` or `$PATH`. Install it with
//! `go install github.com/google/der-ascii/cmd/ascii2der@latest`.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn find_ascii2der() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("ASCII2DER") {
        return Some(PathBuf::from(p));
    }
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|d| d.join("ascii2der"))
        .find(|p| p.is_file())
}

fn reference(bin: &PathBuf, src: &str) -> Option<Vec<u8>> {
    let mut child = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn ascii2der");
    child.stdin.take().unwrap().write_all(src.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    out.status.success().then_some(out.stdout)
}

/// Hand-picked inputs covering each language feature and its edge cases.
const FIXED: &[&str] = &[
    "",
    "SEQUENCE { INTEGER { 1 } }",
    "SEQUENCE { OBJECT_IDENTIFIER { 1.2.840.113549.1.1.11 } NULL {} }",
    "INTEGER { -129 } INTEGER { 9223372036854775807 } INTEGER { 9223372036854775808 }",
    "OBJECT_IDENTIFIER { 2.999.4294967295 } OBJECT_IDENTIFIER { 4294967296.1 }",
    "RELATIVE_OID { .4.1 } [UNIVERSAL 13] { .0 }",
    "[0] { } [0 PRIMITIVE] { } [APPLICATION 2] { } [PRIVATE 31 CONSTRUCTED] { }",
    "[4294967295] { } [long-form:2 SEQUENCE] { } [SEQUENCE PRIMITIVE] { }",
    "[ 0] { } [0  PRIMITIVE] { } [x] { } [] { }",
    "SEQUENCE indefinite { } SEQUENCE long-form:3 { } SEQUENCE long-form:0 { }",
    "SEQUENCE adjust-length:1 { } SEQUENCE adjust-length:-1 { `00` } SEQUENCE adjust-length:+2 { }",
    r#""a b" "\x00\n\"\\" "\u00ff" "\u0100""#,
    r#"u"h\U0001F600" U"\uD800" u"é" U"é" "é""#,
    "`00ff` `0` `` b`101` b`1|0` b`1|0000000` b`|`",
    "TRUE FALSE true",
    "# comment only\n",
    "SEQUENCE { # trailing comment\n INTEGER { 5 } }",
    "foo + { } }",
    "SEQUENCE {",
    "\"unterminated",
    "`odd",
];

/// Tokens for the random streams: valid and invalid pieces of every kind.
const ATOMS: &[&str] = &[
    "SEQUENCE", "SET", "INTEGER", "OBJECT_IDENTIFIER", "UTF8String", "BMPString", "TRUE", "FALSE", "NULL",
    "{", "}", "{", "}", "0", "-1", "127", "128", "-129", "9223372036854775807", "9223372036854775808",
    "1.2.840.113549", "2.999", "1.40", ".4.1", "[0]", "[0 PRIMITIVE]", "[APPLICATION 2]",
    "[PRIVATE 31 CONSTRUCTED]", "[UNIVERSAL 16]", "[long-form:2 SEQUENCE]", "[30]", "[SEQUENCE PRIMITIVE]",
    "[4294967295]", "[ 0]", "[0  PRIMITIVE]", "[x]", "[]", "indefinite", "long-form:1", "long-form:3",
    "adjust-length:1", "adjust-length:-1", "adjust-length:+2", "long-form:0", "\"a b\"",
    r#""\x00\n\"\\""#, r#""\u00ff""#, r#""\u0100""#, r#"u"h\U0001F600""#, r#"U"\uD800""#, "`00ff`", "`0`",
    "b`101`", "b`1|0`", "b`1|0000000`", "# comment\n", "\"é\"", "u\"é\"", "foo", "+", "`", "\"",
];

/// xorshift64*: deterministic and dependency-free.
struct Rng(u64);
impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33) as usize % n
    }
}

#[test]
fn matches_reference_ascii2der() {
    let Some(bin) = find_ascii2der() else {
        eprintln!("skipping: ascii2der not found (set $ASCII2DER or put it on $PATH)");
        return;
    };
    let mut inputs: Vec<String> = FIXED.iter().map(|s| s.to_string()).collect();
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for _ in 0..1500 {
        let n = 1 + rng.below(14);
        let toks: Vec<&str> = (0..n).map(|_| ATOMS[rng.below(ATOMS.len())]).collect();
        inputs.push(toks.join(" "));
    }

    let (mut ok, mut err, mut bad) = (0, 0, Vec::new());
    for src in &inputs {
        let want = reference(&bin, src);
        let got = chaingen::ascii::compile(src).ok();
        match (&want, &got) {
            (Some(a), Some(b)) if a == b => ok += 1,
            (None, None) => err += 1,
            _ => bad.push(format!("{src:?}\n  ascii2der: {want:02x?}\n  chaingen:  {got:02x?}")),
        }
    }
    eprintln!("{} inputs: {ok} agree ok, {err} agree error, {} mismatches", inputs.len(), bad.len());
    assert!(bad.is_empty(), "{} mismatches, first few:\n{}", bad.len(), bad[..bad.len().min(5)].join("\n"));
    assert!(ok > 50 && err > 50, "generator is not exercising both outcomes");
}
