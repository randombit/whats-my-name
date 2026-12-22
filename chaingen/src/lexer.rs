//! Tokenizer shared by the chain DSL and its embedded der-ascii blocks.
//!
//! The lexical rules are exactly der-ascii's (github.com/google/der-ascii,
//! language.txt) so that a `der { ... }` block is read from the same token
//! stream as the DSL around it:
//!
//! * space, tab, CR and LF separate tokens; `#` starts a comment to end of line
//! * `{` and `}` are tokens
//! * `"..."` is a byte string (escapes `\\ \" \n \xHH`, plus `\uHHHH` and
//!   `\UHHHHHHHH` for values up to 0xff); raw bytes, newlines included, pass
//!   through unchanged
//! * `u"..."` / `U"..."` are UTF-16BE / UTF-32BE literals
//! * `` `...` `` is hex, `` b`...` `` is a der-ascii bit string
//! * `[...]` is a der-ascii tag expression
//! * anything else is a word, running to the next delimiter
//!   (whitespace or one of ``{ } [ ] ` " #``)

use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pos {
    pub line: u32,
    pub col: u32,
}

impl fmt::Display for Pos {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.line, self.col)
    }
}

#[derive(Debug)]
pub struct Error {
    pub pos: Pos,
    pub msg: String,
}

pub type Result<T> = std::result::Result<T, Error>;

pub fn err<T>(pos: Pos, msg: impl Into<String>) -> Result<T> {
    Err(Error { pos, msg: msg.into() })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Tok {
    Word(String),
    /// `"..."`: bytes after escape processing.
    Str(Vec<u8>),
    /// `u"..."` or `U"..."`: already encoded as UTF-16BE / UTF-32BE.
    Wide(Vec<u8>),
    /// `` `...` ``
    Hex(Vec<u8>),
    /// `` b`...` ``: contents of a BIT STRING (leading unused-bits octet).
    Bits(Vec<u8>),
    /// `[...]`: the raw text between the brackets.
    Tag(String),
    LBrace,
    RBrace,
    Eof,
}

impl Tok {
    pub fn describe(&self) -> String {
        match self {
            Tok::Word(w) => format!("`{w}`"),
            Tok::Str(_) => "a string".into(),
            Tok::Wide(_) => "a u\"\"/U\"\" string".into(),
            Tok::Hex(_) => "a hex literal".into(),
            Tok::Bits(_) => "a bit string literal".into(),
            Tok::Tag(t) => format!("tag expression [{t}]"),
            Tok::LBrace => "'{'".into(),
            Tok::RBrace => "'}'".into(),
            Tok::Eof => "end of file".into(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Token {
    pub tok: Tok,
    pub pos: Pos,
}

/// A token stream with one token of lookahead. The final token is always
/// `Eof`, and `next` keeps returning it.
pub struct Cursor {
    toks: Vec<Token>,
    i: usize,
}

impl Cursor {
    pub fn new(src: &str) -> Result<Self> {
        Ok(Cursor { toks: tokenize(src)?, i: 0 })
    }

    pub fn peek(&self) -> &Token {
        &self.toks[self.i]
    }

    pub fn next(&mut self) -> Token {
        let t = self.toks[self.i].clone();
        if self.i + 1 < self.toks.len() {
            self.i += 1;
        }
        t
    }
}

pub fn tokenize(src: &str) -> Result<Vec<Token>> {
    let mut lx = Lexer { src, s: src.as_bytes(), i: 0, line: 1, col: 1 };
    let mut out = Vec::new();
    loop {
        let t = lx.next()?;
        let eof = t.tok == Tok::Eof;
        out.push(t);
        if eof {
            return Ok(out);
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum StrKind {
    Plain,
    Utf16,
    Utf32,
}

struct Lexer<'a> {
    src: &'a str,
    s: &'a [u8],
    i: usize,
    line: u32,
    col: u32,
}

fn is_delim(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r' | b'{' | b'}' | b'[' | b']' | b'`' | b'"' | b'#')
}

impl Lexer<'_> {
    fn pos(&self) -> Pos {
        Pos { line: self.line, col: self.col }
    }

    fn at(&self, k: usize) -> Option<u8> {
        self.s.get(self.i + k).copied()
    }

    fn bump(&mut self) {
        if let Some(c) = self.at(0) {
            if c == b'\n' {
                self.line += 1;
                self.col = 1;
            } else {
                self.col += 1;
            }
            self.i += 1;
        }
    }

    fn bump_n(&mut self, n: usize) {
        for _ in 0..n {
            self.bump();
        }
    }

    fn next(&mut self) -> Result<Token> {
        loop {
            match self.at(0) {
                Some(b' ' | b'\t' | b'\n' | b'\r') => self.bump(),
                Some(b'#') => {
                    while let Some(c) = self.at(0) {
                        self.bump();
                        if c == b'\n' {
                            break;
                        }
                    }
                }
                _ => break,
            }
        }
        let pos = self.pos();
        let tok = match self.at(0) {
            None => Tok::Eof,
            Some(b'{') => {
                self.bump();
                Tok::LBrace
            }
            Some(b'}') => {
                self.bump();
                Tok::RBrace
            }
            Some(b'"') => {
                self.bump();
                Tok::Str(self.quoted(StrKind::Plain, pos)?)
            }
            Some(b'u') if self.at(1) == Some(b'"') => {
                self.bump_n(2);
                Tok::Wide(self.quoted(StrKind::Utf16, pos)?)
            }
            Some(b'U') if self.at(1) == Some(b'"') => {
                self.bump_n(2);
                Tok::Wide(self.quoted(StrKind::Utf32, pos)?)
            }
            Some(b'b') if self.at(1) == Some(b'`') => {
                self.bump_n(2);
                let body = self.up_to(b'`', pos)?;
                Tok::Bits(bit_string(&body).map_err(|m| Error { pos, msg: m })?)
            }
            Some(b'`') => {
                self.bump();
                let body = self.up_to(b'`', pos)?;
                Tok::Hex(hex_decode(&body).ok_or_else(|| Error {
                    pos,
                    msg: format!("invalid hex literal `{body}`"),
                })?)
            }
            Some(b'[') => {
                self.bump();
                Tok::Tag(self.up_to(b']', pos)?)
            }
            Some(_) => {
                let start = self.i;
                self.bump();
                while let Some(c) = self.at(0) {
                    if is_delim(c) {
                        break;
                    }
                    self.bump();
                }
                // Delimiters are ASCII, so these are char boundaries unless
                // the word started mid-character, which cannot happen.
                Tok::Word(self.src[start..self.i].to_string())
            }
        };
        Ok(Token { tok, pos })
    }

    fn up_to(&mut self, close: u8, open: Pos) -> Result<String> {
        let start = self.i;
        while let Some(c) = self.at(0) {
            if c == close {
                let body = self.src[start..self.i].to_string();
                self.bump();
                return Ok(body);
            }
            self.bump();
        }
        err(open, format!("unmatched {}", open_char(close)))
    }

    fn quoted(&mut self, kind: StrKind, start: Pos) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        loop {
            match self.at(0) {
                None => return err(start, "unterminated string literal"),
                Some(b'"') => {
                    self.bump();
                    return Ok(out);
                }
                Some(b'\\') => {
                    let epos = self.pos();
                    let r = self.escape()?;
                    match kind {
                        StrKind::Plain => {
                            if r > 0xff {
                                return err(
                                    epos,
                                    "escape above \\xff in a byte string (use u\"...\" or U\"...\")",
                                );
                            }
                            out.push(r as u8);
                        }
                        StrKind::Utf16 => append_utf16(&mut out, r),
                        StrKind::Utf32 => out.extend(r.to_be_bytes()),
                    }
                }
                Some(c) => match kind {
                    StrKind::Plain => {
                        out.push(c);
                        self.bump();
                    }
                    _ => {
                        let ch = self.src[self.i..].chars().next().expect("not at end");
                        self.bump_n(ch.len_utf8());
                        if kind == StrKind::Utf16 {
                            append_utf16(&mut out, ch as u32);
                        } else {
                            out.extend((ch as u32).to_be_bytes());
                        }
                    }
                },
            }
        }
    }

    fn escape(&mut self) -> Result<u32> {
        self.bump(); // the backslash
        let pos = self.pos();
        let Some(c) = self.at(0) else {
            return err(pos, "expected escape character");
        };
        self.bump();
        match c {
            b'n' => Ok(u32::from(b'\n')),
            b'"' | b'\\' => Ok(u32::from(c)),
            b'x' => self.hex_digits(2, pos),
            b'u' => self.hex_digits(4, pos),
            b'U' => self.hex_digits(8, pos),
            _ => err(pos, format!("unknown escape sequence \\{}", c as char)),
        }
    }

    fn hex_digits(&mut self, n: usize, pos: Pos) -> Result<u32> {
        if self.i + n > self.s.len() {
            return err(pos, "unfinished escape sequence");
        }
        let text = &self.src[self.i..self.i + n];
        let v = u32::from_str_radix(text, 16)
            .ok()
            .filter(|_| text.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| Error { pos, msg: format!("invalid hex digits {text:?} in escape") })?;
        self.bump_n(n);
        Ok(v)
    }
}

fn open_char(close: u8) -> char {
    match close {
        b']' => '[',
        other => other as char,
    }
}

fn append_utf16(out: &mut Vec<u8>, r: u32) {
    if r <= 0xffff {
        out.extend((r as u16).to_be_bytes());
    } else if r <= 0x10ffff {
        let v = r - 0x10000;
        out.extend((0xd800 + (v >> 10) as u16).to_be_bytes());
        out.extend((0xdc00 + (v & 0x3ff) as u16).to_be_bytes());
    } else {
        // Go's utf16.EncodeRune yields U+FFFD twice for unencodable runes.
        out.extend([0xff, 0xfd, 0xff, 0xfd]);
    }
}

pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// der-ascii `` b`...` `` literal: BIT STRING contents, `|` marks the start
/// of explicit padding bits.
fn bit_string(body: &str) -> std::result::Result<Vec<u8>, String> {
    let mut value = vec![0u8];
    let mut count = 0usize;
    let mut saw_pipe = false;
    let chars: Vec<char> = body.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        match c {
            '0' | '1' => {
                if count % 8 == 0 {
                    value.push(0);
                }
                if c == '1' {
                    value[count / 8 + 1] |= 1 << (7 - count % 8);
                }
                count += 1;
            }
            '|' => {
                if saw_pipe {
                    return Err("duplicate | in bit string".into());
                }
                let remaining = (value.len() - 1) * 8 - count;
                let input_remaining = chars.len() - i - 1;
                if input_remaining > remaining {
                    return Err(format!(
                        "expected at most {remaining} explicit padding bits; found {input_remaining}"
                    ));
                }
                saw_pipe = true;
                value[0] = remaining as u8;
            }
            other => return Err(format!("unexpected character {other:?} in bit string")),
        }
    }
    if !saw_pipe {
        value[0] = ((value.len() - 1) * 8 - count) as u8;
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn toks(s: &str) -> Vec<Tok> {
        tokenize(s).unwrap().into_iter().map(|t| t.tok).collect()
    }

    #[test]
    fn basic() {
        assert_eq!(
            toks("san { dns \"a\\x00b\" } # c\n`0aFF` b`1010|1010` [0 PRIMITIVE] u\"A\""),
            vec![
                Tok::Word("san".into()),
                Tok::LBrace,
                Tok::Word("dns".into()),
                Tok::Str(b"a\x00b".to_vec()),
                Tok::RBrace,
                Tok::Hex(vec![0x0a, 0xff]),
                Tok::Bits(vec![0x04, 0xaa]),
                Tok::Tag("0 PRIMITIVE".into()),
                Tok::Wide(vec![0, b'A']),
                Tok::Eof,
            ]
        );
    }

    #[test]
    fn words_stop_at_delimiters() {
        assert_eq!(
            toks("a#x\nb{c}d\"e\""),
            vec![
                Tok::Word("a".into()),
                Tok::Word("b".into()),
                Tok::LBrace,
                Tok::Word("c".into()),
                Tok::RBrace,
                Tok::Word("d".into()),
                Tok::Str(b"e".to_vec()),
                Tok::Eof,
            ]
        );
    }

    #[test]
    fn positions() {
        let t = tokenize("a\n  b").unwrap();
        assert_eq!(t[1].pos, Pos { line: 2, col: 3 });
    }

    #[test]
    fn errors() {
        assert!(tokenize("\"abc").is_err());
        assert!(tokenize("`abc`").is_err());
        assert!(tokenize("\"\\u0100\"").is_err());
        assert!(tokenize("\"\\q\"").is_err());
        assert!(tokenize("[0").is_err());
    }
}
