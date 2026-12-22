//! The chain DSL: AST and parser.
//!
//! See `chaingen/README.md` for the language reference. In short: a file is
//! one test case: metadata (`expected`, `description`, `reference`, `note`)
//! followed by `ca` / `cert` blocks in issuance order. Everything that ends
//! up in a certificate is encoded here, as written, by our own DER writer;
//! anywhere a structure can appear, `der { ... }` (der-ascii) can replace it.

use crate::ascii;
use crate::der::{self, tlv};
use crate::keys::Curve;
use crate::lexer::{err, Cursor, Error, Pos, Result, Tok, Token};
use crate::names;
use num_bigint::BigInt;

/// The id under which every chain can reference the shared trust anchor.
pub const ANCHOR_ID: &str = "root";

pub struct TestCase {
    pub name: String,
    pub expected: String,
    pub description: Option<String>,
    pub references: Vec<String>,
    pub notes: Vec<String>,
    pub certs: Vec<CertSpec>,
}

pub enum Signer {
    SelfSigned,
    IssuedBy(String),
}

pub enum TimeSpec {
    At(i64),
    Raw(Vec<u8>),
}

#[derive(Clone, Copy)]
pub enum KeyChoice {
    Ecdsa(Option<Curve>),
    Rsa(Option<usize>),
}

/// The extensions a certificate gets unless it says otherwise.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DefaultExt {
    BasicConstraints,
    KeyUsage,
    SubjectKeyId,
    AuthorityKeyId,
    ExtKeyUsage,
}

impl DefaultExt {
    const ALL: [(DefaultExt, &'static str, &'static str); 5] = [
        (DefaultExt::BasicConstraints, "basic-constraints", "2.5.29.19"),
        (DefaultExt::KeyUsage, "key-usage", "2.5.29.15"),
        (DefaultExt::SubjectKeyId, "subject-key-id", "2.5.29.14"),
        (DefaultExt::AuthorityKeyId, "authority-key-id", "2.5.29.35"),
        (DefaultExt::ExtKeyUsage, "eku", "2.5.29.37"),
    ];

    fn from_keyword(w: &str) -> Option<Self> {
        Self::ALL.iter().find(|e| e.1 == w).map(|e| e.0)
    }

    pub fn oid(self) -> Vec<u8> {
        let dotted = Self::ALL.iter().find(|e| e.0 == self).expect("listed").2;
        der::oid_content(dotted).expect("valid")
    }
}

pub struct Extension {
    /// extnID contents; None for a verbatim `extension der { ... }`.
    pub oid: Option<Vec<u8>>,
    /// The complete Extension TLV.
    pub der: Vec<u8>,
}

pub fn extension(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let mut body = tlv(der::OBJECT_IDENTIFIER, oid);
    if critical {
        body.extend([der::BOOLEAN, 1, 0xff]);
    }
    body.extend(der::octet_string(value));
    tlv(der::SEQUENCE, &body)
}

pub struct CertSpec {
    pub id: String,
    pub pos: Pos,
    pub ca: bool,
    pub signer: Signer,
    /// Subject Name TLV.
    pub subject: Vec<u8>,
    /// Issuer Name TLV override; by default the signer's subject bytes.
    pub issuer_name: Option<Vec<u8>>,
    /// serialNumber INTEGER contents.
    pub serial: Option<Vec<u8>>,
    pub not_before: Option<TimeSpec>,
    pub not_after: Option<TimeSpec>,
    pub days: Option<i64>,
    pub key: Option<KeyChoice>,
    /// pathLenConstraint INTEGER contents for the default basicConstraints.
    pub path_len: Option<Vec<u8>>,
    pub omit: Vec<DefaultExt>,
    pub extensions: Vec<Extension>,
}

impl CertSpec {
    /// A spec with only the mandatory parts; everything else defaulted.
    pub fn new(id: &str, ca: bool, signer: Signer, subject: Vec<u8>) -> Self {
        CertSpec {
            id: id.to_string(),
            pos: Pos { line: 0, col: 0 },
            ca,
            signer,
            subject,
            issuer_name: None,
            serial: None,
            not_before: None,
            not_after: None,
            days: None,
            key: None,
            path_len: None,
            omit: Vec::new(),
            extensions: Vec::new(),
        }
    }
}

pub fn parse(name: &str, src: &str) -> Result<TestCase> {
    Parser { c: Cursor::new(src)? }.file(name)
}

// Criticality used when an extension doesn't say.
#[derive(Clone, Copy)]
enum CritDefault {
    Critical,
    NonCritical,
    /// RFC 5280 4.2.1.6: SAN is critical when the subject is empty.
    IfSubjectEmpty,
}

enum Pending {
    Parts { oid: Vec<u8>, critical: Option<bool>, default: CritDefault, value: Vec<u8> },
    Verbatim(Vec<u8>),
}

const EKU_NAMES: &[(&str, &str)] = &[
    ("server-auth", "1.3.6.1.5.5.7.3.1"),
    ("client-auth", "1.3.6.1.5.5.7.3.2"),
    ("code-signing", "1.3.6.1.5.5.7.3.3"),
    ("email-protection", "1.3.6.1.5.5.7.3.4"),
    ("time-stamping", "1.3.6.1.5.5.7.3.8"),
    ("ocsp-signing", "1.3.6.1.5.5.7.3.9"),
    ("any", "2.5.29.37.0"),
];

const KU_BITS: &[(&str, usize)] = &[
    ("digital-signature", 0),
    ("non-repudiation", 1),
    ("content-commitment", 1),
    ("key-encipherment", 2),
    ("data-encipherment", 3),
    ("key-agreement", 4),
    ("key-cert-sign", 5),
    ("crl-sign", 6),
    ("encipher-only", 7),
    ("decipher-only", 8),
];

/// KeyUsage BIT STRING (named-bit DER: trailing zero bits dropped).
pub fn key_usage_value(bits: &[usize]) -> Vec<u8> {
    let Some(&top) = bits.iter().max() else {
        return tlv(der::BIT_STRING, &[0]);
    };
    let mut content = vec![0u8; top / 8 + 2];
    content[0] = (7 - top % 8) as u8;
    for &b in bits {
        content[1 + b / 8] |= 0x80 >> (b % 8);
    }
    tlv(der::BIT_STRING, &content)
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

struct Parser {
    c: Cursor,
}

impl Parser {
    fn peek(&self) -> &Token {
        self.c.peek()
    }

    fn next(&mut self) -> Token {
        self.c.next()
    }

    fn peek_word(&self) -> Option<&str> {
        match &self.peek().tok {
            Tok::Word(w) => Some(w),
            _ => None,
        }
    }

    fn eat(&mut self, w: &str) -> bool {
        if self.peek_word() == Some(w) {
            self.next();
            true
        } else {
            false
        }
    }

    fn unexpected<T>(&self, wanted: &str) -> Result<T> {
        let t = self.peek();
        err(t.pos, format!("expected {wanted}, found {}", t.tok.describe()))
    }

    fn word(&mut self, wanted: &str) -> Result<(String, Pos)> {
        match &self.peek().tok {
            Tok::Word(w) => {
                let w = w.clone();
                Ok((w, self.next().pos))
            }
            _ => self.unexpected(wanted),
        }
    }

    fn lbrace(&mut self, after: &str) -> Result<Pos> {
        if self.peek().tok == Tok::LBrace {
            Ok(self.next().pos)
        } else {
            self.unexpected(&format!("'{{' after {after}"))
        }
    }

    /// Consume a `}` if it is next.
    fn close(&mut self) -> bool {
        if self.peek().tok == Tok::RBrace {
            self.next();
            true
        } else {
            false
        }
    }

    fn string(&mut self, wanted: &str) -> Result<(Vec<u8>, Pos)> {
        match &self.peek().tok {
            Tok::Str(b) => {
                let b = b.clone();
                Ok((b, self.next().pos))
            }
            _ => self.unexpected(wanted),
        }
    }

    /// One or more adjacent string literals, joined by single spaces.
    fn text(&mut self, wanted: &str) -> Result<String> {
        let mut parts = Vec::new();
        while let Tok::Str(b) = &self.peek().tok {
            let b = b.clone();
            let pos = self.next().pos;
            parts.push(String::from_utf8(b).map_err(|_| Error { pos, msg: "text must be valid UTF-8".into() })?);
        }
        if parts.is_empty() {
            return self.unexpected(wanted);
        }
        Ok(parts.join(" "))
    }

    /// `der { der-ascii }`, with the `der` keyword already consumed.
    fn der_body(&mut self) -> Result<Vec<u8>> {
        let open = self.lbrace("der")?;
        ascii::eval_block(&mut self.c, open)
    }

    fn crit(&mut self) -> Option<bool> {
        if self.eat("critical") {
            Some(true)
        } else if self.eat("non-critical") {
            Some(false)
        } else {
            None
        }
    }

    /// An INTEGER's contents: a decimal word (minimal two's complement, any
    /// size) or a hex literal taken verbatim (for non-minimal encodings).
    fn integer(&mut self, wanted: &str) -> Result<Vec<u8>> {
        let t = self.peek().clone();
        match t.tok {
            Tok::Hex(b) => {
                self.next();
                Ok(b)
            }
            Tok::Word(w) => match w.parse::<BigInt>() {
                Ok(v) if w.bytes().all(|b| b.is_ascii_digit() || b == b'-') => {
                    self.next();
                    Ok(v.to_signed_bytes_be())
                }
                _ => self.unexpected(wanted),
            },
            _ => self.unexpected(wanted),
        }
    }

    fn oid(&mut self, wanted: &str) -> Result<Vec<u8>> {
        let (w, pos) = self.word(wanted)?;
        der::oid_content(&w).ok_or_else(|| Error { pos, msg: format!("invalid OID `{w}`") })
    }

    fn file(mut self, name: &str) -> Result<TestCase> {
        let mut expected = None;
        let mut description = None;
        let mut references = Vec::new();
        let mut notes = Vec::new();
        let mut certs: Vec<CertSpec> = Vec::new();
        loop {
            let t = self.peek().clone();
            let kw = match &t.tok {
                Tok::Eof => break,
                Tok::Word(w) => w.clone(),
                _ => return self.unexpected("`expected`, `description`, `reference`, `note`, `ca` or `cert`"),
            };
            self.next();
            match kw.as_str() {
                "expected" => {
                    if expected.is_some() {
                        return err(t.pos, "duplicate `expected`");
                    }
                    expected = Some(match self.peek().tok.clone() {
                        Tok::Word(w) => {
                            self.next();
                            w
                        }
                        _ => self.text("the expected outcome")?,
                    });
                }
                "description" => {
                    if description.is_some() {
                        return err(t.pos, "duplicate `description`");
                    }
                    description = Some(self.text("description text")?);
                }
                "reference" => references.push(self.text("reference text")?),
                "note" => notes.push(self.text("note text")?),
                "ca" | "cert" => certs.push(self.cert(kw == "ca", t.pos)?),
                _ => {
                    return err(
                        t.pos,
                        format!("unknown declaration `{kw}` (expected, description, reference, note, ca, cert)"),
                    )
                }
            }
        }
        let start = Pos { line: 1, col: 1 };
        let Some(expected) = expected else {
            return err(start, "missing `expected`");
        };
        if certs.is_empty() {
            return err(start, "no certificates declared");
        }
        for (i, c) in certs.iter().enumerate() {
            if certs[..i].iter().any(|o| o.id == c.id) {
                return err(c.pos, format!("duplicate certificate id `{}`", c.id));
            }
            if let Signer::IssuedBy(issuer) = &c.signer {
                if issuer != ANCHOR_ID && !certs[..i].iter().any(|o| &o.id == issuer) {
                    return err(
                        c.pos,
                        format!("`{}` is issued by `{issuer}`, which is not declared before it", c.id),
                    );
                }
            }
        }
        Ok(TestCase { name: name.to_string(), expected, description, references, notes, certs })
    }

    fn cert(&mut self, ca: bool, pos: Pos) -> Result<CertSpec> {
        let (id, id_pos) = self.word("a certificate id")?;
        if !valid_id(&id) {
            return err(id_pos, format!("certificate ids may only use [A-Za-z0-9_.-]: `{id}`"));
        }
        if id == ANCHOR_ID {
            return err(id_pos, "`root` is the shared trust anchor and cannot be redeclared");
        }
        let signer = if self.eat("issued-by") {
            Signer::IssuedBy(self.word("the issuing certificate's id")?.0)
        } else if self.eat("self-signed") {
            Signer::SelfSigned
        } else {
            return self.unexpected("`issued-by <id>` or `self-signed`");
        };
        self.lbrace(&format!("certificate `{id}`"))?;

        let mut spec = CertSpec::new(&id, ca, signer, Vec::new());
        spec.pos = pos;
        let mut subject = None;
        let mut path_len_pos = None;
        let mut pending: Vec<Pending> = Vec::new();

        while !self.close() {
            let (kw, kpos) = self.word("a certificate field or '}'")?;
            let dup = |set: bool| if set { err(kpos, format!("duplicate `{kw}`")) } else { Ok(()) };
            match kw.as_str() {
                "subject" => {
                    dup(subject.is_some())?;
                    subject = Some(self.name()?);
                }
                "issuer-name" => {
                    dup(spec.issuer_name.is_some())?;
                    spec.issuer_name = Some(self.name()?);
                }
                "serial" => {
                    dup(spec.serial.is_some())?;
                    spec.serial = Some(self.integer("a serial number (decimal or hex)")?);
                }
                "not-before" => {
                    dup(spec.not_before.is_some())?;
                    spec.not_before = Some(self.time()?);
                }
                "not-after" => {
                    dup(spec.not_after.is_some() || spec.days.is_some())?;
                    spec.not_after = Some(self.time()?);
                }
                "days" => {
                    dup(spec.not_after.is_some() || spec.days.is_some())?;
                    let (w, p) = self.word("a number of days")?;
                    spec.days = Some(w.parse().map_err(|_| Error { pos: p, msg: format!("invalid day count `{w}`") })?);
                }
                "key" => {
                    dup(spec.key.is_some())?;
                    spec.key = Some(self.key()?);
                }
                "path-len" => {
                    dup(spec.path_len.is_some())?;
                    path_len_pos = Some(kpos);
                    spec.path_len = Some(self.integer("a path length")?);
                }
                "omit" => {
                    // Exactly one name per `omit`: the names double as field
                    // keywords (`omit eku` then `eku { ... }`), so a list
                    // would be ambiguous.
                    let Some(d) = self.peek_word().and_then(DefaultExt::from_keyword) else {
                        return self.unexpected(
                            "a default extension to omit (basic-constraints, key-usage, subject-key-id, authority-key-id, eku)",
                        );
                    };
                    self.next();
                    spec.omit.push(d);
                }
                "san" | "issuer-alt-name" => {
                    let (oid, default) = if kw == "san" {
                        ("2.5.29.17", CritDefault::IfSubjectEmpty)
                    } else {
                        ("2.5.29.18", CritDefault::NonCritical)
                    };
                    let critical = self.crit();
                    self.lbrace(&format!("`{kw}`"))?;
                    let mut names = Vec::new();
                    while !self.close() {
                        names.extend(self.general_name()?);
                    }
                    pending.push(Pending::Parts {
                        oid: der::oid_content(oid).expect("valid"),
                        critical,
                        default,
                        value: tlv(der::SEQUENCE, &names),
                    });
                }
                "name-constraints" => pending.push(self.name_constraints()?),
                "eku" => {
                    let critical = self.crit();
                    self.lbrace("`eku`")?;
                    let mut oids = Vec::new();
                    while !self.close() {
                        let (w, p) = self.word("an EKU name or OID")?;
                        let dotted = EKU_NAMES.iter().find(|e| e.0 == w).map_or(w.as_str(), |e| e.1);
                        let oid = der::oid_content(dotted)
                            .ok_or_else(|| Error { pos: p, msg: format!("unknown EKU `{w}`") })?;
                        oids.extend(tlv(der::OBJECT_IDENTIFIER, &oid));
                    }
                    pending.push(Pending::Parts {
                        oid: DefaultExt::ExtKeyUsage.oid(),
                        critical,
                        default: CritDefault::NonCritical,
                        value: tlv(der::SEQUENCE, &oids),
                    });
                }
                "key-usage" => {
                    let critical = self.crit();
                    self.lbrace("`key-usage`")?;
                    let mut bits = Vec::new();
                    while !self.close() {
                        let (w, p) = self.word("a key usage bit")?;
                        let bit = KU_BITS.iter().find(|b| b.0 == w).map(|b| b.1);
                        bits.push(bit.ok_or_else(|| Error { pos: p, msg: format!("unknown key usage `{w}`") })?);
                    }
                    pending.push(Pending::Parts {
                        oid: DefaultExt::KeyUsage.oid(),
                        critical,
                        default: CritDefault::Critical,
                        value: key_usage_value(&bits),
                    });
                }
                "basic-constraints" => {
                    let critical = self.crit();
                    self.lbrace("`basic-constraints`")?;
                    let mut body = Vec::new();
                    while !self.close() {
                        if self.eat("ca") {
                            body.extend([der::BOOLEAN, 1, 0xff]);
                        } else if self.eat("path-len") {
                            body.extend(tlv(der::INTEGER, &self.integer("a path length")?));
                        } else {
                            return self.unexpected("`ca`, `path-len <n>` or '}'");
                        }
                    }
                    pending.push(Pending::Parts {
                        oid: DefaultExt::BasicConstraints.oid(),
                        critical,
                        default: CritDefault::Critical,
                        value: tlv(der::SEQUENCE, &body),
                    });
                }
                "extension" => {
                    if self.eat("der") {
                        pending.push(Pending::Verbatim(self.der_body()?));
                    } else {
                        let oid = self.oid("an extension OID or `der`")?;
                        let critical = self.crit();
                        if !self.eat("der") {
                            return self.unexpected("`der { ... }` with the extension value");
                        }
                        let value = self.der_body()?;
                        pending.push(Pending::Parts { oid, critical, default: CritDefault::NonCritical, value });
                    }
                }
                _ => {
                    return err(
                        kpos,
                        format!(
                            "unknown certificate field `{kw}` (subject, issuer-name, serial, not-before, not-after, days, \
                             key, path-len, omit, san, issuer-alt-name, name-constraints, eku, key-usage, \
                             basic-constraints, extension)"
                        ),
                    )
                }
            }
        }

        let Some(subject) = subject else {
            return err(pos, format!("certificate `{id}` has no `subject` (use `subject \"\"` for an empty one)"));
        };
        let subject_empty = subject == [der::SEQUENCE, 0];
        spec.subject = subject;
        spec.extensions = pending
            .into_iter()
            .map(|p| match p {
                Pending::Verbatim(der) => Extension { oid: None, der },
                Pending::Parts { oid, critical, default, value } => {
                    let critical = critical.unwrap_or(match default {
                        CritDefault::Critical => true,
                        CritDefault::NonCritical => false,
                        CritDefault::IfSubjectEmpty => subject_empty,
                    });
                    let der = extension(&oid, critical, &value);
                    Extension { oid: Some(oid), der }
                }
            })
            .collect();
        // `path-len` only feeds the default basicConstraints; refuse it rather
        // than drop it silently when that default isn't going to be emitted.
        if let Some(p) = path_len_pos {
            let bc = DefaultExt::BasicConstraints;
            if spec.omit.contains(&bc) || spec.extensions.iter().any(|e| e.oid.as_ref() == Some(&bc.oid())) {
                return err(
                    p,
                    "`path-len` sets the default basicConstraints, which this certificate omits or replaces; \
                     put `path-len N` inside `basic-constraints { ... }` instead",
                );
            }
        }
        Ok(spec)
    }

    fn key(&mut self) -> Result<KeyChoice> {
        let (alg, pos) = self.word("`ecdsa` or `rsa`")?;
        match alg.as_str() {
            "ecdsa" => {
                let curve = self.peek_word().and_then(Curve::parse);
                if curve.is_some() {
                    self.next();
                }
                Ok(KeyChoice::Ecdsa(curve))
            }
            "rsa" => {
                let bits = self.peek_word().and_then(|w| w.parse::<usize>().ok());
                if bits.is_some() {
                    self.next();
                }
                Ok(KeyChoice::Rsa(bits))
            }
            _ => err(pos, format!("unknown key type `{alg}` (ecdsa, rsa)")),
        }
    }

    fn time(&mut self) -> Result<TimeSpec> {
        if self.eat("der") {
            return Ok(TimeSpec::Raw(self.der_body()?));
        }
        let (s, pos) = self.string("a time string or `der { ... }`")?;
        let s = String::from_utf8_lossy(&s).into_owned();
        crate::time::parse_datetime(&s).map(TimeSpec::At).map_err(|msg| Error { pos, msg })
    }

    /// A Name TLV: the DN shorthand string, a `{ ... }` block of RDNs, or
    /// `der { ... }`.
    fn name(&mut self) -> Result<Vec<u8>> {
        let t = self.peek().clone();
        match t.tok {
            Tok::Str(s) => {
                self.next();
                names::parse_dn_string(&s).map_err(|msg| Error { pos: t.pos, msg })
            }
            Tok::LBrace => {
                self.next();
                let mut rdns = Vec::new();
                while !self.close() {
                    if self.eat("rdn") {
                        self.lbrace("`rdn`")?;
                        let mut avas = Vec::new();
                        while !self.close() {
                            avas.extend(self.ava()?);
                        }
                        rdns.extend(tlv(der::SET, &avas));
                    } else {
                        let mut avas = self.ava()?;
                        while self.eat("+") {
                            avas.extend(self.ava()?);
                        }
                        rdns.extend(tlv(der::SET, &avas));
                    }
                }
                Ok(tlv(der::SEQUENCE, &rdns))
            }
            Tok::Word(w) if w == "der" => {
                self.next();
                self.der_body()
            }
            _ => self.unexpected("a DN string, a `{ ... }` block of attributes, or `der { ... }`"),
        }
    }

    /// `ATTR [STRING-TYPE] "value"` or `ATTR der { value TLV }`.
    fn ava(&mut self) -> Result<Vec<u8>> {
        let (attr, pos) = self.word("an attribute type (cn, o, ou, c, ... or an OID), `rdn`, or '}'")?;
        let Some(oid) = names::attr_oid(&attr) else {
            let hint = if attr.starts_with('+') { " (put spaces around `+`)" } else { "" };
            return err(pos, format!("unknown attribute type `{attr}`{hint}"));
        };
        if self.eat("der") {
            return Ok(names::ava(&oid, &self.der_body()?));
        }
        let ty = match self.peek_word().and_then(names::string_type) {
            Some(t) => {
                self.next();
                t
            }
            None => names::default_string_type(&oid),
        };
        let (value, vpos) = self.string("an attribute value string")?;
        let value = names::encode_string(ty, &value).map_err(|msg| Error { pos: vpos, msg })?;
        Ok(names::ava(&oid, &value))
    }

    /// One GeneralName TLV.
    fn general_name(&mut self) -> Result<Vec<u8>> {
        let (kw, pos) = self.word("a GeneralName (dns, email, uri, ip, dirname, rid, othername, der)")?;
        let string = |p: &mut Self, what: &str| p.string(&format!("a {what} string")).map(|s| s.0);
        Ok(match kw.as_str() {
            "dns" => tlv(0x82, &string(self, "dNSName")?),
            "email" | "rfc822" => tlv(0x81, &string(self, "rfc822Name")?),
            "uri" => tlv(0x86, &string(self, "URI")?),
            "ip" => {
                let t = self.next();
                let value = match t.tok {
                    Tok::Hex(b) => b,
                    Tok::Word(w) => names::parse_ip(&w).map_err(|msg| Error { pos: t.pos, msg })?,
                    Tok::Str(s) => names::parse_ip(&String::from_utf8_lossy(&s))
                        .map_err(|msg| Error { pos: t.pos, msg })?,
                    other => {
                        return err(t.pos, format!("expected an IP address or hex literal, found {}", other.describe()))
                    }
                };
                tlv(0x87, &value)
            }
            "dirname" => tlv(0xa4, &self.name()?),
            "rid" => tlv(0x88, &self.oid("an OID")?),
            "othername" => {
                let oid = self.oid("the otherName type-id OID")?;
                let value = if self.eat("der") {
                    self.der_body()?
                } else {
                    let (ty, tpos) = self.word("a string type (utf8, ia5, ...) or `der`")?;
                    let tag = names::string_type(&ty)
                        .ok_or_else(|| Error { pos: tpos, msg: format!("unknown string type `{ty}`") })?;
                    let (v, vpos) = self.string("the otherName value string")?;
                    names::encode_string(tag, &v).map_err(|msg| Error { pos: vpos, msg })?
                };
                let mut body = tlv(der::OBJECT_IDENTIFIER, &oid);
                body.extend(tlv(0xa0, &value));
                tlv(0xa0, &body)
            }
            "der" => self.der_body()?,
            _ => return err(pos, format!("unknown GeneralName type `{kw}`")),
        })
    }

    fn name_constraints(&mut self) -> Result<Pending> {
        let critical = self.crit();
        self.lbrace("`name-constraints`")?;
        let mut body = Vec::new();
        while !self.close() {
            let (kw, pos) = self.word("`permitted`, `excluded` or '}'")?;
            let tag = match kw.as_str() {
                "permitted" => 0xa0,
                "excluded" => 0xa1,
                _ => return err(pos, format!("expected `permitted` or `excluded`, found `{kw}`")),
            };
            self.lbrace(&format!("`{kw}`"))?;
            let mut subtrees = Vec::new();
            while !self.close() {
                subtrees.extend(self.subtree()?);
            }
            body.extend(tlv(tag, &subtrees));
        }
        Ok(Pending::Parts {
            oid: der::oid_content("2.5.29.30").expect("valid"),
            critical,
            default: CritDefault::Critical,
            value: tlv(der::SEQUENCE, &body),
        })
    }

    /// GeneralSubtree: `<general-name> [min N] [max N]` or `subtree der { ... }`.
    fn subtree(&mut self) -> Result<Vec<u8>> {
        if self.eat("subtree") {
            if !self.eat("der") {
                return self.unexpected("`der { ... }` after `subtree`");
            }
            return self.der_body();
        }
        let mut body = self.general_name()?;
        loop {
            if self.eat("min") {
                body.extend(tlv(0x80, &self.integer("a minimum")?));
            } else if self.eat("max") {
                body.extend(tlv(0x81, &self.integer("a maximum")?));
            } else {
                break;
            }
        }
        Ok(tlv(der::SEQUENCE, &body))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn one(src: &str) -> CertSpec {
        let tc = parse("t", &format!("expected valid\n{src}")).unwrap_or_else(|e| panic!("{}: {}", e.pos, e.msg));
        tc.certs.into_iter().next().unwrap()
    }

    fn ext_value(c: &CertSpec, i: usize) -> String {
        hex(&c.extensions[i].der)
    }

    #[test]
    fn path_len_needs_the_default_basic_constraints() {
        let c = one(r#"ca i issued-by root { subject "CN=i" path-len 0 }"#);
        assert!(c.extensions.is_empty() && c.path_len == Some(vec![0]));
        for body in [
            r#"subject "CN=i" path-len 0 omit basic-constraints"#,
            r#"subject "CN=i" path-len 0 basic-constraints { ca }"#,
            r#"subject "CN=i" extension 2.5.29.19 der { SEQUENCE {} } path-len 1"#,
        ] {
            let src = format!("expected invalid\nca i issued-by root {{ {body} }}");
            let e = parse("t", &src).err().expect("must be rejected");
            assert!(e.msg.contains("path-len"), "{}", e.msg);
        }
        // A verbatim extension doesn't replace the default, so path-len stays.
        one(r#"ca i issued-by root { subject "CN=i" path-len 0 extension der { SEQUENCE {} } }"#);
    }

    #[test]
    fn san_criticality_follows_subject() {
        let c = one(r#"cert l issued-by root { subject "" san { dns "a" } }"#);
        assert_eq!(ext_value(&c, 0), "300f0603551d110101ff04053003820161");
        let c = one(r#"cert l issued-by root { san { dns "a" } subject "CN=x" }"#);
        assert_eq!(ext_value(&c, 0), "300c0603551d1104053003820161");
        let c = one(r#"cert l issued-by root { subject "" san non-critical { dns "a" } }"#);
        assert_eq!(ext_value(&c, 0), "300c0603551d1104053003820161");
    }

    #[test]
    fn general_names_are_verbatim() {
        // Embedded NUL, quoted local part, host bits after the prefix, a
        // 3-byte iPAddress, rid, otherName and an out-of-range tag: all
        // emitted exactly as written. (Expected bytes from ascii2der.)
        let c = one(
            r#"cert l issued-by root { subject "CN=x" san {
                 dns "a.example.\x00evil"  email "\"a@b\"@c"  ip 10.1.2.3/8  ip `c00002`
                 rid 1.2.3  othername 1.2.3.4 utf8 "u"  der { [9 PRIMITIVE] {} } } }"#,
        );
        assert_eq!(
            ext_value(&c, 0),
            "30440603551d11043d303b820f612e6578616d706c652e006576696c81072261406222406387080a010203ff000000\
             8703c0000288022a03a00a06032a0304a0030c01758900"
        );
    }

    #[test]
    fn name_constraints_as_written() {
        // excluded before permitted, an empty permitted, max before min, a
        // verbatim subtree: all emitted exactly as written.
        let c = one(
            r#"ca i issued-by root { subject "CN=x" name-constraints {
                 excluded { dns "b" max 1 min 0 }
                 permitted { }
                 permitted { subtree der { SEQUENCE { [2 PRIMITIVE] { "a" } [11 PRIMITIVE] {} } } } } }"#,
        );
        assert_eq!(ext_value(&c, 0), "30240603551d1e0101ff041a3018a10b3009820162810101800100a000a00730058201618b00");
    }

    #[test]
    fn names_as_written() {
        // Unsorted multi-valued RDN, PrintableString with a non-printable
        // character, an empty RDN, an embedded NUL, a BMPString.
        let c = one(
            r#"cert l issued-by root { subject {
                 c "US"
                 ou "Eng" + o printable "Ex_mple"
                 rdn { }
                 cn "a\x00b"
                 2.5.4.3 bmp "A"
               } }"#,
        );
        assert_eq!(
            hex(&c.subject),
            "3048310b3009060355040613025553311c300a060355040b0c03456e67300e060355040a130745785f6d706c65\
             3100310c300a06035504030c03610062310b300906035504031e020041"
        );
    }

    #[test]
    fn extensions() {
        let c = one(
            r#"cert l issued-by root { subject "" omit eku omit authority-key-id
                 eku critical { client-auth 1.2.3 }
                 key-usage { digital-signature key-agreement }
                 basic-constraints non-critical { ca path-len 0 }
                 extension 1.2.3.4 der { NULL {} }
                 extension 1.2.3.4 critical der { NULL {} }
                 extension der { `3000` }
                 name-constraints non-critical { permitted { dns "x" } } }"#,
        );
        assert_eq!(c.omit, vec![DefaultExt::ExtKeyUsage, DefaultExt::AuthorityKeyId]);
        let want = [
            "301a0603551d250101ff0410300e06082b0601050507030206022a03",
            "300e0603551d0f0101ff040403020388",
            "300f0603551d13040830060101ff020100",
            "300906032a030404020500",
            "300c06032a03040101ff04020500",
            "3000",
            "30100603551d1e04093007a0053003820178",
        ];
        for (i, w) in want.iter().enumerate() {
            assert_eq!(ext_value(&c, i), *w, "extension {i}");
        }
        assert!(c.extensions[5].oid.is_none());
    }

    #[test]
    fn errors() {
        let bad = [
            "",                                                              // no expected
            "expected valid",                                                // no certs
            "expected valid cert a issued-by b { subject \"\" }",            // unknown issuer
            "expected valid cert a issued-by root { }",                      // no subject
            "expected valid cert root issued-by root { subject \"\" }",      // reserved id
            "expected valid cert a issued-by root { subject \"\" bogus }",   // unknown field
            "expected valid cert a issued-by root { subject \"\" san { dns } }",
            "expected valid cert a issued-by root { subject { cn \"a\"+ou \"b\" } }",
            "expected valid cert a issued-by root { subject \"\" } cert a issued-by root { subject \"\" }",
        ];
        for src in bad {
            assert!(parse("t", src).is_err(), "should fail: {src}");
        }
    }

    #[test]
    fn metadata() {
        let tc = parse(
            "t",
            "expected valid-rfc5280\ndescription \"a\" \"b\"\nreference \"r1\"\nreference \"r2\"\nnote \"n\"\n\
             cert l issued-by root { subject \"\" }",
        )
        .unwrap();
        assert_eq!(tc.expected, "valid-rfc5280");
        assert_eq!(tc.description.as_deref(), Some("a b"));
        assert_eq!(tc.references, ["r1", "r2"]);
        assert_eq!(tc.notes, ["n"]);
    }
}
