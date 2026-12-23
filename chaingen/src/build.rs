//! Certificate assembly.
//!
//! The TBSCertificate is put together field by field from the parsed spec;
//! no certificate library sits between the DSL and the bytes on disk.

use crate::der::{self, tlv};
use crate::dsl::{self, AkiPart, CertSpec, DefaultExt, ExtBody, KeyChoice, Signer, TestCase, TimeSpec, Version};
use crate::keys::{self, Curve, Hash, KeySpec, PrivateKey};
use crate::time::{self, DAY};
use anyhow::{anyhow, bail, Context, Result};
use std::rc::Rc;

/// Subject of the shared trust anchor. Every chain's `root`.
pub const ANCHOR_SUBJECT: &str = "C=US,O=NC Tests,CN=NC Test Root";
/// Chain label the anchor's key and serial are derived under. Fixed, so the
/// anchor does not depend on which cases a run happens to select.
pub const ANCHOR_LABEL: &str = "trust-anchor";

pub struct Settings {
    pub start: i64,
    pub days: i64,
    pub key: KeySpec,
    pub curve: Curve,
    pub rsa_bits: usize,
    pub hash: Hash,
}

pub struct Generated {
    pub id: String,
    pub key: Rc<PrivateKey>,
    /// Subject Name TLV exactly as encoded in this certificate.
    pub subject: Vec<u8>,
    /// Issuer Name TLV exactly as encoded in this certificate.
    pub issuer: Vec<u8>,
    /// serialNumber INTEGER contents.
    pub serial: Vec<u8>,
    pub der: Vec<u8>,
}

/// What other certificates need to know about one before it is built: enough
/// to issue from it, and to name it in an authorityKeyIdentifier.
struct Profile {
    id: String,
    key: Rc<PrivateKey>,
    subject: Vec<u8>,
    issuer: Vec<u8>,
    serial: Vec<u8>,
}

pub fn trust_anchor(s: &Settings) -> Result<Generated> {
    let subject = crate::names::parse_dn_string(ANCHOR_SUBJECT.as_bytes()).map_err(|e| anyhow!(e))?;
    let spec = CertSpec::new(dsl::ANCHOR_ID, true, Signer::SelfSigned, subject);
    let profiles = profiles(std::slice::from_ref(&spec), ANCHOR_LABEL, s, None)?;
    build(&spec, s, &profiles, &profiles[0])
}

/// Build every certificate of a test case. Index 0 is the trust anchor: the
/// shared one, or the case's own `anchor`.
pub fn chain(case: &TestCase, s: &Settings, anchor: &Generated) -> Result<Vec<Generated>> {
    let shared = (!case.own_anchor).then_some(anchor);
    let profiles = profiles(&case.certs, &case.name, s, shared)?;
    let mut out = Vec::new();
    if let Some(a) = shared {
        out.push(Generated {
            id: a.id.clone(),
            key: Rc::clone(&a.key),
            subject: a.subject.clone(),
            issuer: a.issuer.clone(),
            serial: a.serial.clone(),
            der: a.der.clone(),
        });
    }
    let first = profiles.len() - case.certs.len();
    for (spec, me) in case.certs.iter().zip(&profiles[first..]) {
        out.push(build(spec, s, &profiles, me).with_context(|| format!("certificate `{}`", spec.id))?);
    }
    Ok(out)
}

/// Keys, names and serials of every certificate, in chain order, before any
/// is built. An issuer may be declared after the certificates it issues
/// (which is how a loop is written); a `key same-as` must name one declared
/// earlier, so keys resolve in a single pass.
fn profiles(specs: &[CertSpec], chain: &str, s: &Settings, shared: Option<&Generated>) -> Result<Vec<Profile>> {
    let mut out: Vec<Profile> = shared
        .map(|a| Profile {
            id: a.id.clone(),
            key: Rc::clone(&a.key),
            subject: a.subject.clone(),
            issuer: a.issuer.clone(),
            serial: a.serial.clone(),
        })
        .into_iter()
        .collect();
    for spec in specs {
        let key = match &spec.key {
            Some(KeyChoice::SameAs(id)) => {
                let p = out.iter().find(|p| &p.id == id).ok_or_else(|| anyhow!("unknown key source `{id}`"))?;
                Rc::clone(&p.key)
            }
            choice => {
                let spec_key = match choice {
                    Some(KeyChoice::Ecdsa(c)) => KeySpec::Ecdsa(c.unwrap_or(s.curve)),
                    Some(KeyChoice::Rsa(b)) => KeySpec::Rsa(b.unwrap_or(s.rsa_bits)),
                    _ => s.key,
                };
                Rc::new(PrivateKey::derive(spec_key, chain, &spec.id)?)
            }
        };
        let serial = spec.serial.clone().unwrap_or_else(|| keys::derive_serial(chain, &spec.id));
        out.push(Profile { id: spec.id.clone(), key, subject: spec.subject.clone(), issuer: Vec::new(), serial });
    }
    // Issuer names last: the signer may be declared further down.
    let first = out.len() - specs.len();
    for (i, spec) in specs.iter().enumerate() {
        let issuer = match (&spec.issuer_name, &spec.signer) {
            (Some(name), _) => name.clone(),
            (None, Signer::SelfSigned) => spec.subject.clone(),
            (None, Signer::IssuedBy(id)) => find(&out, id)?.subject.clone(),
        };
        out[first + i].issuer = issuer;
    }
    Ok(out)
}

fn find<'a>(profiles: &'a [Profile], id: &str) -> Result<&'a Profile> {
    profiles.iter().find(|p| p.id == id).ok_or_else(|| anyhow!("unknown issuer `{id}`"))
}

fn time_tlv(t: &TimeSpec) -> Vec<u8> {
    match t {
        TimeSpec::At(secs) => time::encode(*secs),
        TimeSpec::Raw(der) => der.clone(),
    }
}

fn build(spec: &CertSpec, s: &Settings, all: &[Profile], me: &Profile) -> Result<Generated> {
    // The signer, and the issuer named by the default authorityKeyIdentifier
    // (none for a self-signed certificate).
    let (signer, aki_issuer) = match &spec.signer {
        Signer::SelfSigned => (me, None),
        Signer::IssuedBy(id) => {
            let p = find(all, id)?;
            (p, Some(p))
        }
    };

    let not_before = spec.not_before.as_ref().map_or_else(|| time::encode(s.start), time_tlv);
    let not_after = match (&spec.not_after, &spec.not_before) {
        (Some(t), _) => time_tlv(t),
        (None, Some(TimeSpec::Raw(_))) if spec.days.is_some() => {
            bail!("`days` needs a parsed `not-before`, not der {{ ... }}")
        }
        (None, nb) => {
            let start = match nb {
                Some(TimeSpec::At(t)) => *t,
                _ => s.start,
            };
            time::encode(start + spec.days.unwrap_or(s.days) * DAY)
        }
    };

    let sig_alg = signer.key.signature_algorithm(s.hash);
    let version = match &spec.version {
        Version::Absent => Vec::new(),
        Version::Int(v) => tlv(0xa0, &tlv(der::INTEGER, v)),
    };
    let none = Vec::new();
    let tbs = der::seq(&[
        &version,
        &tlv(der::INTEGER, &me.serial),
        spec.tbs_signature_algorithm.as_ref().unwrap_or(&sig_alg),
        &me.issuer,
        &der::seq(&[&not_before, &not_after]),
        &spec.subject,
        &me.key.spki(),
        spec.issuer_unique_id.as_ref().unwrap_or(&none),
        spec.subject_unique_id.as_ref().unwrap_or(&none),
        &extensions(spec, &me.key, signer, aki_issuer),
    ]);
    let mut signature = signer.key.sign(s.hash, &tbs)?;
    if spec.corrupt_signature {
        *signature.last_mut().ok_or_else(|| anyhow!("empty signature"))? ^= 1;
    }
    let outer_alg = spec.signature_algorithm.as_ref().unwrap_or(&sig_alg);
    let der = der::seq(&[&tbs, outer_alg, &der::bit_string(&signature)]);
    Ok(Generated {
        id: spec.id.clone(),
        key: Rc::clone(&me.key),
        subject: spec.subject.clone(),
        issuer: me.issuer.clone(),
        serial: me.serial.clone(),
        der,
    })
}

/// An `authority-key-id { ... }`, with unwritten values taken from `issuer`.
fn authority_key_id(critical: bool, parts: &[AkiPart], issuer: &Profile) -> Vec<u8> {
    let body: Vec<Vec<u8>> = parts
        .iter()
        .map(|p| match p {
            AkiPart::KeyId(v) => {
                tlv(0x80, v.as_ref().unwrap_or(&keys::sha1(&issuer.key.public_key_bits())))
            }
            AkiPart::Issuer(v) => tlv(0xa1, v.as_ref().unwrap_or(&tlv(0xa4, &issuer.issuer))),
            AkiPart::Serial(v) => tlv(0x82, v.as_ref().unwrap_or(&issuer.serial)),
        })
        .collect();
    dsl::extension(&DefaultExt::AuthorityKeyId.oid(), critical, &tlv(der::SEQUENCE, &body.concat()))
}

/// The `[3]` extensions field: default extensions in their fixed slots
/// around the spec's own, in the order written. A default is dropped when
/// `omit`ted or when the spec carries an extension with the same OID.
fn extensions(spec: &CertSpec, key: &PrivateKey, signer: &Profile, aki_issuer: Option<&Profile>) -> Vec<u8> {
    let wanted = |d: DefaultExt| {
        let oid = d.oid();
        !spec.omit.contains(&d) && !spec.extensions.iter().any(|e| e.oid.as_ref() == Some(&oid))
    };
    let mut exts: Vec<Vec<u8>> = Vec::new();
    if wanted(DefaultExt::BasicConstraints) {
        let mut body = Vec::new();
        if spec.ca {
            body.extend([der::BOOLEAN, 1, 0xff]);
        }
        if let Some(n) = &spec.path_len {
            body.extend(tlv(der::INTEGER, n));
        }
        exts.push(dsl::extension(&DefaultExt::BasicConstraints.oid(), true, &tlv(der::SEQUENCE, &body)));
    }
    if wanted(DefaultExt::KeyUsage) {
        // digitalSignature, plus keyCertSign+cRLSign for a CA or
        // keyEncipherment for an end entity.
        let bits: &[usize] = if spec.ca { &[0, 5, 6] } else { &[0, 2] };
        exts.push(dsl::extension(&DefaultExt::KeyUsage.oid(), true, &dsl::key_usage_value(bits)));
    }
    if wanted(DefaultExt::SubjectKeyId) {
        let id = der::octet_string(&keys::sha1(&key.public_key_bits()));
        exts.push(dsl::extension(&DefaultExt::SubjectKeyId.oid(), false, &id));
    }
    if let Some(issuer) = aki_issuer.filter(|_| wanted(DefaultExt::AuthorityKeyId)) {
        let id = der::seq(&[&tlv(0x80, &keys::sha1(&issuer.key.public_key_bits()))]);
        exts.push(dsl::extension(&DefaultExt::AuthorityKeyId.oid(), false, &id));
    }
    exts.extend(spec.extensions.iter().map(|e| match &e.body {
        ExtBody::Der(der) => der.clone(),
        // Named after the certificate that signs this one, self-signed included.
        ExtBody::Aki { critical, parts } => authority_key_id(*critical, parts, signer),
    }));
    if !spec.ca && wanted(DefaultExt::ExtKeyUsage) {
        let server_auth = der::seq(&[&der::oid("1.3.6.1.5.5.7.3.1")]);
        exts.push(dsl::extension(&DefaultExt::ExtKeyUsage.oid(), false, &server_auth));
    }
    if exts.is_empty() {
        return Vec::new();
    }
    tlv(0xa3, &tlv(der::SEQUENCE, &exts.concat()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> Settings {
        Settings {
            start: time::parse_date("2026-01-01").unwrap(),
            days: 3650,
            key: KeySpec::Ecdsa(Curve::P256),
            curve: Curve::P256,
            rsa_bits: 2048,
            hash: Hash::Sha256,
        }
    }

    fn gen(src: &str) -> Vec<Generated> {
        let case = dsl::parse("t", &format!("expected valid\n{src}")).unwrap_or_else(|e| panic!("{}: {}", e.pos, e.msg));
        let s = settings();
        chain(&case, &s, &trust_anchor(&s).unwrap()).unwrap()
    }

    /// The TLVs directly inside `b`: (tag, contents, whole TLV).
    fn tlvs(mut b: &[u8]) -> Vec<(u8, &[u8], &[u8])> {
        let mut out = Vec::new();
        while !b.is_empty() {
            let (n, hdr) = match b[1] {
                l if l < 0x80 => (l as usize, 2),
                0x81 => (b[2] as usize, 3),
                0x82 => ((b[2] as usize) << 8 | b[3] as usize, 4),
                l => panic!("length form {l:#x}"),
            };
            out.push((b[0], &b[hdr..hdr + n], &b[..hdr + n]));
            b = &b[hdr + n..];
        }
        out
    }

    /// The TBSCertificate's fields.
    fn tbs(cert: &[u8]) -> Vec<(u8, Vec<u8>)> {
        let outer = tlvs(tlvs(cert)[0].1);
        tlvs(outer[0].1).into_iter().map(|(t, _, whole)| (t, whole.to_vec())).collect()
    }

    fn tags(cert: &[u8]) -> Vec<u8> {
        tbs(cert).iter().map(|f| f.0).collect()
    }

    #[test]
    fn version_and_unique_ids() {
        let c = gen(r#"cert l issued-by root { subject "CN=l" version v1 omit all
                         issuer-unique-id `0102` subject-unique-id "ab" }"#);
        // No [0] version and no [3] extensions; the unique IDs follow the SPKI.
        assert_eq!(tags(&c[1].der), [0x02, 0x30, 0x30, 0x30, 0x30, 0x30, 0x81, 0x82]);
        let f = tbs(&c[1].der);
        assert_eq!(f[6].1, [0x81, 3, 0, 1, 2]);
        assert_eq!(f[7].1, [0x82, 3, 0, b'a', b'b']);

        for (v, want) in [("v2", 1u8), ("v3", 2), ("0", 0), ("4", 4)] {
            let c = gen(&format!(r#"cert l issued-by root {{ subject "CN=l" version {v} }}"#));
            assert_eq!(tbs(&c[1].der)[0].1, [0xa0, 3, 2, 1, want], "version {v}");
        }
        let c = gen(r#"cert l issued-by root { subject "CN=l" subject-unique-id der { [2 PRIMITIVE] { `07ff` } } }"#);
        assert_eq!(tbs(&c[1].der)[7].1, [0x82, 2, 7, 0xff]);
    }

    #[test]
    fn signature_overrides_and_corruption() {
        let plain = gen(r#"cert l issued-by root { subject "CN=l" }"#);
        let bad = gen(r#"cert l issued-by root { subject "CN=l" corrupt-signature }"#);
        let (p, b) = (&plain[1].der, &bad[1].der);
        assert_eq!(p.len(), b.len());
        assert_eq!(p[..p.len() - 1], b[..b.len() - 1]);
        assert_eq!(p[p.len() - 1] ^ b[b.len() - 1], 1);

        let c = gen(r#"cert l issued-by root { subject "CN=l"
                         tbs-signature-algorithm der { SEQUENCE { OBJECT_IDENTIFIER { 1.2.840.10045.4.3.3 } } } }"#);
        let outer = tlvs(tlvs(&c[1].der)[0].1);
        let ecdsa_sha384 = der::seq(&[&der::oid("1.2.840.10045.4.3.3")]);
        assert_eq!(tbs(&c[1].der)[2].1, ecdsa_sha384);
        assert_eq!(outer[1].2, plain[0].key.signature_algorithm(Hash::Sha256));
        let c = gen(r#"cert l issued-by root { subject "CN=l" signature-algorithm der { SEQUENCE { OBJECT_IDENTIFIER { 1.2.3 } } } }"#);
        assert_eq!(tlvs(tlvs(&c[1].der)[0].1)[1].2, der::seq(&[&der::oid("1.2.3")]));
        assert_eq!(tbs(&c[1].der)[2].1, plain[0].key.signature_algorithm(Hash::Sha256));
    }

    #[test]
    fn shared_keys_and_forward_issuers() {
        // a -> c -> b -> a: each is issued by a certificate declared after it
        // or before it, and `x` reuses the root's key.
        let c = gen(r#"ca a issued-by c { subject "CN=a" }
                       ca b issued-by a { subject "CN=b" }
                       ca c issued-by b { subject "CN=c" }
                       ca x issued-by a { subject "CN=x" key same-as root }"#);
        let issuer = |i: usize| tbs(&c[i].der)[3].1.clone();
        assert_eq!(issuer(1), c[3].subject);
        assert_eq!(issuer(2), c[1].subject);
        assert_eq!(issuer(3), c[2].subject);
        let spki = |i: usize| tbs(&c[i].der)[6].1.clone();
        assert_eq!(spki(4), spki(0));
        assert_ne!(spki(1), spki(2));
    }

    #[test]
    fn own_anchor_replaces_the_shared_root() {
        let c = gen(r#"anchor ta { subject "CN=ta" not-after "2020-01-01" not-before "2019-01-01" }
                       cert l issued-by ta { subject "CN=l" }"#);
        assert_eq!(c.len(), 2);
        assert_eq!(c[0].id, "ta");
        assert_eq!(tbs(&c[0].der)[3].1, c[0].subject);
        assert_eq!(tbs(&c[1].der)[3].1, c[0].subject);
    }

    #[test]
    fn authority_key_id_parts() {
        let c = gen(r#"cert l issued-by root { subject "CN=l" authority-key-id { key-id issuer serial } }"#);
        let root = &c[0];
        let want = der::seq(&[
            &tlv(0x80, &keys::sha1(&root.key.public_key_bits())),
            &tlv(0xa1, &tlv(0xa4, &root.issuer)),
            &tlv(0x82, &root.serial),
        ]);
        let want = dsl::extension(&DefaultExt::AuthorityKeyId.oid(), false, &want);
        // The Extensions of a certificate, as whole TLVs.
        let exts = |cert: &[u8]| -> Vec<Vec<u8>> {
            let field = tbs(cert).last().unwrap().1.clone();
            let seq = tlvs(&field)[0].1.to_vec();
            tlvs(tlvs(&seq)[0].1).iter().map(|e| e.2.to_vec()).collect()
        };
        // BC, KU, SKI, the written AKI (replacing the default), EKU.
        let e = exts(&c[1].der);
        assert_eq!(e.len(), 5);
        assert_eq!(e[3], want);

        let c = gen(r#"cert l issued-by root { subject "CN=l"
                         authority-key-id critical { serial 3000 issuer { dns "x" } key-id `00` } }"#);
        assert_eq!(
            exts(&c[1].der)[3],
            dsl::extension(
                &DefaultExt::AuthorityKeyId.oid(),
                true,
                &der::seq(&[&[0x82, 2, 0x0b, 0xb8], &[0xa1, 3, 0x82, 1, b'x'], &[0x80, 1, 0]])
            )
        );
    }
}
