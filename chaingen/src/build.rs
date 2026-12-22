//! Certificate assembly.
//!
//! The TBSCertificate is put together field by field from the parsed spec;
//! no certificate library sits between the DSL and the bytes on disk.

use crate::der::{self, tlv};
use crate::dsl::{self, CertSpec, DefaultExt, KeyChoice, Signer, TestCase, TimeSpec};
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
    pub der: Vec<u8>,
}

pub fn trust_anchor(s: &Settings) -> Result<Generated> {
    let subject = crate::names::parse_dn_string(ANCHOR_SUBJECT.as_bytes()).map_err(|e| anyhow!(e))?;
    let spec = CertSpec::new(dsl::ANCHOR_ID, true, Signer::SelfSigned, subject);
    build(&spec, ANCHOR_LABEL, s, &[])
}

/// Build every certificate of a test case. Index 0 is the shared anchor.
pub fn chain(case: &TestCase, s: &Settings, anchor: &Generated) -> Result<Vec<Generated>> {
    let mut out = vec![Generated {
        id: anchor.id.clone(),
        key: Rc::clone(&anchor.key),
        subject: anchor.subject.clone(),
        der: anchor.der.clone(),
    }];
    for spec in &case.certs {
        let cert = build(spec, &case.name, s, &out).with_context(|| format!("certificate `{}`", spec.id))?;
        out.push(cert);
    }
    Ok(out)
}

fn time_tlv(t: &TimeSpec) -> Vec<u8> {
    match t {
        TimeSpec::At(secs) => time::encode(*secs),
        TimeSpec::Raw(der) => der.clone(),
    }
}

fn build(spec: &CertSpec, chain: &str, s: &Settings, issued: &[Generated]) -> Result<Generated> {
    let key_spec = match spec.key {
        None => s.key,
        Some(KeyChoice::Ecdsa(c)) => KeySpec::Ecdsa(c.unwrap_or(s.curve)),
        Some(KeyChoice::Rsa(b)) => KeySpec::Rsa(b.unwrap_or(s.rsa_bits)),
    };
    let key = Rc::new(PrivateKey::derive(key_spec, chain, &spec.id)?);

    let (signer, issuer_subject, aki_key) = match &spec.signer {
        Signer::SelfSigned => (Rc::clone(&key), spec.subject.clone(), None),
        Signer::IssuedBy(id) => {
            let p = issued.iter().find(|g| &g.id == id).ok_or_else(|| anyhow!("unknown issuer `{id}`"))?;
            (Rc::clone(&p.key), p.subject.clone(), Some(Rc::clone(&p.key)))
        }
    };
    let issuer = spec.issuer_name.clone().unwrap_or(issuer_subject);

    let serial = spec.serial.clone().unwrap_or_else(|| keys::derive_serial(chain, &spec.id));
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

    let sig_alg = signer.signature_algorithm(s.hash);
    let tbs = der::seq(&[
        &tlv(0xa0, &tlv(der::INTEGER, &[2])),
        &tlv(der::INTEGER, &serial),
        &sig_alg,
        &issuer,
        &der::seq(&[&not_before, &not_after]),
        &spec.subject,
        &key.spki(),
        &extensions(spec, &key, aki_key.as_deref()),
    ]);
    let signature = signer.sign(s.hash, &tbs)?;
    let der = der::seq(&[&tbs, &sig_alg, &der::bit_string(&signature)]);
    Ok(Generated { id: spec.id.clone(), key, subject: spec.subject.clone(), der })
}

/// The `[3]` extensions field: default extensions in their fixed slots
/// around the spec's own, in the order written. A default is dropped when
/// `omit`ted or when the spec carries an extension with the same OID.
fn extensions(spec: &CertSpec, key: &PrivateKey, aki_key: Option<&PrivateKey>) -> Vec<u8> {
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
    if let Some(issuer) = aki_key.filter(|_| wanted(DefaultExt::AuthorityKeyId)) {
        let id = der::seq(&[&tlv(0x80, &keys::sha1(&issuer.public_key_bits()))]);
        exts.push(dsl::extension(&DefaultExt::AuthorityKeyId.oid(), false, &id));
    }
    exts.extend(spec.extensions.iter().map(|e| e.der.clone()));
    if !spec.ca && wanted(DefaultExt::ExtKeyUsage) {
        let server_auth = der::seq(&[&der::oid("1.3.6.1.5.5.7.3.1")]);
        exts.push(dsl::extension(&DefaultExt::ExtKeyUsage.oid(), false, &server_auth));
    }
    if exts.is_empty() {
        return Vec::new();
    }
    tlv(0xa3, &tlv(der::SEQUENCE, &exts.concat()))
}
