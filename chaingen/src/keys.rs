//! Deterministic keys, SubjectPublicKeyInfo, and signing.
//!
//! Key material is a pure function of (chain name, certificate id), so a
//! corpus regenerates byte-for-byte. EC keys use the same derivation as the
//! original Python generator (SHAKE-256 of `"key" || chain || id`, reduced
//! into [1, n-1]); ECDSA signatures are RFC 6979 deterministic. RSA keys are
//! generated from a ChaCha20 stream seeded with SHA-256 of the same label.

use crate::der::{self, tlv};
use anyhow::{anyhow, Context, Result};
use num_bigint::BigUint;
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
use rsa::traits::PublicKeyParts;
use sha2::{Digest, Sha256, Sha384, Sha512};
use sha3::digest::{ExtendableOutput, Update, XofReader};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Curve {
    P256,
    P384,
    P521,
}

impl Curve {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "p-256" | "p256" | "secp256r1" | "prime256v1" => Some(Curve::P256),
            "p-384" | "p384" | "secp384r1" => Some(Curve::P384),
            "p-521" | "p521" | "secp521r1" => Some(Curve::P521),
            _ => None,
        }
    }

    fn bits(self) -> usize {
        match self {
            Curve::P256 => 256,
            Curve::P384 => 384,
            Curve::P521 => 521,
        }
    }

    fn field_len(self) -> usize {
        self.bits().div_ceil(8)
    }

    fn order(self) -> BigUint {
        let hex = match self {
            Curve::P256 => "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551",
            Curve::P384 => "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973",
            Curve::P521 => "01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409",
        };
        BigUint::parse_bytes(hex.as_bytes(), 16).expect("curve order")
    }

    fn oid(self) -> &'static str {
        match self {
            Curve::P256 => "1.2.840.10045.3.1.7",
            Curve::P384 => "1.3.132.0.34",
            Curve::P521 => "1.3.132.0.35",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeySpec {
    Ecdsa(Curve),
    Rsa(usize),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().replace('-', "").as_str() {
            "sha256" => Some(Hash::Sha256),
            "sha384" => Some(Hash::Sha384),
            "sha512" => Some(Hash::Sha512),
            _ => None,
        }
    }

    fn digest(self, msg: &[u8]) -> Vec<u8> {
        match self {
            Hash::Sha256 => Sha256::digest(msg).to_vec(),
            Hash::Sha384 => Sha384::digest(msg).to_vec(),
            Hash::Sha512 => Sha512::digest(msg).to_vec(),
        }
    }
}

pub enum PrivateKey {
    P256(p256::ecdsa::SigningKey),
    P384(p384::ecdsa::SigningKey),
    P521(p521::ecdsa::SigningKey),
    Rsa(Box<rsa::RsaPrivateKey>),
}

fn shake256(label: &str, len: usize) -> Vec<u8> {
    let mut h = sha3::Shake256::default();
    h.update(label.as_bytes());
    let mut out = vec![0u8; len];
    h.finalize_xof().read(&mut out);
    out
}

impl PrivateKey {
    pub fn derive(spec: KeySpec, chain: &str, id: &str) -> Result<Self> {
        let label = format!("key{chain}{id}");
        match spec {
            KeySpec::Ecdsa(curve) => {
                let raw = shake256(&label, (curve.bits() + 64).div_ceil(8));
                let n = curve.order();
                let scalar = BigUint::from_bytes_be(&raw) % (&n - 1u32) + 1u32;
                let mut d = scalar.to_bytes_be();
                d.splice(0..0, std::iter::repeat_n(0, curve.field_len() - d.len()));
                Ok(match curve {
                    Curve::P256 => PrivateKey::P256(p256::ecdsa::SigningKey::from_slice(&d)?),
                    Curve::P384 => PrivateKey::P384(p384::ecdsa::SigningKey::from_slice(&d)?),
                    Curve::P521 => PrivateKey::P521(p521::ecdsa::SigningKey::from_slice(&d)?),
                })
            }
            KeySpec::Rsa(bits) => {
                let seed: [u8; 32] = Sha256::digest(label.as_bytes()).into();
                let mut rng = ChaCha20Rng::from_seed(seed);
                let key = rsa::RsaPrivateKey::new(&mut rng, bits)
                    .with_context(|| format!("generating {bits}-bit RSA key"))?;
                Ok(PrivateKey::Rsa(Box::new(key)))
            }
        }
    }

    fn curve(&self) -> Option<Curve> {
        match self {
            PrivateKey::P256(_) => Some(Curve::P256),
            PrivateKey::P384(_) => Some(Curve::P384),
            PrivateKey::P521(_) => Some(Curve::P521),
            PrivateKey::Rsa(_) => None,
        }
    }

    /// Contents of the subjectPublicKey BIT STRING (without the
    /// unused-bits octet): the uncompressed point, or an RSAPublicKey.
    pub fn public_key_bits(&self) -> Vec<u8> {
        match self {
            PrivateKey::P256(k) => k.verifying_key().to_encoded_point(false).as_bytes().to_vec(),
            PrivateKey::P384(k) => k.verifying_key().to_encoded_point(false).as_bytes().to_vec(),
            PrivateKey::P521(k) => p521::ecdsa::VerifyingKey::from(k).to_encoded_point(false).as_bytes().to_vec(),
            PrivateKey::Rsa(k) => der::seq(&[
                &tlv(der::INTEGER, &der::uint_content(&k.n().to_bytes_be())),
                &tlv(der::INTEGER, &der::uint_content(&k.e().to_bytes_be())),
            ]),
        }
    }

    pub fn spki(&self) -> Vec<u8> {
        let alg = match self.curve() {
            Some(c) => der::seq(&[&der::oid("1.2.840.10045.2.1"), &der::oid(c.oid())]),
            None => der::seq(&[&der::oid("1.2.840.113549.1.1.1"), &[der::NULL, 0]]),
        };
        der::seq(&[&alg, &der::bit_string(&self.public_key_bits())])
    }

    pub fn signature_algorithm(&self, hash: Hash) -> Vec<u8> {
        if self.curve().is_some() {
            let oid = match hash {
                Hash::Sha256 => "1.2.840.10045.4.3.2",
                Hash::Sha384 => "1.2.840.10045.4.3.3",
                Hash::Sha512 => "1.2.840.10045.4.3.4",
            };
            der::seq(&[&der::oid(oid)])
        } else {
            let oid = match hash {
                Hash::Sha256 => "1.2.840.113549.1.1.11",
                Hash::Sha384 => "1.2.840.113549.1.1.12",
                Hash::Sha512 => "1.2.840.113549.1.1.13",
            };
            der::seq(&[&der::oid(oid), &[der::NULL, 0]])
        }
    }

    /// Signature value (the BIT STRING contents, minus the unused-bits octet).
    ///
    /// ECDSA is RFC 6979 deterministic with HMAC over the *signature* hash
    /// (as OpenSSL does), for every curve/hash pairing. RustCrypto's own
    /// RFC 6979 can't be used for that: it insists the HMAC digest be
    /// field-sized, and p521 0.13 falls back to a random nonce.
    pub fn sign(&self, hash: Hash, msg: &[u8]) -> Result<Vec<u8>> {
        let digest = hash.digest(msg);
        let Some(curve) = self.curve() else {
            let PrivateKey::Rsa(k) = self else { unreachable!() };
            let scheme = match hash {
                Hash::Sha256 => rsa::Pkcs1v15Sign::new::<Sha256>(),
                Hash::Sha384 => rsa::Pkcs1v15Sign::new::<Sha384>(),
                Hash::Sha512 => rsa::Pkcs1v15Sign::new::<Sha512>(),
            };
            return Ok(k.sign(scheme, &digest)?);
        };
        let q = curve.order();
        let x = self.ec_private_bytes();
        let k = match hash {
            Hash::Sha256 => rfc6979::<Sha256>(&x, &digest, &q, curve.bits()),
            Hash::Sha384 => rfc6979::<Sha384>(&x, &digest, &q, curve.bits()),
            Hash::Sha512 => rfc6979::<Sha512>(&x, &digest, &q, curve.bits()),
        };
        // z: the leftmost field-size bytes of the hash, left-padded when the
        // hash is shorter (none of these curves needs a sub-byte shift).
        let n = curve.field_len();
        let mut z = vec![0u8; n.saturating_sub(digest.len())];
        z.extend_from_slice(&digest[..digest.len().min(n)]);

        macro_rules! ecdsa_sign {
            ($krate:ident, $curve:ident, $sk:expr) => {{
                use $krate::elliptic_curve::PrimeField;
                let mut repr = $krate::FieldBytes::default();
                repr.copy_from_slice(&k);
                let kk = Option::<$krate::Scalar>::from($krate::Scalar::from_repr(repr))
                    .ok_or_else(|| anyhow!("RFC 6979 nonce out of range"))?;
                let mut zz = $krate::FieldBytes::default();
                zz.copy_from_slice(&z);
                let (sig, _) = ecdsa_core::hazmat::sign_prehashed::<$krate::$curve, _>(
                    $sk.as_nonzero_scalar().as_ref(),
                    kk,
                    &zz,
                )
                .map_err(|e| anyhow!("ECDSA signing failed: {e}"))?;
                let (r, s) = sig.split_bytes();
                (r.to_vec(), s.to_vec())
            }};
        }
        let (r, s) = match self {
            PrivateKey::P256(sk) => ecdsa_sign!(p256, NistP256, sk),
            PrivateKey::P384(sk) => ecdsa_sign!(p384, NistP384, sk),
            PrivateKey::P521(sk) => ecdsa_sign!(p521, NistP521, sk),
            PrivateKey::Rsa(_) => unreachable!(),
        };
        Ok(der::seq(&[&tlv(der::INTEGER, &der::uint_content(&r)), &tlv(der::INTEGER, &der::uint_content(&s))]))
    }

    fn ec_private_bytes(&self) -> Vec<u8> {
        match self {
            PrivateKey::P256(k) => k.to_bytes().to_vec(),
            PrivateKey::P384(k) => k.to_bytes().to_vec(),
            PrivateKey::P521(k) => k.to_bytes().to_vec(),
            PrivateKey::Rsa(_) => panic!("not an EC key"),
        }
    }

    /// "Traditional" OpenSSL PEM: SEC1 `EC PRIVATE KEY` or PKCS#1
    /// `RSA PRIVATE KEY`.
    pub fn to_pem(&self) -> Result<String> {
        let (label, body) = match self {
            PrivateKey::Rsa(k) => {
                use rsa::pkcs1::EncodeRsaPrivateKey;
                ("RSA PRIVATE KEY", k.to_pkcs1_der()?.as_bytes().to_vec())
            }
            _ => {
                let curve = self.curve().expect("EC key");
                let d = match self {
                    PrivateKey::P256(k) => k.to_bytes().to_vec(),
                    PrivateKey::P384(k) => k.to_bytes().to_vec(),
                    PrivateKey::P521(k) => k.to_bytes().to_vec(),
                    PrivateKey::Rsa(_) => unreachable!(),
                };
                let body = der::seq(&[
                    &tlv(der::INTEGER, &[1]),
                    &der::octet_string(&d),
                    &tlv(0xa0, &der::oid(curve.oid())),
                    &tlv(0xa1, &der::bit_string(&self.public_key_bits())),
                ]);
                ("EC PRIVATE KEY", body)
            }
        };
        Ok(crate::output::pem(label, &body))
    }
}

/// RFC 6979 section 3.2 nonce for private key `x` (rlen bytes) and
/// message hash `h1`, with HMAC over `D`. Returns k as rlen bytes.
fn rfc6979<D>(x: &[u8], h1: &[u8], q: &BigUint, qlen: usize) -> Vec<u8>
where
    D: Digest + sha2::digest::core_api::BlockSizeUser + Clone,
{
    use hmac::{Mac, SimpleHmac};
    let rlen = qlen.div_ceil(8);
    let int2octets = |v: &BigUint| {
        let b = v.to_bytes_be();
        let mut out = vec![0u8; rlen - b.len()];
        out.extend(b);
        out
    };
    let bits2int = |b: &[u8]| {
        let v = BigUint::from_bytes_be(b);
        let blen = b.len() * 8;
        if blen > qlen { v >> (blen - qlen) } else { v }
    };
    let hmac = |key: &[u8], parts: &[&[u8]]| {
        let mut m = <SimpleHmac<D> as Mac>::new_from_slice(key).expect("HMAC takes any key length");
        for p in parts {
            Mac::update(&mut m, p);
        }
        m.finalize().into_bytes().to_vec()
    };
    let h = int2octets(&(bits2int(h1) % q));
    let hlen = <D as Digest>::output_size();
    let mut v = vec![0x01u8; hlen];
    let mut k = vec![0x00u8; hlen];
    k = hmac(&k, &[&v, &[0x00], x, &h]);
    v = hmac(&k, &[&v]);
    k = hmac(&k, &[&v, &[0x01], x, &h]);
    v = hmac(&k, &[&v]);
    loop {
        let mut t = Vec::new();
        while t.len() * 8 < qlen {
            v = hmac(&k, &[&v]);
            t.extend_from_slice(&v);
        }
        let cand = bits2int(&t);
        if cand >= BigUint::from(1u32) && &cand < q {
            return int2octets(&cand);
        }
        k = hmac(&k, &[&v, &[0x00]]);
        v = hmac(&k, &[&v]);
    }
}

/// Positive serial of at most 159 bits from SHA-256 of
/// `"serial_number" || chain || id` (as the Python generator did).
pub fn derive_serial(chain: &str, id: &str) -> Vec<u8> {
    let mut d: Vec<u8> = Sha256::digest(format!("serial_number{chain}{id}").as_bytes())[..20].to_vec();
    d[0] &= 0x7f;
    if d.iter().all(|&b| b == 0) {
        d[19] = 1;
    }
    der::uint_content(&d)
}

pub fn sha1(data: &[u8]) -> Vec<u8> {
    use sha1::Digest as _;
    sha1::Sha1::digest(data).to_vec()
}
