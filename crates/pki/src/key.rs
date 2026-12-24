//! Key pairs (EC P-256/P-384, RSA, Ed25519) and their PEM formats.

use std::fmt;
use std::str::FromStr;

use aws_lc_rs::encoding::{
    AsBigEndian, AsDer, Curve25519SeedBin, EcPrivateKeyBin, Pkcs8V1Der, PublicKeyX509Der,
};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::{
    self, ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair,
    Ed25519KeyPair, KeyPair as _, RsaKeyPair,
};
use der::Decode;
use der::asn1::{Any, ObjectIdentifier};
use pkcs8::{EncryptedPrivateKeyInfoRef, PrivateKeyInfoRef, pkcs5};
use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};

use crate::{Result, err, legacy, oid, pem, random_bytes};

/// PBKDF2 iterations for encrypted PKCS#8 exports (OWASP 2023).
const PBKDF2_ITERATIONS: u32 = 600_000;

/// Supported key types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyType {
    EcP256,
    EcP384,
    Rsa2048,
    Rsa3072,
    Rsa4096,
    Ed25519,
}

impl KeyType {
    pub const ALL: [Self; 6] = [
        Self::EcP256,
        Self::EcP384,
        Self::Rsa2048,
        Self::Rsa3072,
        Self::Rsa4096,
        Self::Ed25519,
    ];

    /// Identifier in the API and database, e.g. `EC-P256`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EcP256 => "EC-P256",
            Self::EcP384 => "EC-P384",
            Self::Rsa2048 => "RSA-2048",
            Self::Rsa3072 => "RSA-3072",
            Self::Rsa4096 => "RSA-4096",
            Self::Ed25519 => "Ed25519",
        }
    }

    pub fn is_rsa(self) -> bool {
        matches!(self, Self::Rsa2048 | Self::Rsa3072 | Self::Rsa4096)
    }
}

impl fmt::Display for KeyType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for KeyType {
    type Err = crate::Error;
    fn from_str(s: &str) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|k| k.as_str().eq_ignore_ascii_case(s))
            .ok_or_else(|| err(format!("Unknown key type “{s}”.")))
    }
}

enum Inner {
    Ec(EcdsaKeyPair),
    Rsa(RsaKeyPair),
    Ed(Ed25519KeyPair),
}

/// A private key with its public part.
pub struct KeyPair {
    ty: KeyType,
    inner: Inner,
}

impl fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyPair({})", self.ty)
    }
}

fn rejected(e: aws_lc_rs::error::KeyRejected) -> crate::Error {
    err(format!("The private key was rejected ({e})."))
}

fn rsa_type(kp: &RsaKeyPair) -> Result<KeyType> {
    match kp.public_modulus_len() * 8 {
        2048 => Ok(KeyType::Rsa2048),
        3072 => Ok(KeyType::Rsa3072),
        4096 => Ok(KeyType::Rsa4096),
        bits => Err(err(format!(
            "RSA keys with {bits} bits are not supported (2048, 3072 or 4096)."
        ))),
    }
}

impl KeyPair {
    /// Generates a new key.
    pub fn generate(ty: KeyType) -> Result<Self> {
        let inner = match ty {
            KeyType::EcP256 => Inner::Ec(EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING)?),
            KeyType::EcP384 => Inner::Ec(EcdsaKeyPair::generate(&ECDSA_P384_SHA384_ASN1_SIGNING)?),
            KeyType::Rsa2048 => Inner::Rsa(RsaKeyPair::generate(KeySize::Rsa2048)?),
            KeyType::Rsa3072 => Inner::Rsa(RsaKeyPair::generate(KeySize::Rsa3072)?),
            KeyType::Rsa4096 => Inner::Rsa(RsaKeyPair::generate(KeySize::Rsa4096)?),
            KeyType::Ed25519 => Inner::Ed(Ed25519KeyPair::generate()?),
        };
        Ok(Self { ty, inner })
    }

    /// Reads an unencrypted PKCS#8 key (DER).
    pub fn from_pkcs8(der: &[u8]) -> Result<Self> {
        let info = PrivateKeyInfoRef::from_der(der)
            .map_err(|_| err("The private key is not valid PKCS#8."))?;
        match info.algorithm.oid {
            oid::EC_PUBLIC_KEY => {
                let curve = info
                    .algorithm
                    .parameters_oid()
                    .map_err(|_| err("EC key without a curve."))?;
                Self::ec_from_der(curve, der)
            }
            oid::RSA_ENCRYPTION => {
                let kp = RsaKeyPair::from_pkcs8(der).map_err(rejected)?;
                Ok(Self {
                    ty: rsa_type(&kp)?,
                    inner: Inner::Rsa(kp),
                })
            }
            oid::ED25519 => {
                let kp = Ed25519KeyPair::from_pkcs8_maybe_unchecked(der).map_err(rejected)?;
                Ok(Self {
                    ty: KeyType::Ed25519,
                    inner: Inner::Ed(kp),
                })
            }
            other => Err(err(format!("Key algorithm {other} is not supported."))),
        }
    }

    fn ec_from_der(curve: ObjectIdentifier, der: &[u8]) -> Result<Self> {
        let (ty, alg) = match curve {
            oid::SECP256R1 => (KeyType::EcP256, &ECDSA_P256_SHA256_ASN1_SIGNING),
            oid::SECP384R1 => (KeyType::EcP384, &ECDSA_P384_SHA384_ASN1_SIGNING),
            oid::SECP521R1 => return Err(err("EC keys with P-521 are not supported.")),
            other => return Err(err(format!("EC curve {other} is not supported."))),
        };
        let kp = EcdsaKeyPair::from_private_key_der(alg, der).map_err(rejected)?;
        Ok(Self {
            ty,
            inner: Inner::Ec(kp),
        })
    }

    /// SEC1 (`EC PRIVATE KEY`): the curve is found by trying.
    fn from_sec1(der: &[u8]) -> Result<Self> {
        Self::ec_from_der(oid::SECP256R1, der)
            .or_else(|_| Self::ec_from_der(oid::SECP384R1, der))
            .map_err(|_| err("The EC key is invalid or uses a curve that is not supported."))
    }

    /// PKCS#1 (`RSA PRIVATE KEY`).
    fn from_pkcs1(der: &[u8]) -> Result<Self> {
        let kp = RsaKeyPair::from_der(der).map_err(rejected)?;
        Ok(Self {
            ty: rsa_type(&kp)?,
            inner: Inner::Rsa(kp),
        })
    }

    pub fn key_type(&self) -> KeyType {
        self.ty
    }

    /// Private key as unencrypted PKCS#8 (DER).
    pub fn to_pkcs8(&self) -> Result<Vec<u8>> {
        Ok(match &self.inner {
            Inner::Ec(k) => k.to_pkcs8v1()?.as_ref().to_vec(),
            Inner::Rsa(k) => AsDer::<Pkcs8V1Der<'_>>::as_der(k)?.as_ref().to_vec(),
            Inner::Ed(k) => k.to_pkcs8v1()?.as_ref().to_vec(),
        })
    }

    /// The secret scalar of an EC key (fixed length).
    pub(crate) fn ec_private_bytes(&self) -> Result<Vec<u8>> {
        let Inner::Ec(k) = &self.inner else {
            return Err(err("Not an EC key."));
        };
        let d: EcPrivateKeyBin<'_> = k.private_key().as_be_bytes()?;
        Ok(d.as_ref().to_vec())
    }

    /// The secret of an Ed25519 key (32 bytes).
    pub(crate) fn ed25519_seed(&self) -> Result<Vec<u8>> {
        let Inner::Ed(k) = &self.inner else {
            return Err(err("Not an Ed25519 key."));
        };
        let seed: Curve25519SeedBin<'_> = k.seed()?.as_be_bytes()?;
        Ok(seed.as_ref().to_vec())
    }

    /// Public key as SubjectPublicKeyInfo (DER).
    pub fn spki_der(&self) -> Result<Vec<u8>> {
        let der: PublicKeyX509Der<'_> = match &self.inner {
            Inner::Ec(k) => k.public_key().as_der()?,
            Inner::Rsa(k) => k.public_key().as_der()?,
            Inner::Ed(k) => k.public_key().as_der()?,
        };
        Ok(der.as_ref().to_vec())
    }

    pub fn spki(&self) -> Result<SubjectPublicKeyInfoOwned> {
        Ok(SubjectPublicKeyInfoOwned::from_der(&self.spki_der()?)?)
    }

    /// Signature algorithm this key signs with.
    pub fn signature_algorithm(&self) -> AlgorithmIdentifierOwned {
        let (oid, parameters) = match self.ty {
            KeyType::EcP256 => (oid::ECDSA_SHA256, None),
            KeyType::EcP384 => (oid::ECDSA_SHA384, None),
            KeyType::Rsa2048 | KeyType::Rsa3072 | KeyType::Rsa4096 => {
                (oid::RSA_SHA256, Some(Any::null()))
            }
            KeyType::Ed25519 => (oid::ED25519, None),
        };
        AlgorithmIdentifierOwned { oid, parameters }
    }

    /// Signs `msg` (ECDSA as DER, RSA PKCS#1 v1.5, pure Ed25519).
    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>> {
        let rng = SystemRandom::new();
        Ok(match &self.inner {
            Inner::Ec(k) => k.sign(&rng, msg)?.as_ref().to_vec(),
            Inner::Rsa(k) => {
                let mut sig = vec![0u8; k.public_modulus_len()];
                k.sign(&signature::RSA_PKCS1_SHA256, &rng, msg, &mut sig)?;
                sig
            }
            Inner::Ed(k) => k.sign(msg).as_ref().to_vec(),
        })
    }

    /// Checks whether `spki_der` is the public key of this pair.
    pub fn matches_spki(&self, spki_der: &[u8]) -> bool {
        let Ok(own) = self.spki_der() else {
            return false;
        };
        if own == spki_der {
            return true;
        }
        // Same key but different encoding (e.g. compressed point).
        match (
            SubjectPublicKeyInfoOwned::from_der(&own),
            SubjectPublicKeyInfoOwned::from_der(spki_der),
        ) {
            (Ok(a), Ok(b)) => {
                a.subject_public_key == b.subject_public_key && a.algorithm.oid == b.algorithm.oid
            }
            _ => false,
        }
    }
}

/// Reads a private key from PEM: PKCS#8 (also encrypted), SEC1
/// and PKCS#1 (also with OpenSSL `DEK-Info` encryption using AES).
pub fn parse_private_key_pem(text: &str, password: Option<&str>) -> Result<KeyPair> {
    let block = pem::find(text, |l| l.ends_with("PRIVATE KEY"))?
        .ok_or_else(|| err("No private key (PEM) found."))?;
    let password = password.filter(|p| !p.is_empty());
    let need_password = || err("The private key is encrypted – please enter the password.");
    match block.label.as_str() {
        "PRIVATE KEY" => KeyPair::from_pkcs8(&block.der),
        "ENCRYPTED PRIVATE KEY" => {
            let pw = password.ok_or_else(need_password)?;
            let enc = EncryptedPrivateKeyInfoRef::from_der(&block.der)
                .map_err(|_| err("The encrypted key is not valid PKCS#8."))?;
            let doc = enc
                .decrypt(pw)
                .map_err(|_| err("The key could not be decrypted (wrong password?)."))?;
            KeyPair::from_pkcs8(doc.as_bytes())
        }
        label @ ("EC PRIVATE KEY" | "RSA PRIVATE KEY") => {
            let der = match block.header("DEK-Info") {
                Some(info) => {
                    legacy::decrypt(info, password.ok_or_else(need_password)?, &block.der)?
                }
                None => block.der.clone(),
            };
            if label == "EC PRIVATE KEY" {
                KeyPair::from_sec1(&der)
            } else {
                KeyPair::from_pkcs1(&der)
            }
        }
        other => Err(err(format!("Key format “{other}” is not supported."))),
    }
}

/// Exports a key as PKCS#8 PEM; with a password it is encrypted
/// (PBES2: PBKDF2-SHA256 + AES-256-CBC, compatible with OpenSSL and step).
pub fn private_key_pem(key: &KeyPair, password: Option<&str>) -> Result<String> {
    let der = key.to_pkcs8()?;
    let Some(pw) = password else {
        return Ok(pem::encode("PRIVATE KEY", &der));
    };
    let salt = random_bytes::<16>()?;
    let iv = random_bytes::<16>()?;
    let params =
        pkcs5::pbes2::Parameters::generate_pbkdf2_sha256_aes256cbc(PBKDF2_ITERATIONS, &salt, iv)
            .map_err(|_| err("Invalid encryption parameters."))?;
    let doc = PrivateKeyInfoRef::from_der(&der)?
        .encrypt_with_params(params, pw)
        .map_err(|_| err("The key could not be encrypted."))?;
    Ok(pem::encode("ENCRYPTED PRIVATE KEY", doc.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_export_import_all_types() {
        for ty in KeyType::ALL {
            let k = KeyPair::generate(ty).expect("generate");
            assert_eq!(k.key_type(), ty);
            let pem = private_key_pem(&k, None).expect("PEM");
            let back = parse_private_key_pem(&pem, None).expect("read");
            assert_eq!(back.key_type(), ty);
            assert_eq!(back.spki_der().expect("spki"), k.spki_der().expect("spki"));
            assert!(back.matches_spki(&k.spki_der().expect("spki")));
            assert!(!k.sign(b"abc").expect("sign").is_empty());
            assert_eq!(ty.as_str().parse::<KeyType>().expect("parse"), ty);
        }
    }

    #[test]
    fn encrypted_pkcs8_roundtrip() {
        let k = KeyPair::generate(KeyType::EcP256).expect("generate");
        let pem = private_key_pem(&k, Some("secret123")).expect("PEM");
        assert!(pem.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----"));
        assert!(parse_private_key_pem(&pem, None).is_err());
        assert!(parse_private_key_pem(&pem, Some("wrong")).is_err());
        let back = parse_private_key_pem(&pem, Some("secret123")).expect("read");
        assert_eq!(back.spki_der().expect("spki"), k.spki_der().expect("spki"));
    }
}
