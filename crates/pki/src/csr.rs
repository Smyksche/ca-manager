//! Certificate Signing Requests (PKCS#10).

use der::asn1::{Any, SetOfVec};
use der::{Decode, Encode};
use x509_cert::attr::Attribute;
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::request::{CertReq, CertReqInfo, Version};
use x509_cert::spki::SubjectPublicKeyInfoOwned;

use crate::cert::{key_algorithm, sign_der, verify_signed};
use crate::name::common_name;
use crate::{KeyPair, Result, San, Sans, build_name, err, oid, pem};

/// A verified CSR.
#[derive(Debug, Clone)]
pub struct Csr {
    pub common_name: String,
    pub sans: Vec<San>,
    pub spki: SubjectPublicKeyInfoOwned,
    pub key_algorithm: String,
    /// SHA-256 of the CSR's DER.
    pub fingerprint: [u8; 32],
}

/// Reads a CSR (PEM) and verifies its signature.
pub fn parse_csr(text: &str) -> Result<Csr> {
    let block = pem::find(text, |l| {
        l == "CERTIFICATE REQUEST" || l == "NEW CERTIFICATE REQUEST"
    })?
    .ok_or_else(|| err("No CSR (PEM “CERTIFICATE REQUEST”) found."))?;
    parse_csr_der(&block.der)
}

/// Like [`parse_csr`], but for DER.
pub fn parse_csr_der(der: &[u8]) -> Result<Csr> {
    let req = CertReq::from_der(der).map_err(|e| err(format!("The CSR is invalid: {e}")))?;
    verify_signed(der, &req.info.public_key)
        .map_err(|e| err(format!("The signature of the CSR is invalid: {e}")))?;
    let mut sans = Vec::new();
    for attr in req
        .info
        .attributes
        .iter()
        .filter(|a| a.oid == oid::EXTENSION_REQUEST)
    {
        for value in attr.values.iter() {
            let exts: Vec<Extension> = value
                .decode_as()
                .map_err(|_| err("Invalid extensions in the CSR."))?;
            for e in exts
                .iter()
                .filter(|e| e.extn_id == oid::EXT_SUBJECT_ALT_NAME)
            {
                let san = SubjectAltName::from_der(e.extn_value.as_bytes())
                    .map_err(|_| err("Invalid SAN extension in the CSR."))?;
                sans.extend(san.0.iter().filter_map(San::from_general_name));
            }
        }
    }
    Ok(Csr {
        common_name: common_name(&req.info.subject),
        key_algorithm: key_algorithm(&req.info.public_key),
        spki: req.info.public_key,
        sans,
        fingerprint: crate::sha256(der),
    })
}

/// Creates a CSR (PEM) – for tests and tools.
pub fn create_csr(key: &KeyPair, common_name: &str, sans: &Sans) -> Result<String> {
    let mut attributes = SetOfVec::new();
    if !sans.is_empty() {
        let san = Extension {
            extn_id: oid::EXT_SUBJECT_ALT_NAME,
            critical: false,
            extn_value: der::asn1::OctetString::new(sans.to_der()?)?,
        };
        let mut values = SetOfVec::new();
        values.insert(Any::encode_from(&vec![san])?)?;
        attributes.insert(Attribute {
            oid: oid::EXTENSION_REQUEST,
            values,
        })?;
    }
    let info = CertReqInfo {
        version: Version::V1,
        subject: build_name(common_name, None, None)?,
        public_key: key.spki()?,
        attributes,
    };
    let der = sign_der(key, &info.to_der()?)?;
    Ok(pem::encode("CERTIFICATE REQUEST", &der))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::KeyType;

    #[test]
    fn roundtrip_and_tamper() {
        for ty in [KeyType::EcP256, KeyType::Rsa2048, KeyType::Ed25519] {
            let key = KeyPair::generate(ty).expect("k");
            let pem = create_csr(
                &key,
                "svc",
                &Sans::parse(&["svc.local", "10.1.1.1"]).expect("sans"),
            )
            .expect("csr");
            let csr = parse_csr(&pem).expect("parse");
            assert_eq!(csr.common_name, "svc");
            assert_eq!(csr.sans.len(), 2);
            assert!(key.matches_spki(&csr.spki.to_der().expect("der")));
        }
        let key = KeyPair::generate(KeyType::EcP256).expect("k");
        let pem_text = create_csr(&key, "svc", &Sans::default()).expect("csr");
        let mut der = crate::pem::parse_all(&pem_text).expect("pem")[0]
            .der
            .clone();
        let pos = der.windows(3).position(|w| w == b"svc").expect("cn");
        der[pos] = b'x';
        assert!(parse_csr(&crate::pem::encode("CERTIFICATE REQUEST", &der)).is_err());
    }
}
