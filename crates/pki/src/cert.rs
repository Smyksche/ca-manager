//! Create, read and verify X.509 certificates.

use aws_lc_rs::signature::{self as sig, UnparsedPublicKey, VerificationAlgorithm};
use der::asn1::{Any, BitString, ObjectIdentifier, OctetString, UintRef};
use der::flagset::FlagSet;
use der::{Decode, Encode, Sequence};
use x509_cert::Certificate;
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::{
    AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages,
    SubjectAltName, SubjectKeyIdentifier,
};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use x509_cert::time::Validity;

use crate::name::{common_name, name_to_string};
use crate::util::{asn1_time, unix};
use crate::{
    KeyPair, Result, San, Sans, err, hex, oid, pem, random_serial, serial_to_decimal, sha256,
};

/// TBSCertificate for encoding (x509-cert does not allow building it directly).
#[derive(Sequence)]
struct TbsOut {
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT")]
    version: u8,
    serial: SerialNumber,
    signature: AlgorithmIdentifierOwned,
    issuer: Name,
    validity: Validity,
    subject: Name,
    spki: SubjectPublicKeyInfoOwned,
    #[asn1(context_specific = "3", tag_mode = "EXPLICIT")]
    extensions: Vec<Extension>,
}

/// Signed structure (certificate, CSR, CRL): content, algorithm, signature.
#[derive(Sequence)]
pub(crate) struct Signed {
    pub(crate) tbs: Any,
    pub(crate) alg: AlgorithmIdentifierOwned,
    pub(crate) sig: BitString,
}

/// Signs a DER-encoded structure and wraps it.
pub(crate) fn sign_der(key: &KeyPair, tbs_der: &[u8]) -> Result<Vec<u8>> {
    let sig = key.sign(tbs_der)?;
    let signed = Signed {
        tbs: Any::from_der(tbs_der)?,
        alg: key.signature_algorithm(),
        sig: BitString::from_bytes(&sig)?,
    };
    Ok(signed.to_der()?)
}

/// Verifies the signature of a signed structure with the public key `spki`.
pub(crate) fn verify_signed(der: &[u8], spki: &SubjectPublicKeyInfoOwned) -> Result<()> {
    let signed = Signed::from_der(der)?;
    let msg = signed.tbs.to_der()?;
    let sig = signed
        .sig
        .as_bytes()
        .ok_or_else(|| err("Invalid signature."))?;
    verify(spki, &signed.alg.oid, &msg, sig)
}

pub(crate) fn param_oid(alg: &AlgorithmIdentifierOwned) -> Option<ObjectIdentifier> {
    alg.parameters
        .as_ref()
        .and_then(|p| p.decode_as::<ObjectIdentifier>().ok())
}

pub(crate) fn verify(
    spki: &SubjectPublicKeyInfoOwned,
    sig_alg: &ObjectIdentifier,
    msg: &[u8],
    signature: &[u8],
) -> Result<()> {
    let alg: &'static dyn VerificationAlgorithm = match (spki.algorithm.oid, *sig_alg) {
        (oid::EC_PUBLIC_KEY, s) => match (param_oid(&spki.algorithm), s) {
            (Some(oid::SECP256R1), oid::ECDSA_SHA256) => &sig::ECDSA_P256_SHA256_ASN1,
            (Some(oid::SECP256R1), oid::ECDSA_SHA384) => &sig::ECDSA_P256_SHA384_ASN1,
            (Some(oid::SECP384R1), oid::ECDSA_SHA256) => &sig::ECDSA_P384_SHA256_ASN1,
            (Some(oid::SECP384R1), oid::ECDSA_SHA384) => &sig::ECDSA_P384_SHA384_ASN1,
            (Some(oid::SECP521R1), oid::ECDSA_SHA256) => &sig::ECDSA_P521_SHA256_ASN1,
            (Some(oid::SECP521R1), oid::ECDSA_SHA384) => &sig::ECDSA_P521_SHA384_ASN1,
            (Some(oid::SECP521R1), oid::ECDSA_SHA512) => &sig::ECDSA_P521_SHA512_ASN1,
            _ => return Err(err("Unsupported ECDSA signature algorithm.")),
        },
        (oid::RSA_ENCRYPTION, oid::RSA_SHA256) => &sig::RSA_PKCS1_2048_8192_SHA256,
        (oid::RSA_ENCRYPTION, oid::RSA_SHA384) => &sig::RSA_PKCS1_2048_8192_SHA384,
        (oid::RSA_ENCRYPTION, oid::RSA_SHA512) => &sig::RSA_PKCS1_2048_8192_SHA512,
        (oid::ED25519, oid::ED25519) => &sig::ED25519,
        (_, s) => {
            return Err(err(format!(
                "Unsupported signature algorithm ({}).",
                oid::signature_name(&s)
            )));
        }
    };
    UnparsedPublicKey::new(alg, spki.subject_public_key.raw_bytes())
        .verify(msg, signature)
        .map_err(|_| err("The signature is invalid."))
}

/// Subject Key Identifier: the leftmost 160 bits of the SHA-256 of the public key (RFC 7093).
pub(crate) fn key_id(spki: &SubjectPublicKeyInfoOwned) -> Vec<u8> {
    sha256(spki.subject_public_key.raw_bytes())[..20].to_vec()
}

fn ext<T: Encode>(id: ObjectIdentifier, critical: bool, value: &T) -> Result<Extension> {
    Ok(Extension {
        extn_id: id,
        critical,
        extn_value: OctetString::new(value.to_der()?)?,
    })
}

/// Issuer: certificate + private key.
pub struct CaSigner {
    cert: ParsedCert,
    key: KeyPair,
    key_id: Vec<u8>,
}

impl std::fmt::Debug for CaSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CaSigner({})", name_to_string(self.cert.subject()))
    }
}

impl CaSigner {
    /// Checks that key and certificate belong together and that the certificate is a CA.
    pub fn new(cert: ParsedCert, key: KeyPair) -> Result<Self> {
        if !key.matches_spki(&cert.spki().to_der()?) {
            return Err(err("Certificate and private key do not match."));
        }
        if !cert.is_ca() {
            return Err(err("The certificate is not a CA certificate."));
        }
        let key_id = cert.subject_key_id().unwrap_or_else(|| key_id(cert.spki()));
        Ok(Self { cert, key, key_id })
    }

    pub fn cert(&self) -> &ParsedCert {
        &self.cert
    }

    pub fn key(&self) -> &KeyPair {
        &self.key
    }

    pub fn into_key(self) -> KeyPair {
        self.key
    }

    pub(crate) fn key_id(&self) -> &[u8] {
        &self.key_id
    }

    fn issue(&self, tbs: TbsParts) -> Result<Vec<u8>> {
        build(
            &self.key,
            self.cert.subject().clone(),
            Some(&self.key_id),
            tbs,
        )
    }
}

struct TbsParts {
    subject: Name,
    spki: SubjectPublicKeyInfoOwned,
    not_before: i64,
    not_after: i64,
    extensions: Vec<Extension>,
}

fn build(
    signer: &KeyPair,
    issuer: Name,
    issuer_key_id: Option<&[u8]>,
    mut p: TbsParts,
) -> Result<Vec<u8>> {
    if p.not_after <= p.not_before {
        return Err(err("The end of the validity period is before its start."));
    }
    p.extensions.push(ext(
        oid::EXT_SUBJECT_KEY_ID,
        false,
        &SubjectKeyIdentifier(OctetString::new(key_id(&p.spki))?),
    )?);
    if let Some(id) = issuer_key_id {
        p.extensions.push(ext(
            oid::EXT_AUTHORITY_KEY_ID,
            false,
            &AuthorityKeyIdentifier {
                key_identifier: Some(OctetString::new(id)?),
                authority_cert_issuer: None,
                authority_cert_serial_number: None,
            },
        )?);
    }
    let tbs = TbsOut {
        version: 2,
        serial: SerialNumber::new(&random_serial()?)?,
        signature: signer.signature_algorithm(),
        issuer,
        validity: Validity::new(asn1_time(p.not_before)?, asn1_time(p.not_after)?),
        subject: p.subject,
        spki: p.spki,
        extensions: p.extensions,
    };
    sign_der(signer, &tbs.to_der()?)
}

fn ca_extensions(path_len: u8) -> Result<Vec<Extension>> {
    Ok(vec![
        ext(
            oid::EXT_KEY_USAGE,
            true,
            &KeyUsage(KeyUsages::KeyCertSign | KeyUsages::CRLSign),
        )?,
        ext(
            oid::EXT_BASIC_CONSTRAINTS,
            true,
            &BasicConstraints {
                ca: true,
                path_len_constraint: Some(path_len),
            },
        )?,
    ])
}

/// Self-signed root certificate (MaxPathLen 1).
pub fn create_root(
    key: &KeyPair,
    subject: Name,
    not_before: i64,
    not_after: i64,
) -> Result<Vec<u8>> {
    let parts = TbsParts {
        subject: subject.clone(),
        spki: key.spki()?,
        not_before,
        not_after,
        extensions: ca_extensions(1)?,
    };
    build(key, subject, None, parts)
}

/// Certificate for the ACME challenge `tls-alpn-01` – for tests.
pub fn create_challenge_cert(key: &KeyPair, name: &San, digest: &[u8]) -> Result<Vec<u8>> {
    let subject = crate::build_name("ACME", None, None)?;
    let parts = TbsParts {
        subject: subject.clone(),
        spki: key.spki()?,
        not_before: 0,
        not_after: i64::from(i32::MAX),
        extensions: vec![
            ext(
                oid::EXT_SUBJECT_ALT_NAME,
                false,
                &SubjectAltName(vec![name.to_general_name()?]),
            )?,
            ext(oid::EXT_ACME_IDENTIFIER, true, &OctetString::new(digest)?)?,
        ],
    };
    build(key, subject, None, parts)
}

/// Intermediate certificate (MaxPathLen 0), signed by `issuer`.
pub fn create_intermediate(
    issuer: &CaSigner,
    spki: SubjectPublicKeyInfoOwned,
    subject: Name,
    not_before: i64,
    not_after: i64,
) -> Result<Vec<u8>> {
    issuer.issue(TbsParts {
        subject,
        spki,
        not_before,
        not_after,
        extensions: ca_extensions(0)?,
    })
}

/// Allowed TLS roles of a leaf certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsUsage {
    Server,
    Client,
    /// Both, as step-ca issues by default.
    ServerAndClient,
}

/// Input for a leaf certificate.
#[derive(Debug, Clone)]
pub struct LeafSpec {
    pub common_name: String,
    pub sans: Sans,
    pub usage: TlsUsage,
    pub spki: SubjectPublicKeyInfoOwned,
    pub not_before: i64,
    pub not_after: i64,
    /// Identifies the provisioner in the certificate (as in step-ca).
    pub provisioner: Option<ProvisionerId>,
}

/// Public key (SubjectPublicKeyInfo).
pub type Spki = SubjectPublicKeyInfoOwned;

pub fn spki_to_der(spki: &Spki) -> Result<Vec<u8>> {
    Ok(spki.to_der()?)
}

/// step-ca extension (1.3.6.1.4.1.37476.9000.64.1): the provisioner
/// through which the certificate was issued.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvisionerId {
    /// step-ca type number (JWK 1, OIDC 2, ACME 6, X5C 7).
    pub kind: u8,
    pub name: String,
    /// `kid` (JWK) or client ID (OIDC).
    pub credential: String,
}

#[derive(Sequence)]
struct ProvisionerExt {
    kind: u8,
    name: OctetString,
    credential: OctetString,
}

/// Leaf certificate for TLS.
pub fn create_leaf(issuer: &CaSigner, spec: LeafSpec) -> Result<Vec<u8>> {
    if spec.common_name.is_empty() && spec.sans.is_empty() {
        return Err(err("Enter at least one name (SAN)."));
    }
    let mut usage: FlagSet<KeyUsages> = KeyUsages::DigitalSignature.into();
    if spec.spki.algorithm.oid == oid::RSA_ENCRYPTION {
        usage |= KeyUsages::KeyEncipherment;
    }
    let mut extensions = vec![
        ext(oid::EXT_KEY_USAGE, true, &KeyUsage(usage))?,
        ext(
            oid::EXT_EXTENDED_KEY_USAGE,
            false,
            &ExtendedKeyUsage(match spec.usage {
                TlsUsage::Server => vec![oid::KP_SERVER_AUTH],
                TlsUsage::Client => vec![oid::KP_CLIENT_AUTH],
                TlsUsage::ServerAndClient => vec![oid::KP_SERVER_AUTH, oid::KP_CLIENT_AUTH],
            }),
        )?,
    ];
    if !spec.sans.is_empty() {
        let names = spec
            .sans
            .0
            .iter()
            .map(San::to_general_name)
            .collect::<Result<Vec<_>>>()?;
        extensions.push(ext(
            oid::EXT_SUBJECT_ALT_NAME,
            spec.common_name.is_empty(),
            &SubjectAltName(names),
        )?);
    }
    if let Some(p) = &spec.provisioner {
        extensions.push(ext(
            oid::EXT_STEP_PROVISIONER,
            false,
            &ProvisionerExt {
                kind: p.kind,
                name: OctetString::new(p.name.as_bytes())?,
                credential: OctetString::new(p.credential.as_bytes())?,
            },
        )?);
    }
    let subject = crate::build_name(&spec.common_name, None, None)?;
    issuer.issue(TbsParts {
        subject,
        spki: spec.spki,
        not_before: spec.not_before,
        not_after: spec.not_after,
        extensions,
    })
}

/// Renews a certificate: same content, new serial number and validity,
/// optionally with a new key.
pub fn renew_leaf(
    issuer: &CaSigner,
    old: &ParsedCert,
    new_key: Option<SubjectPublicKeyInfoOwned>,
    not_before: i64,
    not_after: i64,
) -> Result<Vec<u8>> {
    // The key identifiers are recomputed.
    let extensions = old
        .cert
        .tbs_certificate()
        .extensions()
        .into_iter()
        .flatten()
        .filter(|e| e.extn_id != oid::EXT_SUBJECT_KEY_ID && e.extn_id != oid::EXT_AUTHORITY_KEY_ID)
        .cloned()
        .collect();
    issuer.issue(TbsParts {
        subject: old.subject().clone(),
        spki: new_key.unwrap_or_else(|| old.spki().clone()),
        not_before,
        not_after,
        extensions,
    })
}

/// Checks whether `cert` was issued by `issuer` (name and signature).
pub fn verify_issued_by(cert: &ParsedCert, issuer: &ParsedCert) -> Result<()> {
    if cert.issuer().to_der()? != issuer.subject().to_der()? {
        return Err(err(
            "The issuer of the certificate does not match the CA certificate.",
        ));
    }
    verify_signed(cert.der(), issuer.spki())
}

/// A parsed certificate with its DER.
#[derive(Debug, Clone)]
pub struct ParsedCert {
    der: Vec<u8>,
    cert: Certificate,
}

/// Display data of a certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    pub common_name: String,
    /// Serial number in hexadecimal (like Go's `Text(16)`).
    pub serial_hex: String,
    /// Serial number in decimal.
    pub serial: String,
    pub not_before: i64,
    pub not_after: i64,
    /// SHA-256 of the DER, lowercase hex.
    pub fingerprint: String,
    pub key_algorithm: String,
    pub signature_algorithm: String,
    pub sans: Vec<String>,
    pub is_ca: bool,
}

impl ParsedCert {
    pub fn from_der(der: &[u8]) -> Result<Self> {
        let cert =
            Certificate::from_der(der).map_err(|e| err(format!("Invalid certificate: {e}")))?;
        Ok(Self {
            der: der.to_vec(),
            cert,
        })
    }

    /// First certificate from PEM.
    pub fn from_pem(text: &str) -> Result<Self> {
        let b = pem::find(text, |l| l == "CERTIFICATE")?
            .ok_or_else(|| err("No certificate (PEM) found."))?;
        Self::from_der(&b.der)
    }

    /// All certificates from PEM.
    pub fn all_from_pem(text: &str) -> Result<Vec<Self>> {
        pem::parse_all(text)?
            .into_iter()
            .filter(|b| b.label == "CERTIFICATE")
            .map(|b| Self::from_der(&b.der))
            .collect()
    }

    pub fn der(&self) -> &[u8] {
        &self.der
    }

    pub fn to_pem(&self) -> String {
        pem::encode("CERTIFICATE", &self.der)
    }

    pub fn subject(&self) -> &Name {
        self.cert.tbs_certificate().subject()
    }

    pub fn issuer(&self) -> &Name {
        self.cert.tbs_certificate().issuer()
    }

    pub fn spki(&self) -> &SubjectPublicKeyInfoOwned {
        self.cert.tbs_certificate().subject_public_key_info()
    }

    /// Public key as SubjectPublicKeyInfo (DER).
    pub fn spki_der(&self) -> Result<Vec<u8>> {
        Ok(self.spki().to_der()?)
    }

    /// Serial number as big-endian bytes without leading zeros.
    pub fn serial_bytes(&self) -> Vec<u8> {
        let b = self.cert.tbs_certificate().serial_number().as_bytes();
        let start = b
            .iter()
            .position(|&x| x != 0)
            .unwrap_or(b.len().saturating_sub(1));
        b[start..].to_vec()
    }

    pub fn not_before(&self) -> i64 {
        unix(&self.cert.tbs_certificate().validity().not_before)
    }

    pub fn not_after(&self) -> i64 {
        unix(&self.cert.tbs_certificate().validity().not_after)
    }

    fn extension(&self, id: ObjectIdentifier) -> Option<&Extension> {
        self.cert
            .tbs_certificate()
            .extensions()?
            .iter()
            .find(|e| e.extn_id == id)
    }

    pub fn is_ca(&self) -> bool {
        self.extension(oid::EXT_BASIC_CONSTRAINTS)
            .and_then(|e| BasicConstraints::from_der(e.extn_value.as_bytes()).ok())
            .is_some_and(|bc| bc.ca)
    }

    pub fn subject_key_id(&self) -> Option<Vec<u8>> {
        self.extension(oid::EXT_SUBJECT_KEY_ID)
            .and_then(|e| SubjectKeyIdentifier::from_der(e.extn_value.as_bytes()).ok())
            .map(|s| s.0.as_bytes().to_vec())
    }

    pub fn sans(&self) -> Vec<San> {
        self.extension(oid::EXT_SUBJECT_ALT_NAME)
            .and_then(|e| SubjectAltName::from_der(e.extn_value.as_bytes()).ok())
            .map(|s| s.0.iter().filter_map(San::from_general_name).collect())
            .unwrap_or_default()
    }

    /// Provisioner through which the certificate was issued.
    pub fn provisioner(&self) -> Option<ProvisionerId> {
        let e = self.extension(oid::EXT_STEP_PROVISIONER)?;
        let p = ProvisionerExt::from_der(e.extn_value.as_bytes()).ok()?;
        let text = |o: &OctetString| String::from_utf8_lossy(o.as_bytes()).into_owned();
        Some(ProvisionerId {
            kind: p.kind,
            name: text(&p.name),
            credential: text(&p.credential),
        })
    }

    /// Content of the acmeIdentifier extension; it must be critical.
    pub fn acme_identifier(&self) -> Option<Vec<u8>> {
        let e = self
            .extension(oid::EXT_ACME_IDENTIFIER)
            .filter(|e| e.critical)?;
        let digest = OctetString::from_der(e.extn_value.as_bytes()).ok()?;
        Some(digest.as_bytes().to_vec())
    }

    /// According to the certificate, the key may sign.
    pub fn may_sign(&self) -> bool {
        self.extension(oid::EXT_KEY_USAGE)
            .and_then(|e| KeyUsage::from_der(e.extn_value.as_bytes()).ok())
            .is_some_and(|u| u.digital_signature())
    }

    pub fn is_self_signed(&self) -> bool {
        self.subject() == self.issuer() && verify_signed(&self.der, self.spki()).is_ok()
    }

    pub fn info(&self) -> CertInfo {
        let serial = self.serial_bytes();
        let mut serial_hex = hex(&serial);
        if serial_hex.len() > 1 && serial_hex.starts_with('0') {
            serial_hex.remove(0);
        }
        CertInfo {
            subject: name_to_string(self.subject()),
            issuer: name_to_string(self.issuer()),
            common_name: common_name(self.subject()),
            serial_hex,
            serial: serial_to_decimal(&serial),
            not_before: self.not_before(),
            not_after: self.not_after(),
            fingerprint: hex(&sha256(&self.der)),
            key_algorithm: key_algorithm(self.spki()),
            signature_algorithm: oid::signature_name(&self.cert.signature_algorithm().oid),
            sans: self.sans().iter().map(ToString::to_string).collect(),
            is_ca: self.is_ca(),
        }
    }
}

#[derive(Sequence)]
pub(crate) struct RsaPublicKey<'a> {
    pub(crate) modulus: UintRef<'a>,
    pub(crate) exponent: UintRef<'a>,
}

/// Key description: `ECDSA P-256`, `RSA 3072`, `Ed25519`.
pub(crate) fn key_algorithm(spki: &SubjectPublicKeyInfoOwned) -> String {
    match spki.algorithm.oid {
        oid::EC_PUBLIC_KEY => match param_oid(&spki.algorithm) {
            Some(oid::SECP256R1) => "ECDSA P-256".into(),
            Some(oid::SECP384R1) => "ECDSA P-384".into(),
            Some(oid::SECP521R1) => "ECDSA P-521".into(),
            _ => "ECDSA".into(),
        },
        oid::RSA_ENCRYPTION => match RsaPublicKey::from_der(spki.subject_public_key.raw_bytes()) {
            Ok(k) => {
                let n = k.modulus.as_bytes();
                let bits = n
                    .first()
                    .map_or(0, |b| (n.len() - 1) * 8 + (8 - b.leading_zeros() as usize));
                format!("RSA {bits}")
            }
            Err(_) => "RSA".into(),
        },
        oid::ED25519 => "Ed25519".into(),
        other => other.to_string(),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{KeyType, build_name};

    pub(crate) fn test_ca(ty: KeyType) -> (ParsedCert, CaSigner) {
        let now = 1_700_000_000;
        let root_key = KeyPair::generate(ty).expect("root key");
        let root = ParsedCert::from_der(
            &create_root(
                &root_key,
                build_name("Test Root CA", Some("Test"), Some("DE")).expect("name"),
                now,
                now + 86400 * 3650,
            )
            .expect("Root"),
        )
        .expect("parse");
        let root_signer = CaSigner::new(root.clone(), root_key).expect("signer");
        let int_key = KeyPair::generate(ty).expect("intermediate key");
        let int = ParsedCert::from_der(
            &create_intermediate(
                &root_signer,
                int_key.spki().expect("spki"),
                build_name("Test Intermediate CA", Some("Test"), Some("DE")).expect("name"),
                now,
                now + 86400 * 1825,
            )
            .expect("Intermediate"),
        )
        .expect("parse");
        verify_issued_by(&int, &root).expect("chain");
        (root, CaSigner::new(int, int_key).expect("signer"))
    }

    #[test]
    fn chain_for_all_key_types() {
        for ty in KeyType::ALL {
            let (root, int) = test_ca(ty);
            assert!(root.is_self_signed());
            assert!(root.is_ca() && int.cert().is_ca());
            let leaf_key = KeyPair::generate(KeyType::EcP256).expect("key");
            let leaf = ParsedCert::from_der(
                &create_leaf(
                    &int,
                    LeafSpec {
                        common_name: "app.example.com".into(),
                        sans: Sans::parse(&[
                            "app.example.com",
                            "10.0.0.1",
                            "a@b.de",
                            "spiffe://x/y",
                        ])
                        .expect("sans"),
                        usage: TlsUsage::ServerAndClient,
                        spki: leaf_key.spki().expect("spki"),
                        not_before: 1_700_000_000,
                        not_after: 1_700_086_400,
                        provisioner: Some(ProvisionerId {
                            kind: 1,
                            name: "büro".into(),
                            credential: "kid".into(),
                        }),
                    },
                )
                .expect("Leaf"),
            )
            .expect("parse");
            assert!(leaf.may_sign() && !root.may_sign());
            assert_eq!(leaf.provisioner().expect("provisioner").name, "büro");
            let new_key = KeyPair::generate(KeyType::EcP256).expect("key");
            let renewed = ParsedCert::from_der(
                &renew_leaf(
                    &int,
                    &leaf,
                    Some(new_key.spki().expect("spki")),
                    1_700_050_000,
                    1_700_136_400,
                )
                .expect("renew"),
            )
            .expect("parse");
            verify_issued_by(&renewed, int.cert()).expect("signed");
            assert_eq!(renewed.sans(), leaf.sans());
            assert_eq!(renewed.provisioner(), leaf.provisioner());
            assert_ne!(renewed.serial_bytes(), leaf.serial_bytes());
            assert_ne!(renewed.subject_key_id(), leaf.subject_key_id());
            assert!(new_key.matches_spki(&renewed.spki_der().expect("spki")));
            verify_issued_by(&leaf, int.cert()).expect("signed");
            assert!(verify_issued_by(&leaf, &root).is_err());
            let info = leaf.info();
            assert_eq!(info.subject, "CN=app.example.com");
            assert_eq!(info.issuer, "CN=Test Intermediate CA,O=Test,C=DE");
            assert_eq!(
                info.sans,
                ["app.example.com", "10.0.0.1", "a@b.de", "spiffe://x/y"]
            );
            assert_eq!(info.key_algorithm, "ECDSA P-256");
            assert_eq!(info.not_after - info.not_before, 86400);
            assert!(!info.is_ca);
            assert_eq!(leaf.serial_bytes().len(), 16);
            let ri = root.info();
            assert_eq!(
                ri.key_algorithm,
                match ty {
                    KeyType::EcP256 => "ECDSA P-256",
                    KeyType::EcP384 => "ECDSA P-384",
                    KeyType::Rsa2048 => "RSA 2048",
                    KeyType::Rsa3072 => "RSA 3072",
                    KeyType::Rsa4096 => "RSA 4096",
                    KeyType::Ed25519 => "Ed25519",
                }
            );
            assert_eq!(
                ParsedCert::from_pem(&root.to_pem()).expect("pem").der(),
                root.der()
            );
        }
    }

    #[test]
    fn signer_rejects_wrong_key() {
        let (root, _) = test_ca(KeyType::EcP256);
        assert!(CaSigner::new(root, KeyPair::generate(KeyType::EcP256).expect("k")).is_err());
    }

    #[test]
    fn dates_after_2049_use_generalized_time() {
        let key = KeyPair::generate(KeyType::EcP256).expect("k");
        let far = 2_600_000_000; // 2052
        let der = create_root(
            &key,
            build_name("X", None, None).expect("n"),
            1_700_000_000,
            far,
        )
        .expect("root");
        assert_eq!(ParsedCert::from_der(&der).expect("parse").not_after(), far);
    }
}
