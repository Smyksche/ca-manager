//! Object IDs in use.

use der::asn1::ObjectIdentifier as Oid;

pub const EC_PUBLIC_KEY: Oid = Oid::new_unwrap("1.2.840.10045.2.1");
pub const SECP256R1: Oid = Oid::new_unwrap("1.2.840.10045.3.1.7");
pub const SECP384R1: Oid = Oid::new_unwrap("1.3.132.0.34");
pub const SECP521R1: Oid = Oid::new_unwrap("1.3.132.0.35");
pub const RSA_ENCRYPTION: Oid = Oid::new_unwrap("1.2.840.113549.1.1.1");
pub const ED25519: Oid = Oid::new_unwrap("1.3.101.112");

pub const ECDSA_SHA256: Oid = Oid::new_unwrap("1.2.840.10045.4.3.2");
pub const ECDSA_SHA384: Oid = Oid::new_unwrap("1.2.840.10045.4.3.3");
pub const ECDSA_SHA512: Oid = Oid::new_unwrap("1.2.840.10045.4.3.4");
pub const RSA_SHA256: Oid = Oid::new_unwrap("1.2.840.113549.1.1.11");
pub const RSA_SHA384: Oid = Oid::new_unwrap("1.2.840.113549.1.1.12");
pub const RSA_SHA512: Oid = Oid::new_unwrap("1.2.840.113549.1.1.13");
pub const RSA_PSS: Oid = Oid::new_unwrap("1.2.840.113549.1.1.10");
pub const RSA_SHA1: Oid = Oid::new_unwrap("1.2.840.113549.1.1.5");
pub const ECDSA_SHA1: Oid = Oid::new_unwrap("1.2.840.10045.4.1");

pub const AT_COMMON_NAME: Oid = Oid::new_unwrap("2.5.4.3");
pub const AT_COUNTRY: Oid = Oid::new_unwrap("2.5.4.6");
pub const AT_ORGANIZATION: Oid = Oid::new_unwrap("2.5.4.10");

pub const EXT_SUBJECT_KEY_ID: Oid = Oid::new_unwrap("2.5.29.14");
pub const EXT_KEY_USAGE: Oid = Oid::new_unwrap("2.5.29.15");
pub const EXT_SUBJECT_ALT_NAME: Oid = Oid::new_unwrap("2.5.29.17");
pub const EXT_BASIC_CONSTRAINTS: Oid = Oid::new_unwrap("2.5.29.19");
pub const EXT_CRL_NUMBER: Oid = Oid::new_unwrap("2.5.29.20");
pub const EXT_CRL_REASON: Oid = Oid::new_unwrap("2.5.29.21");
pub const EXT_AUTHORITY_KEY_ID: Oid = Oid::new_unwrap("2.5.29.35");
pub const EXT_EXTENDED_KEY_USAGE: Oid = Oid::new_unwrap("2.5.29.37");

/// acmeIdentifier (RFC 8737) in the certificate for `tls-alpn-01`.
pub const EXT_ACME_IDENTIFIER: Oid = Oid::new_unwrap("1.3.6.1.5.5.7.1.31");
pub const EXT_STEP_PROVISIONER: Oid = Oid::new_unwrap("1.3.6.1.4.1.37476.9000.64.1");

pub const KP_SERVER_AUTH: Oid = Oid::new_unwrap("1.3.6.1.5.5.7.3.1");
pub const KP_CLIENT_AUTH: Oid = Oid::new_unwrap("1.3.6.1.5.5.7.3.2");

pub const EXTENSION_REQUEST: Oid = Oid::new_unwrap("1.2.840.113549.1.9.14");

/// Name of a signature algorithm as in Go (`x509.SignatureAlgorithm.String()`).
pub fn signature_name(oid: &Oid) -> String {
    match *oid {
        ECDSA_SHA256 => "ECDSA-SHA256".into(),
        ECDSA_SHA384 => "ECDSA-SHA384".into(),
        ECDSA_SHA512 => "ECDSA-SHA512".into(),
        ECDSA_SHA1 => "ECDSA-SHA1".into(),
        RSA_SHA256 => "SHA256-RSA".into(),
        RSA_SHA384 => "SHA384-RSA".into(),
        RSA_SHA512 => "SHA512-RSA".into(),
        RSA_SHA1 => "SHA1-RSA".into(),
        RSA_PSS => "RSA-PSS".into(),
        ED25519 => "Ed25519".into(),
        other => other.to_string(),
    }
}
