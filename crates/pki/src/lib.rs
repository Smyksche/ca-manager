//! PKI basics for CA Manager: keys, certificates, CSRs, CRLs and
//! the encryption of stored secrets.
//!
//! Cryptography comes from aws-lc-rs, the ASN.1 structures from x509-cert.
//! Times are Unix seconds (UTC).

mod cert;
mod crl;
mod csr;
pub mod jose;
mod key;
mod legacy;
mod name;
mod oid;
pub mod pem;
mod secretbox;
pub mod ssh;
mod transfer;
mod util;

pub use cert::{
    CaSigner, CertInfo, LeafSpec, ParsedCert, ProvisionerId, Spki, TlsUsage, create_challenge_cert,
    create_intermediate, create_leaf, create_root, renew_leaf, spki_to_der, verify_issued_by,
};
pub use crl::{CrlEntry, CrlInfo, create_crl, parse_crl};
pub use csr::{Csr, create_csr, parse_csr, parse_csr_der};
pub use key::{KeyPair, KeyType, parse_private_key_pem, private_key_pem};
pub use name::{San, Sans, build_name, dns_to_ascii};
pub use secretbox::{KEY_LEN, SecretBox, create_key_file, decode_key, generate_key, read_key_file};
pub use transfer::{TransferKey, seal_for};
pub use util::{
    base64url, constant_time_eq, decimal_to_bytes, hex, hmac_sha256, random_bytes, random_serial,
    serial_to_decimal, sha256,
};

use std::fmt;

/// Error with a message that can be shown to users.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

impl From<der::Error> for Error {
    fn from(e: der::Error) -> Self {
        Self(format!("ASN.1 error: {e}"))
    }
}

impl From<aws_lc_rs::error::Unspecified> for Error {
    fn from(_: aws_lc_rs::error::Unspecified) -> Self {
        Self("Cryptographic error.".into())
    }
}

pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn err(msg: impl Into<String>) -> Error {
    Error(msg.into())
}
