//! Certificate Revocation Lists (v2).

use der::asn1::OctetString;
use der::{Decode, Encode};
use x509_cert::Version;
use x509_cert::certificate::Rfc5280;
use x509_cert::crl::{CertificateList, RevokedCert, TbsCertList};
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::AuthorityKeyIdentifier;
use x509_cert::serial_number::SerialNumber;

use crate::cert::sign_der;
use crate::util::{asn1_time, unix};
use crate::{CaSigner, Result, err, oid};

/// A revoked certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrlEntry {
    /// Serial number, big-endian without leading zeros.
    pub serial: Vec<u8>,
    pub revoked_at: i64,
    /// RFC 5280 reason (0 = unspecified).
    pub reason_code: u8,
}

/// Content of a CRL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrlInfo {
    pub number: Option<u64>,
    pub this_update: i64,
    pub next_update: Option<i64>,
    pub entries: Vec<CrlEntry>,
}

fn reason_ext(code: u8) -> Result<Extension> {
    // ENUMERATED { code }
    Ok(Extension {
        extn_id: oid::EXT_CRL_REASON,
        critical: false,
        extn_value: OctetString::new(vec![0x0a, 0x01, code])?,
    })
}

/// Creates a CRL signed by the issuer.
pub fn create_crl(
    signer: &CaSigner,
    number: u64,
    this_update: i64,
    next_update: i64,
    entries: &[CrlEntry],
) -> Result<Vec<u8>> {
    let mut revoked = Vec::with_capacity(entries.len());
    for e in entries {
        let mut serial = e.serial.clone();
        if serial.first().is_some_and(|b| b & 0x80 != 0) {
            serial.insert(0, 0);
        }
        let ext = if e.reason_code == 0 {
            None
        } else {
            Some(vec![reason_ext(e.reason_code)?])
        };
        revoked.push(RevokedCert {
            serial_number: SerialNumber::new(&serial)?,
            revocation_date: asn1_time(e.revoked_at)?,
            crl_entry_extensions: ext,
        });
    }
    let aki = AuthorityKeyIdentifier {
        key_identifier: Some(OctetString::new(signer.key_id())?),
        authority_cert_issuer: None,
        authority_cert_serial_number: None,
    };
    let tbs: TbsCertList = TbsCertList {
        version: Version::V2,
        signature: signer.key().signature_algorithm(),
        issuer: signer.cert().subject().clone(),
        this_update: asn1_time(this_update)?,
        next_update: Some(asn1_time(next_update)?),
        revoked_certificates: (!revoked.is_empty()).then_some(revoked),
        crl_extensions: Some(vec![
            Extension {
                extn_id: oid::EXT_AUTHORITY_KEY_ID,
                critical: false,
                extn_value: OctetString::new(aki.to_der()?)?,
            },
            Extension {
                extn_id: oid::EXT_CRL_NUMBER,
                critical: false,
                extn_value: OctetString::new(number.to_der()?)?,
            },
        ]),
    };
    sign_der(signer.key(), &tbs.to_der()?)
}

/// Reads a CRL (DER). The signature is not verified.
pub fn parse_crl(der: &[u8]) -> Result<CrlInfo> {
    let crl =
        CertificateList::<Rfc5280>::from_der(der).map_err(|e| err(format!("Invalid CRL: {e}")))?;
    let tbs = crl.tbs_cert_list;
    let number = tbs
        .crl_extensions
        .iter()
        .flatten()
        .find(|e| e.extn_id == oid::EXT_CRL_NUMBER)
        .and_then(|e| u64::from_der(e.extn_value.as_bytes()).ok());
    let entries = tbs
        .revoked_certificates
        .unwrap_or_default()
        .into_iter()
        .map(|r| {
            let reason_code = r
                .crl_entry_extensions
                .iter()
                .flatten()
                .find(|e| e.extn_id == oid::EXT_CRL_REASON)
                .and_then(|e| match e.extn_value.as_bytes() {
                    [0x0a, 0x01, c] => Some(*c),
                    _ => None,
                })
                .unwrap_or(0);
            let b = r.serial_number.as_bytes();
            let start = b
                .iter()
                .position(|&x| x != 0)
                .unwrap_or(b.len().saturating_sub(1));
            CrlEntry {
                serial: b[start..].to_vec(),
                revoked_at: unix(&r.revocation_date),
                reason_code,
            }
        })
        .collect();
    Ok(CrlInfo {
        number,
        this_update: unix(&tbs.this_update),
        next_update: tbs.next_update.as_ref().map(unix),
        entries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::KeyType;
    use crate::cert::tests::test_ca;

    #[test]
    fn create_and_parse() {
        let (_, int) = test_ca(KeyType::EcP256);
        let entries = vec![
            CrlEntry {
                serial: vec![0x81, 0x02],
                revoked_at: 1_700_000_100,
                reason_code: 1,
            },
            CrlEntry {
                serial: vec![0x05],
                revoked_at: 1_700_000_200,
                reason_code: 0,
            },
        ];
        let der = create_crl(&int, 7, 1_700_000_000, 1_700_086_400, &entries).expect("crl");
        crate::cert::verify_signed(&der, int.cert().spki()).expect("signature");
        let info = parse_crl(&der).expect("parse");
        assert_eq!(info.number, Some(7));
        assert_eq!(info.this_update, 1_700_000_000);
        assert_eq!(info.next_update, Some(1_700_086_400));
        assert_eq!(info.entries, entries);
        let empty =
            parse_crl(&create_crl(&int, 8, 1_700_000_000, 1_700_086_400, &[]).expect("crl"))
                .expect("parse");
        assert!(empty.entries.is_empty());
    }
}
