//! Issue, list and revoke certificates; CRL.

use std::collections::BTreeMap;
use std::time::Duration;

use ca_pki::{CrlEntry, KeyPair, KeyType, ParsedCert, San, Sans, pem};
use ca_protocol::*;

use crate::ca::Ca;
use crate::db::{self, CertQuery, CertRow, CrlRow};
use crate::provisioners::{Kind, Limits};
use crate::sign::{Issued, Order, secs};
use crate::{Inner, R, internal, invalid, now};

/// Valid RFC 5280 revocation reasons.
pub(crate) const REASONS: [u8; 9] = [0, 1, 2, 3, 4, 5, 6, 9, 10];

fn item_not_found() -> NodeError {
    NodeError::new(ErrorCode::ItemNotFound, "Certificate not found.")
}

/// Serial number in decimal; also accepts hexadecimal with `:` separators.
pub(crate) fn normalize_serial(s: &str) -> Option<String> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if s.bytes().all(|b| b.is_ascii_digit()) {
        let t = s.trim_start_matches('0');
        return Some(if t.is_empty() { "0".into() } else { t.into() });
    }
    let hex: String = s
        .chars()
        .filter(|c| !matches!(c, ':' | ' ' | '-'))
        .collect();
    let hex = hex.strip_prefix("0x").unwrap_or(&hex);
    if hex.is_empty() || hex.len() > 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let padded = if hex.len() % 2 == 1 {
        format!("0{hex}")
    } else {
        hex.to_string()
    };
    let bytes: Option<Vec<u8>> = (0..padded.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&padded[i..i + 2], 16).ok())
        .collect();
    Some(ca_pki::serial_to_decimal(&bytes?))
}

pub(crate) fn parse_reason(code: i64) -> R<u8> {
    u8::try_from(code)
        .ok()
        .filter(|c| REASONS.contains(c))
        .ok_or_else(|| invalid(format!("Unknown revocation reason {code}.")))
}

/// Status of a certificate.
pub(crate) fn status(revoked: bool, not_after: i64, t: i64) -> CertStatus {
    match () {
        () if revoked => CertStatus::Revoked,
        () if not_after <= t => CertStatus::Expired,
        () => CertStatus::Valid,
    }
}

fn view(row: &CertRow, t: i64, with_pem: bool) -> R<IssuedCert> {
    let cert = ParsedCert::from_der(&row.der).map_err(|e| internal(e.to_string()))?;
    let info = cert.info();
    let mut out = IssuedCert {
        serial: info.serial,
        serial_hex: info.serial_hex,
        common_name: info.common_name,
        subject: info.subject,
        issuer: info.issuer,
        dns_names: Vec::new(),
        ip_addresses: Vec::new(),
        email_addresses: Vec::new(),
        uris: Vec::new(),
        not_before: Timestamp(info.not_before),
        not_after: Timestamp(info.not_after),
        key_algorithm: info.key_algorithm,
        provisioner: (!row.provisioner.is_empty()).then(|| ProvisionerRef {
            id: row.provisioner_id.clone(),
            name: row.provisioner.clone(),
            kind: cert
                .provisioner()
                .and_then(|p| Kind::from_number(p.kind))
                .map(|k| k.as_str().to_string())
                .unwrap_or_default(),
        }),
        revocation: row.revoked_at.map(|at| Revocation {
            revoked_at: Timestamp(at),
            reason_code: row.reason_code.unwrap_or(0),
            reason: row.reason.clone().unwrap_or_default(),
            acme: row.revoked_acme,
        }),
        pem: with_pem.then(|| cert.to_pem()),
        status: status(row.revoked_at.is_some(), info.not_after, t),
        internal: false,
    };
    for san in cert.sans() {
        match san {
            San::Dns(d) => out.dns_names.push(d),
            San::Ip(ip) => out.ip_addresses.push(ip.to_string()),
            San::Email(e) => out.email_addresses.push(e),
            San::Uri(u) => out.uris.push(u),
        }
    }
    Ok(out)
}

pub(crate) fn search_text(c: &ParsedCert, provisioner: &str) -> String {
    let i = c.info();
    let mut parts = vec![
        i.common_name,
        i.subject,
        i.serial,
        i.serial_hex,
        provisioner.to_string(),
    ];
    parts.extend(i.sans);
    parts.join("\n").to_lowercase()
}

pub(crate) fn parse_validity(s: &str) -> R<Option<Duration>> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(None);
    }
    match parse_duration(s) {
        Some(d) if !d.is_zero() => Ok(Some(d)),
        _ => Err(invalid(format!("Invalid lifetime “{s}” (example: 720h)."))),
    }
}

/// Regenerates the CRL if it is enabled and due (or `force`).
pub(crate) fn refresh_crl(ca: &Ca, _inner: &Inner, force: bool) -> R<()> {
    let cfg = ca.config()?;
    if !cfg.crl.enabled {
        return Ok(());
    }
    let Ok(signer) = ca.signer() else {
        return Ok(());
    };
    let d = cfg.durations()?;
    let t = now();
    let current = ca.with_db(db::get_crl)?;
    let renew = i64::try_from(d.crl_renew.as_secs()).unwrap_or(i64::MAX);
    if !force
        && current
            .as_ref()
            .is_some_and(|c| t < c.this_update.saturating_add(renew) && t < c.next_update)
    {
        return Ok(());
    }
    let entries = ca
        .with_db(|c| db::revoked_for_crl(c, t))?
        .into_iter()
        .filter_map(|(serial, at, code)| {
            Some(CrlEntry {
                serial: ca_pki::decimal_to_bytes(&serial)?,
                revoked_at: at,
                reason_code: code,
            })
        })
        .collect::<Vec<_>>();
    let number = current.map_or(1, |c| c.number + 1);
    let next_update = t + i64::try_from(d.crl_cache.as_secs()).unwrap_or(86400);
    let der = ca_pki::create_crl(&signer, number, t, next_update, &entries)
        .map_err(|e| internal(e.to_string()))?;
    ca.with_db(|c| {
        db::set_crl(
            c,
            &CrlRow {
                number,
                der: der.clone(),
                this_update: t,
                next_update,
            },
        )
    })?;
    ca.public
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .crl = Some(der);
    ca.log.info(
        "CRL generated",
        &[
            ("number", &number.to_string()),
            ("entries", &entries.len().to_string()),
        ],
    );
    Ok(())
}

impl Inner {
    pub(crate) fn list_certs(&self, req: ListCerts) -> R<CertList> {
        let ca = self.ca(&req.id)?;
        let t = now();
        let q = req.query.trim().to_lowercase();
        let mut terms = Vec::new();
        if !q.is_empty() {
            let ns: String = q
                .chars()
                .filter(|c| !matches!(c, ':' | ' ' | '-'))
                .collect();
            terms.push(q.clone());
            if !ns.is_empty() && ns != q {
                terms.push(ns);
            }
        }
        let limit = if req.limit == 0 || req.limit > 500 {
            50
        } else {
            req.limit
        };
        let query = CertQuery {
            terms,
            status: req.status,
            now: t,
            offset: req.offset,
            limit,
        };
        let ((rows, total), (valid, expired, revoked)) =
            ca.with_db(|c| Ok((db::list_certs(c, &query)?, db::cert_counts(c, t)?)))?;
        let items = rows
            .iter()
            .map(|r| view(r, t, false))
            .collect::<R<Vec<_>>>()?;
        let mut counts = BTreeMap::new();
        for (k, v) in [("valid", valid), ("expired", expired), ("revoked", revoked)] {
            if v > 0 {
                counts.insert(k.to_string(), v);
            }
        }
        Ok(CertList {
            items,
            total,
            counts,
        })
    }

    pub(crate) fn get_cert(&self, req: GetCert) -> R<IssuedCert> {
        let ca = self.ca(&req.id)?;
        let serial = normalize_serial(&req.serial).ok_or_else(item_not_found)?;
        let row = ca
            .with_db(|c| db::get_cert(c, &serial))?
            .ok_or_else(item_not_found)?;
        view(&row, now(), true)
    }

    pub(crate) fn issue(&self, req: IssueCert) -> R<IssueResult> {
        let ca = self.ca(&req.id)?;
        let input = req.input;
        let validity = parse_validity(&input.validity)?;
        let (common_name, sans, spki, key_algorithm, key) = if input.csr.trim().is_empty() {
            let mut sans: Vec<String> = Vec::new();
            for s in &input.sans {
                let s = s.trim();
                if !s.is_empty() && !sans.iter().any(|x| x.eq_ignore_ascii_case(s)) {
                    sans.push(s.to_string());
                }
            }
            let mut cn = input.common_name.trim().to_string();
            if cn.is_empty() {
                cn = sans.first().cloned().unwrap_or_default();
            }
            if sans.is_empty() {
                if cn.is_empty() {
                    return Err(invalid("Enter at least one name (SAN)."));
                }
                sans.push(cn.clone());
            }
            if sans.len() > 100 {
                return Err(invalid("No more than 100 SANs."));
            }
            if !input.key_password.is_empty() && input.key_password.chars().count() < 8 {
                return Err(invalid(
                    "The key password must be at least 8 characters long.",
                ));
            }
            let kt = if input.key_type.is_empty() {
                "EC-P256"
            } else {
                input.key_type.as_str()
            };
            let kt: KeyType = kt
                .parse()
                .map_err(|_| invalid(format!("Unknown key type “{kt}”.")))?;
            let sans = Sans::parse(&sans).map_err(|e| invalid(e.0))?;
            ca.signer()?; // check before generating the key
            let key = KeyPair::generate(kt).map_err(|e| internal(e.to_string()))?;
            let spki = key.spki().map_err(|e| internal(e.to_string()))?;
            (cn, sans, spki, kt.as_str().to_string(), Some(key))
        } else {
            if !input.csr.contains("CERTIFICATE REQUEST") {
                return Err(invalid("The CSR is not a PEM-encoded certificate request."));
            }
            let csr = ca_pki::parse_csr(&input.csr).map_err(|e| invalid(e.0))?;
            if csr.sans.is_empty() {
                return Err(invalid(
                    "The CSR contains no subject alternative names (DNS, IP, email or URI). Only certificates with SANs are issued.",
                ));
            }
            (
                csr.common_name,
                Sans(csr.sans),
                csr.spki,
                csr.key_algorithm,
                None,
            )
        };

        let t = now();
        let Issued { cert, row, signer } = self.sign(
            &ca,
            Order {
                common_name,
                sans,
                spki,
                key_algorithm,
                not_before: None,
                not_after: validity.map(|d| t.saturating_add(secs(d))),
                limits: Limits::new(&ca.config()?, None)?,
                provisioner: None,
                x5c: None,
            },
        )?;
        let info = cert.info();
        let certificate_pem = cert.to_pem();
        let private_key_pem = match &key {
            Some(k) => Some(
                ca_pki::private_key_pem(
                    k,
                    Some(input.key_password.as_str()).filter(|p| !p.is_empty()),
                )
                .map_err(|e| internal(e.to_string()))?,
            ),
            None => None,
        };
        let mut res = IssueResult {
            certificate: view(&row, t, true)?,
            chain_pem: certificate_pem.clone() + &signer.cert().to_pem(),
            certificate_pem,
            private_key_pem,
            replaced_revoked: false,
            revoke_error: None,
        };
        if !input.replaces.trim().is_empty() && input.revoke_replaced {
            let r = self.revoke(RevokeCert {
                id: req.id,
                serial: input.replaces.clone(),
                reason_code: 4,
                reason: format!("Replaced by {}", info.serial),
            });
            match r {
                Ok(()) => res.replaced_revoked = true,
                Err(e) => res.revoke_error = Some(e.message),
            }
        }
        Ok(res)
    }

    pub(crate) fn revoke(&self, req: RevokeCert) -> R<()> {
        if req.serial.trim().is_empty() {
            return Err(invalid("The serial number is missing."));
        }
        let ca = self.ca(&req.id)?;
        let serial = normalize_serial(&req.serial).ok_or_else(item_not_found)?;
        self.revoke_serial(&ca, &serial, req.reason_code, &req.reason, false)
    }

    /// Revokes a certificate (`serial` in decimal).
    pub(crate) fn revoke_serial(
        &self,
        ca: &Ca,
        serial: &str,
        reason_code: i64,
        reason: &str,
        acme: bool,
    ) -> R<()> {
        let code = parse_reason(reason_code)?;
        ca.signer()?;
        let already = || invalid("The certificate is already revoked.");
        let row = ca
            .with_db(|c| db::get_cert(c, serial))?
            .ok_or_else(item_not_found)?;
        if row.revoked_at.is_some()
            || !ca.with_db(|c| db::revoke_cert(c, serial, now(), code, reason.trim(), acme))?
        {
            return Err(already());
        }
        ca.log.info(
            "Certificate revoked",
            &[("serial", serial), ("reason_code", &code.to_string())],
        );
        let cfg = ca.config()?;
        if cfg.crl.enabled && cfg.crl.generate_on_revoke {
            refresh_crl(ca, self, true)?;
        }
        Ok(())
    }

    pub(crate) fn crl(&self, req: GetCrl) -> R<CrlView> {
        let ca = self.ca(&req.id)?;
        let enabled = ca.config().is_ok_and(|c| c.crl.enabled);
        let row = if enabled {
            ca.with_db(db::get_crl)?
        } else {
            None
        };
        let Some(row) = row else {
            return Ok(CrlView {
                message: Some(
                    "The CRL is disabled in the configuration of the CA or has not been generated yet.".into(),
                ),
                ..Default::default()
            });
        };
        let info = ca_pki::parse_crl(&row.der).map_err(|e| internal(e.to_string()))?;
        Ok(CrlView {
            available: true,
            number: info.number.map(|n| n.to_string()),
            this_update: Some(Timestamp(info.this_update)),
            next_update: info.next_update.map(Timestamp),
            entries: info
                .entries
                .iter()
                .map(|e| CrlEntryView {
                    serial: ca_pki::serial_to_decimal(&e.serial),
                    revoked_at: Timestamp(e.revoked_at),
                    reason_code: e.reason_code,
                })
                .collect(),
            pem: Some(pem::encode("X509 CRL", &row.der)),
            message: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serial_normalization() {
        assert_eq!(normalize_serial("0042").as_deref(), Some("42"));
        assert_eq!(normalize_serial("01:00").as_deref(), Some("256"));
        assert_eq!(normalize_serial("ff").as_deref(), Some("255"));
        assert_eq!(normalize_serial(""), None);
        assert_eq!(normalize_serial("xyz"), None);
    }
}
