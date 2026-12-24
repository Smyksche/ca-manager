//! The common path to a certificate: lifetime, policy, webhooks, signature
//! and storage – for the web UI, step CLI and ACME.

use std::sync::Arc;
use std::time::Duration;

use ca_pki::{CaSigner, Csr, LeafSpec, ParsedCert, San, Sans, Spki, TlsUsage};
use ca_protocol::*;

use crate::acme::store;
use crate::ca::Ca;
use crate::certs::search_text;
use crate::db::{self, CertRow, NewCert};
use crate::provisioners::{Limits, Provisioner};
use crate::tokens::{Authorized, D, Denied, Identity, denied};
use crate::webhooks::Subject;
use crate::{Inner, R, internal, invalid, now};

pub(crate) fn secs(d: Duration) -> i64 {
    i64::try_from(d.as_secs()).unwrap_or(i64::MAX)
}

/// What should be issued; the checks follow in [`Inner::sign`].
pub(crate) struct Order<'a> {
    pub common_name: String,
    pub sans: Sans,
    pub spki: Spki,
    pub key_algorithm: String,
    /// If omitted: now, minus the backdating.
    pub not_before: Option<i64>,
    /// If omitted: default lifetime.
    pub not_after: Option<i64>,
    pub limits: Limits,
    pub provisioner: Option<&'a Provisioner>,
    /// Certificate the client identified itself with (X5C).
    pub x5c: Option<&'a ParsedCert>,
}

pub(crate) struct Issued {
    pub cert: ParsedCert,
    pub row: CertRow,
    pub signer: Arc<CaSigner>,
}

/// Lifetime requested by the step CLI: RFC 3339 point in time or duration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum When {
    At(i64),
    After(i64),
}

impl When {
    pub fn parse(s: &str) -> Option<Option<Self>> {
        let s = s.trim();
        if s.is_empty() {
            return Some(None);
        }
        if let Some(t) = Timestamp::parse(s) {
            // Go's zero time (year 1) means “not specified”.
            return Some((t.0 > 0).then_some(Self::At(t.0)));
        }
        let (neg, abs) = s.strip_prefix('-').map_or((false, s), |a| (true, a));
        let d = secs(parse_duration(abs)?);
        Some((d != 0).then_some(Self::After(if neg { -d } else { d })))
    }

    pub(crate) fn resolve(self, from: i64) -> i64 {
        match self {
            Self::At(t) => t,
            Self::After(d) => from.saturating_add(d),
        }
    }
}

/// Common rules for the lifetime: limits, backdating and the end
/// of a presented certificate. Returns start and end.
pub(crate) fn lifetime(
    l: &Limits,
    not_before: Option<i64>,
    not_after: Option<i64>,
    x5c: Option<&ParsedCert>,
    t: i64,
) -> R<(i64, i64)> {
    let start = not_before.unwrap_or(t);
    let mut end = not_after.unwrap_or_else(|| start.saturating_add(secs(l.default)));
    if let Some(c) = x5c {
        // Valid no longer than the requester's certificate.
        if not_after.is_none() {
            end = end.min(c.not_after());
        }
        if start < c.not_before() || end > c.not_after() {
            return Err(invalid(
                "The lifetime must be within the lifetime of the presented certificate.",
            ));
        }
    }
    if end <= t || end <= start {
        return Err(invalid("The end of the lifetime is in the past."));
    }
    let dur = Duration::from_secs(u64::try_from(end - start).unwrap_or(0));
    if dur < l.min || dur > l.max {
        return Err(invalid(format!(
            "The lifetime {} is outside the allowed range ({} to {}).",
            format_duration(dur),
            format_duration(l.min),
            format_duration(l.max)
        )));
    }
    Ok((not_before.unwrap_or(t - secs(l.backdate)), end))
}

impl Inner {
    /// Issues a certificate. Errors of kind `Invalid` are meant for the
    /// requester.
    pub(crate) fn sign(&self, ca: &Ca, o: Order<'_>) -> R<Issued> {
        let signer = ca.signer()?;
        let (start, end) = lifetime(&o.limits, o.not_before, o.not_after, o.x5c, now())?;
        let ca_cert = signer.cert();
        let not_after = end.min(ca_cert.not_after());
        let not_before = start.max(ca_cert.not_before());
        if o.sans.0.is_empty() {
            return Err(invalid(
                "Only certificates with subject alternative names (DNS, IP, email or URI) are issued.",
            ));
        }
        ca.policy()
            .check(&o.common_name, &o.sans.0)
            .map_err(invalid)?;
        if let Some(p) = o.provisioner {
            if p.claims
                .as_ref()
                .and_then(|c| c.x509.as_ref())
                .is_some_and(|x| x.enabled == Some(false))
            {
                return Err(invalid("This provisioner does not issue TLS certificates."));
            }
            if !p.webhooks.is_empty() {
                let key = o.spki_der()?;
                self.authorize_webhooks(
                    ca,
                    p,
                    &Subject::new(
                        &o.common_name,
                        &o.sans.0,
                        key,
                        &o.key_algorithm,
                        (not_before, not_after),
                        o.x5c,
                    ),
                )?;
            }
        }
        let der = ca_pki::create_leaf(
            &signer,
            LeafSpec {
                common_name: o.common_name,
                sans: o.sans,
                usage: TlsUsage::ServerAndClient,
                spki: o.spki,
                not_before,
                not_after,
                provisioner: o.provisioner.and_then(Provisioner::extension),
            },
        )
        .map_err(|e| invalid(e.0))?;
        let (id, name) = o
            .provisioner
            .map_or(("", ""), |p| (p.id.as_str(), p.name.as_str()));
        Self::store(ca, signer, &der, id, name, "Certificate issued")
    }

    fn store(
        ca: &Ca,
        signer: Arc<CaSigner>,
        der: &[u8],
        provisioner_id: &str,
        provisioner: &str,
        event: &str,
    ) -> R<Issued> {
        let cert = ParsedCert::from_der(der).map_err(|e| internal(e.to_string()))?;
        let info = cert.info();
        ca.with_db(|c| {
            db::insert_cert(
                c,
                &NewCert {
                    serial: &info.serial,
                    issued_at: now(),
                    not_after: info.not_after,
                    provisioner,
                    provisioner_id,
                    search: &search_text(&cert, provisioner),
                    der,
                },
            )
        })?;
        let mut fields = vec![("serial", info.serial.as_str()), ("cn", &info.common_name)];
        if !provisioner.is_empty() {
            fields.push(("provisioner", provisioner));
        }
        ca.log.info(event, &fields);
        Ok(Issued {
            row: CertRow {
                der: der.to_vec(),
                provisioner: provisioner.to_string(),
                provisioner_id: provisioner_id.to_string(),
                revoked_at: None,
                reason_code: None,
                reason: None,
                revoked_acme: false,
            },
            cert,
            signer,
        })
    }

    /// Issues a certificate for a verified token.
    pub(crate) fn sign_csr(
        &self,
        ca: &Ca,
        auth: &Authorized,
        csr: Csr,
        not_before: Option<When>,
        not_after: Option<When>,
    ) -> D<Issued> {
        let bad_names = |e: ca_pki::Error| denied(403, e.0);
        let (common_name, sans, x5c) = match &auth.identity {
            Identity::Token {
                subject,
                sans,
                csr: bound,
                x5c,
                ..
            } => {
                if let Some(fp) = bound
                    && *fp != ca_pki::base64url(&csr.fingerprint)
                {
                    return Err(denied(403, "The token is for a different CSR."));
                }
                let known = csr.common_name.is_empty()
                    || csr.common_name == *subject
                    || (x5c.is_none() && sans.contains(&csr.common_name));
                if !known {
                    return Err(denied(
                        403,
                        "The common name in the CSR does not match the token.",
                    ));
                }
                let sans = Sans::parse(sans).map_err(bad_names)?;
                check_csr_names(&csr.sans, &sans.0)?;
                (subject.clone(), sans, x5c.as_deref())
            }
            // Admins choose the names themselves, everyone else gets their identity.
            Identity::Oidc { admin: true, .. } => (csr.common_name, Sans(csr.sans), None),
            Identity::Oidc {
                subject,
                email,
                issuer,
                ..
            } => {
                let mut sans = Vec::new();
                if !email.is_empty() {
                    sans.push(San::parse(email).map_err(bad_names)?);
                }
                sans.push(San::Uri(subject_uri(issuer, subject)));
                (subject.clone(), Sans(sans), None)
            }
        };
        let limits = Limits::new(&ca.config()?, Some(&auth.provisioner))?;
        let t = now();
        let not_before = not_before.map(|w| w.resolve(t));
        self.sign(
            ca,
            Order {
                common_name,
                sans,
                spki: csr.spki,
                key_algorithm: csr.key_algorithm,
                not_before,
                not_after: not_after.map(|w| w.resolve(not_before.unwrap_or(t))),
                limits,
                provisioner: Some(&auth.provisioner),
                x5c,
            },
        )
        .map_err(Denied::from)
    }

    /// Record of a certificate from this CA. The whole certificate is
    /// compared, not just the serial number.
    pub(crate) fn issued(&self, ca: &Ca, cert: &ParsedCert) -> D<CertRow> {
        let serial = ca_pki::serial_to_decimal(&cert.serial_bytes());
        ca.with_db(|c| db::get_cert(c, &serial))?
            .filter(|r| r.der == cert.der())
            .ok_or_else(|| denied(401, "The certificate was not issued by this CA."))
    }

    pub(crate) fn is_revoked(&self, ca: &Ca, cert: &ParsedCert) -> D<bool> {
        let serial = ca_pki::serial_to_decimal(&cert.serial_bytes());
        Ok(ca
            .with_db(|c| db::get_cert(c, &serial))?
            .is_some_and(|r| r.der == cert.der() && r.revoked_at.is_some()))
    }

    /// Renews a certificate from this CA with the same content and the same
    /// lifetime, optionally with a new key.
    pub(crate) fn renew(&self, ca: &Ca, old: &ParsedCert, new_key: Option<Spki>) -> D<Issued> {
        let signer = ca.signer()?;
        let row = self.issued(ca, old)?;
        if row.revoked_at.is_some() {
            return Err(denied(401, "The certificate is revoked."));
        }
        let provisioner = if row.provisioner_id.is_empty() {
            None // issued through the web UI
        } else {
            Some(ca.provisioner_by_id(&row.provisioner_id).ok_or_else(|| {
                denied(401, "The provisioner of this certificate no longer exists.")
            })?)
        };
        let l = Limits::new(&ca.config()?, provisioner.as_ref())?;
        if !l.renewal {
            return Err(denied(401, "Renewing certificates is disabled."));
        }
        let t = now();
        if t < old.not_before() {
            return Err(denied(401, "The certificate is not valid yet."));
        }
        if t >= old.not_after() && !l.renewal_after_expiry {
            return Err(denied(401, "The certificate has expired."));
        }
        ca.policy()
            .check(&old.info().common_name, &old.sans())
            .map_err(|e| denied(403, e))?;
        // The total duration includes the backdating applied when issuing.
        let backdate = secs(l.backdate);
        let total = old.not_after() - old.not_before();
        let lifetime = if total > backdate {
            total - backdate
        } else {
            total
        }
        .min(secs(l.max));
        let der = ca_pki::renew_leaf(
            &signer,
            old,
            new_key,
            (t - backdate).max(signer.cert().not_before()),
            t.saturating_add(lifetime).min(signer.cert().not_after()),
        )
        .map_err(|e| denied(403, e.0))?;
        let (id, name) = provisioner
            .as_ref()
            .map_or(("", ""), |p| (p.id.as_str(), p.name.as_str()));
        let issued = Self::store(ca, signer, &der, id, name, "Certificate renewed")?;
        ca.with_db(|c| store::inherit_account(c, &old.info().serial, &issued.cert.info().serial))?;
        Ok(issued)
    }
}

impl Order<'_> {
    fn spki_der(&self) -> R<Vec<u8>> {
        ca_pki::spki_to_der(&self.spki).map_err(|e| internal(e.0))
    }
}

/// `https://idp.example.com/realm#subject`, special characters encoded.
fn subject_uri(issuer: &str, subject: &str) -> String {
    let mut out = format!("{issuer}#");
    for b in subject.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/?".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// If the CSR contains names of a kind, they must be exactly those of the token.
fn check_csr_names(csr: &[San], token: &[San]) -> D<()> {
    let of = |list: &[San], kind: &San| -> Vec<String> {
        let mut v: Vec<String> = list
            .iter()
            .filter(|s| std::mem::discriminant(*s) == std::mem::discriminant(kind))
            .map(|s| match s {
                San::Dns(d) => d.to_lowercase(),
                San::Ip(i) => i.to_canonical().to_string(),
                San::Email(e) => e.clone(),
                San::Uri(u) => u.clone(),
            })
            .collect();
        v.sort();
        v.dedup();
        v
    };
    if csr.iter().all(|s| of(csr, s) == of(token, s)) {
        Ok(())
    } else {
        Err(denied(
            403,
            "The names (SANs) in the CSR do not match those in the token.",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_like_step() {
        assert_eq!(When::parse(""), Some(None));
        assert_eq!(When::parse("0001-01-01T00:00:00Z"), Some(None));
        assert_eq!(When::parse("24h"), Some(Some(When::After(86400))));
        assert_eq!(When::parse("-5m"), Some(Some(When::After(-300))));
        assert_eq!(
            When::parse("2026-01-01T00:00:00Z")
                .flatten()
                .map(|w| w.resolve(5)),
            Some(1_767_225_600)
        );
        assert_eq!(When::parse("tomorrow"), None);
    }

    #[test]
    fn csr_names_must_match() {
        let s = |v: &[&str]| Sans::parse(v).expect("sans").0;
        let token = s(&["a.test", "b.test", "10.0.0.1"]);
        assert!(check_csr_names(&[], &token).is_ok());
        assert!(check_csr_names(&s(&["B.test", "a.test"]), &token).is_ok());
        for bad in [
            &["a.test"][..],
            &["a.test", "b.test", "c.test"],
            &["10.0.0.2"],
            &["x@a.test"],
        ] {
            assert!(check_csr_names(&s(bad), &token).is_err(), "{bad:?}");
        }
        assert_eq!(
            subject_uri("https://i/r", "a b|ü"),
            "https://i/r#a%20b%7C%C3%BC"
        );
    }
}
