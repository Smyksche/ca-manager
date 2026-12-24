//! “My SSH access”: certificates for the person signed in to CA Manager. The
//! manager has verified their ID token and sends its claims along; the rules of
//! the OIDC provisioner that trusts the same issuer apply.

use ca_pki::ssh::CertType;
use ca_protocol::*;
use serde_json::Value;

use super::api::{Options, wanted};
use super::{IssuedKey, item_not_found, parse_serial, store, view, view_row};
use crate::ca::Ca;
use crate::provisioners::{Kind, Limits, Provisioner};
use crate::tokens::{Authorized, D, Denied, Identity, oidc_identity};
use crate::{Inner, R, internal, invalid, now, oidc};

/// Number of certificates shown on the page, newest first.
const SHOWN: usize = 50;

/// Everything rejected here concerns the signed-in person.
fn refused(e: Denied) -> NodeError {
    if e.status == 500 {
        internal(e.message)
    } else {
        invalid(e.message)
    }
}

/// Issuer and subject; they link the certificates of a person.
fn owner(claims: &Value) -> R<SshPerson> {
    let text = |k: &str| claims[k].as_str().unwrap_or_default().to_string();
    let (issuer, subject) = (text("iss"), text("sub"));
    if issuer.is_empty() || subject.is_empty() {
        return Err(invalid("The sign-in does not identify a person."));
    }
    Ok(SshPerson {
        issuer,
        subject,
        ..Default::default()
    })
}

impl Inner {
    /// The person as seen by a provisioner; `None` if it trusts a different
    /// issuer. Admin rights do not count here: this page only offers the
    /// person's own name.
    fn own_identity(&self, ca: &Ca, p: &Provisioner, claims: &Value) -> D<Option<Authorized>> {
        let keys = oidc::keys(self, ca, p, None)?;
        if claims["iss"].as_str() != Some(&keys.issuer) {
            return Ok(None);
        }
        let o = p.details.oidc.clone().unwrap_or_default();
        let mut identity = oidc_identity(&o, &keys.issuer, claims)?;
        if let Identity::Oidc { admin, .. } = &mut identity {
            *admin = false;
        }
        Ok(Some(Authorized {
            provisioner: p.clone(),
            identity,
        }))
    }

    pub(crate) fn ssh_own(&self, req: GetSshOwn) -> R<SshOwn> {
        let ca = self.ssh_ca(&req.id)?;
        let person = owner(&req.claims)?;
        let mut options = Vec::new();
        let provisioners = ca.provisioners();
        let usable = |p: &&Provisioner| p.kind == Kind::Oidc && p.ssh_enabled();
        for p in provisioners.iter().filter(usable).filter(|_| ca.running()) {
            let auth = match self.own_identity(&ca, p, &req.claims) {
                Ok(Some(a)) => a,
                Ok(None) => continue,
                // Wrong group or domain: the provisioner is not for this person.
                Err(e) if e.status == 401 => continue,
                Err(e) => {
                    ca.log.warn(
                        "cannot check own SSH access",
                        &[("provisioner", &p.name), ("err", &e.message)],
                    );
                    continue;
                }
            };
            let o = p.details.oidc.clone().unwrap_or_default();
            let names = wanted(&o, &auth.identity, &Options::default())
                .map_err(|e| e.message)
                .and_then(|w| {
                    ca.policy().check_ssh(CertType::User, &w.principals)?;
                    Ok(w.principals)
                });
            let limits = Limits::ssh(&ca.config()?, Some(p), CertType::User)?;
            let (principals, error) = match names {
                Ok(n) => (n, None),
                Err(e) => (Vec::new(), Some(e)),
            };
            options.push(SshOwnOption {
                provisioner: p.name.clone(),
                principals,
                lifetime: format_duration(limits.default),
                error,
            });
        }
        let t = now();
        let rows = ca.with_db(|c| store::by_person(c, &person, SHOWN))?;
        Ok(SshOwn {
            options,
            certificates: rows
                .iter()
                .map(|r| view_row(r, t, true))
                .collect::<R<_>>()?,
        })
    }

    pub(crate) fn issue_ssh_own(&self, req: IssueSshOwn) -> R<SshIssueResult> {
        let ca = self.ssh_ca(&req.id)?;
        ca.ssh_signer()?;
        let unknown = || invalid("You cannot get a certificate here this way.");
        let provisioners = ca.provisioners();
        let p = provisioners
            .iter()
            .find(|p| p.kind == Kind::Oidc && p.name == req.provisioner)
            .ok_or_else(unknown)?;
        let auth = self
            .own_identity(&ca, p, &req.claims)
            .map_err(refused)?
            .ok_or_else(unknown)?;
        let key = IssuedKey::new(&req.public_key, "", &req.passphrase)?;
        let (cert, row) = self
            .sign_ssh_token(&ca, &auth, key.public.clone(), &Options::default())
            .map_err(refused)?;
        key.result(&cert, view(&cert, &row, now(), true))
    }

    pub(crate) fn revoke_ssh_own(&self, req: RevokeSshOwn) -> R<()> {
        let serial = parse_serial(&req.serial)?;
        let person = owner(&req.claims)?;
        let ca = self.ssh_ca(&req.id)?;
        ca.ssh_signer()?;
        // Other people's certificates look as if they did not exist.
        ca.with_db(|c| store::get(c, &serial))?
            .and_then(|r| r.person)
            .filter(|p| p.issuer == person.issuer && p.subject == person.subject)
            .ok_or_else(item_not_found)?;
        self.revoke_ssh_serial(&ca, &serial, 0, "revoked by owner")
    }
}
