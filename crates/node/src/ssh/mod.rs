//! SSH CA: keys, issuance, renewal, revocation and revocation list.
//!
//! User and host certificates each have their own Ed25519 key.
//! All paths to a certificate go through [`Inner::sign_ssh`].

pub mod api;
mod own;
pub mod store;

use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ca_pki::ssh::{self, CertSpec, CertType, Certificate, PublicKey};
use ca_pki::{KeyPair, KeyType, ParsedCert, SecretBox};
use ca_protocol::*;
use rusqlite::Connection;

use crate::ca::{Ca, key_aad};
use crate::certs::{parse_reason, parse_validity, status};
use crate::db::{self, SshKeys};
use crate::provisioners::{self, Kind, Limits, Provisioner};
use crate::sign::{lifetime, secs};
use crate::tokens::{D, denied};
use crate::{Inner, R, config, internal, invalid, lock, now};
use store::{NewSshCert, SshRow};

/// Purpose of the keys in the `keys` table.
pub(crate) const USER_KEY: &str = "ssh_user";
pub(crate) const HOST_KEY: &str = "ssh_host";

const KEY_TYPES: [&str; 5] = ["Ed25519", "EC-P256", "EC-P384", "RSA-3072", "RSA-4096"];
const MAX_PRINCIPALS: usize = 256;

fn pki(e: ca_pki::Error) -> NodeError {
    internal(e.0)
}

pub(crate) fn disabled() -> NodeError {
    NodeError::new(ErrorCode::SshDisabled, "SSH is not enabled for this CA.")
}

/// The keys of a running SSH CA.
pub(crate) struct SshCa {
    user: KeyPair,
    host: KeyPair,
}

impl SshCa {
    pub fn load(ca: &Ca, sbox: &SecretBox) -> R<Self> {
        let open = |purpose: &str| -> R<KeyPair> {
            let sealed = ca
                .with_db(|c| db::get_key(c, purpose))?
                .ok_or_else(|| internal("SSH CA key is missing from the database."))?;
            let der = sbox
                .open(&sealed, &key_aad(&ca.id, purpose))
                .map_err(|e| internal(format!("Decrypt SSH CA key: {e}")))?;
            KeyPair::from_pkcs8(&der).map_err(pki)
        };
        Ok(Self {
            user: open(USER_KEY)?,
            host: open(HOST_KEY)?,
        })
    }

    pub(crate) fn key(&self, kind: CertType) -> &KeyPair {
        match kind {
            CertType::User => &self.user,
            CertType::Host => &self.host,
        }
    }
}

/// Generates the SSH CA keys and creates the SSHPOP provisioner that hosts use
/// to renew their certificates.
pub(crate) fn create_keys(c: &Connection, sbox: &SecretBox, id: &str) -> R<SshKeys> {
    let create = |purpose: &str| -> R<String> {
        let key = KeyPair::generate(KeyType::Ed25519).map_err(pki)?;
        let der = key.to_pkcs8().map_err(pki)?;
        let sealed = sbox.seal(&der, &key_aad(id, purpose)).map_err(pki)?;
        db::put_key(c, purpose, &sealed)?;
        Ok(PublicKey::of(&key).map_err(pki)?.line())
    };
    let keys = SshKeys {
        user: create(USER_KEY)?,
        host: create(HOST_KEY)?,
    };
    let existing = Ca::load_provisioners(c)?;
    if !existing
        .iter()
        .any(|p| p.kind == Kind::Sshpop || p.name == provisioners::SSHPOP_NAME)
    {
        db::insert_provisioner(c, &provisioners::default_sshpop()?)?;
    }
    Ok(keys)
}

fn valid_principal(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 255
        && !p
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == ',')
}

/// Removes duplicates and checks each entry.
fn clean_principals(kind: CertType, list: &[String]) -> R<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for p in list {
        let p = p.trim();
        if p.is_empty() || out.iter().any(|x| x == p) {
            continue;
        }
        if !valid_principal(p) {
            return Err(invalid(format!(
                "Invalid principal “{p}” (no spaces or commas, at most 255 characters)."
            )));
        }
        out.push(p.to_string());
    }
    if out.is_empty() {
        return Err(invalid(match kind {
            CertType::Host => "Enter at least one hostname.",
            CertType::User => "Enter at least one username.",
        }));
    }
    if out.len() > MAX_PRINCIPALS {
        return Err(invalid(format!("At most {MAX_PRINCIPALS} principals.")));
    }
    Ok(out)
}

/// What to issue; the checks follow in [`Inner::sign_ssh`].
pub(crate) struct SshOrder<'a> {
    pub kind: CertType,
    pub key: PublicKey,
    pub key_id: String,
    pub principals: Vec<String>,
    pub not_before: Option<i64>,
    pub not_after: Option<i64>,
    pub limits: Limits,
    pub provisioner: Option<&'a Provisioner>,
    /// Certificate the client authenticated with (X5C).
    pub x5c: Option<&'a ParsedCert>,
    /// Who signed in via OIDC.
    pub person: Option<SshPerson>,
}

/// Key for issuance in the web UI: supplied or new.
struct IssuedKey {
    public: PublicKey,
    pair: Option<KeyPair>,
    passphrase: String,
}

impl IssuedKey {
    fn new(public: &str, key_type: &str, passphrase: &str) -> R<Self> {
        if !passphrase.is_empty() && passphrase.chars().count() < 8 {
            return Err(invalid(
                "The passphrase must be at least 8 characters long.",
            ));
        }
        let (public, pair) = if public.trim().is_empty() {
            let kt = match key_type {
                "" => "Ed25519",
                t => t,
            };
            let kt: KeyType = Some(kt)
                .filter(|t| KEY_TYPES.contains(t))
                .and_then(|t| t.parse().ok())
                .ok_or_else(|| invalid(format!("Unknown key type “{kt}”.")))?;
            let pair = KeyPair::generate(kt).map_err(pki)?;
            (PublicKey::of(&pair).map_err(pki)?, Some(pair))
        } else {
            (PublicKey::parse(public).map_err(|e| invalid(e.0))?, None)
        };
        Ok(Self {
            public,
            pair,
            passphrase: passphrase.to_string(),
        })
    }

    /// Reply to the web UI; a new key appears only here.
    fn result(self, cert: &Certificate, view: SshCert) -> R<SshIssueResult> {
        let mut res = SshIssueResult {
            certificate: view,
            certificate_text: cert.line() + "\n",
            private_key: None,
            encrypted: false,
            public_key: None,
        };
        if let Some(key) = self.pair {
            let id = &cert.spec.key_id;
            let pass = Some(self.passphrase.as_str()).filter(|p| !p.is_empty());
            res.private_key = Some(ssh::private_key(&key, id, pass).map_err(pki)?);
            res.encrypted = pass.is_some();
            res.public_key = Some(format!("{} {id}\n", self.public.line()));
        }
        Ok(res)
    }
}

fn unix(t: i64) -> u64 {
    u64::try_from(t).unwrap_or(0)
}

fn time(t: u64) -> i64 {
    i64::try_from(t).unwrap_or(i64::MAX)
}

fn view(cert: &Certificate, row: &SshRow, t: i64, with_text: bool) -> SshCert {
    let s = &cert.spec;
    SshCert {
        serial: s.serial.to_string(),
        kind: match s.kind {
            CertType::User => SshCertType::User,
            CertType::Host => SshCertType::Host,
        },
        key_id: s.key_id.clone(),
        principals: s.principals.clone(),
        valid_after: Timestamp(time(s.valid_after)),
        valid_before: Timestamp(time(s.valid_before)),
        key_type: s.key.algorithm().to_string(),
        key_fingerprint: s.key.fingerprint(),
        signing_key_type: cert.signature_key.algorithm().to_string(),
        signing_key_fingerprint: cert.signature_key.fingerprint(),
        critical_options: cert.critical_options.iter().cloned().collect(),
        extensions: cert.extensions.clone(),
        revocation: row.revoked_at.map(|at| Revocation {
            revoked_at: Timestamp(at),
            reason_code: row.reason_code.unwrap_or(0),
            reason: row.reason.clone().unwrap_or_default(),
            acme: false,
        }),
        person: row.person.clone(),
        certificate: with_text.then(|| cert.line() + "\n"),
        public_key: with_text.then(|| s.key.line()),
        status: status(row.revoked_at.is_some(), time(s.valid_before), t),
    }
}

fn view_row(row: &SshRow, t: i64, with_text: bool) -> R<SshCert> {
    let cert = Certificate::from_blob(&row.blob).map_err(pki)?;
    Ok(view(&cert, row, t, with_text))
}

fn item_not_found() -> NodeError {
    NodeError::new(ErrorCode::ItemNotFound, "Certificate not found.")
}

/// Serial number in canonical form.
pub(crate) fn parse_serial(s: &str) -> R<String> {
    s.trim()
        .parse::<u64>()
        .map(|n| n.to_string())
        .map_err(|_| invalid(format!("Invalid serial number “{s}”.")))
}

impl Inner {
    /// Issues an SSH certificate. Errors of kind `Invalid` are meant for the
    /// requester.
    pub(crate) fn sign_ssh(&self, ca: &Ca, o: SshOrder<'_>) -> R<(Certificate, SshRow)> {
        let keys = ca.ssh_signer()?;
        let (valid_after, valid_before) =
            lifetime(&o.limits, o.not_before, o.not_after, o.x5c, now())?;
        if o.key_id.is_empty() || o.key_id.len() > 255 || o.key_id.chars().any(char::is_control) {
            return Err(invalid(
                "The key ID must be at most 255 characters long and must not contain control characters.",
            ));
        }
        let spec = CertSpec {
            key: o.key,
            serial: ssh::random_ssh_serial().map_err(pki)?,
            kind: o.kind,
            key_id: o.key_id,
            principals: clean_principals(o.kind, &o.principals)?,
            valid_after: unix(valid_after),
            valid_before: unix(valid_before),
        };
        ca.policy()
            .check_ssh(spec.kind, &spec.principals)
            .map_err(invalid)?;
        if let Some(p) = o.provisioner {
            if !p.ssh_enabled() {
                return Err(invalid("This provisioner does not issue SSH certificates."));
            }
            let signer = PublicKey::of(keys.key(spec.kind)).map_err(pki)?;
            self.authorize_ssh_webhooks(ca, p, &spec, &signer, o.x5c)?;
        }
        Self::store_ssh(
            ca,
            &keys,
            &spec,
            o.provisioner,
            o.person,
            "SSH certificate issued",
        )
    }

    fn store_ssh(
        ca: &Ca,
        keys: &SshCa,
        spec: &CertSpec,
        provisioner: Option<&Provisioner>,
        person: Option<SshPerson>,
        event: &str,
    ) -> R<(Certificate, SshRow)> {
        let cert = Certificate::create(keys.key(spec.kind), spec).map_err(pki)?;
        let (id, name) = provisioner.map_or(("", ""), |p| (p.id.as_str(), p.name.as_str()));
        let serial = spec.serial.to_string();
        let mut search = vec![
            spec.key_id.clone(),
            serial.clone(),
            spec.key.fingerprint(),
            name.to_string(),
        ];
        search.extend_from_slice(&spec.principals);
        if let Some(p) = &person {
            search.extend([p.name.clone(), p.email.clone()]);
        }
        ca.with_db(|c| {
            store::insert(
                c,
                &NewSshCert {
                    serial: &serial,
                    host: spec.kind == CertType::Host,
                    issued_at: now(),
                    valid_after: time(spec.valid_after),
                    valid_before: time(spec.valid_before),
                    provisioner: name,
                    provisioner_id: id,
                    search: &search.join("\n").to_lowercase(),
                    blob: cert.blob(),
                    person: person.as_ref(),
                },
            )
        })?;
        let mut fields = vec![("serial", serial.as_str()), ("key_id", &spec.key_id)];
        if !name.is_empty() {
            fields.push(("provisioner", name));
        }
        ca.log.info(event, &fields);
        let row = SshRow {
            blob: cert.blob().to_vec(),
            provisioner_id: id.to_string(),
            revoked_at: None,
            reason_code: None,
            reason: None,
            person,
        };
        Ok((cert, row))
    }

    /// Renews a host certificate of this CA with the same content and the same
    /// lifetime, optionally with a new key. `sshpop` is the provisioner through
    /// which the host authenticated.
    pub(crate) fn renew_ssh(
        &self,
        ca: &Ca,
        sshpop: &Provisioner,
        old: &Certificate,
        row: &SshRow,
        new_key: Option<PublicKey>,
    ) -> D<Certificate> {
        let keys = ca.ssh_signer()?;
        let spec = &old.spec;
        if spec.kind != CertType::Host {
            return Err(denied(
                403,
                "Only host certificates can be renewed. Users need to sign in again.",
            ));
        }
        let provisioner = if row.provisioner_id.is_empty() {
            None // issued via the web UI
        } else {
            Some(ca.provisioner_by_id(&row.provisioner_id).ok_or_else(|| {
                denied(401, "The provisioner of this certificate no longer exists.")
            })?)
        };
        let cfg = ca.config()?;
        let l = Limits::ssh(&cfg, provisioner.as_ref(), spec.kind)?;
        let via = Limits::ssh(&cfg, Some(sshpop), spec.kind)?;
        if !l.renewal || !via.renewal {
            return Err(denied(401, "Certificate renewal is disabled."));
        }
        let t = now();
        let (start, end) = (time(spec.valid_after), time(spec.valid_before));
        if t < start {
            return Err(denied(401, "The certificate is not valid yet."));
        }
        if t >= end && !l.renewal_after_expiry && !via.renewal_after_expiry {
            return Err(denied(401, "The certificate has expired."));
        }
        ca.policy()
            .check_ssh(spec.kind, &spec.principals)
            .map_err(|e| denied(403, e))?;
        // The total duration includes the backdating applied at issuance.
        let backdate = secs(l.backdate);
        let total = end - start;
        let lifetime = if total > backdate {
            total - backdate
        } else {
            total
        }
        .min(secs(l.max));
        let spec = CertSpec {
            key: new_key.unwrap_or_else(|| spec.key.clone()),
            serial: ssh::random_ssh_serial().map_err(pki)?,
            valid_after: unix(t - backdate),
            valid_before: unix(t.saturating_add(lifetime)),
            ..spec.clone()
        };
        let (cert, _) = Self::store_ssh(
            ca,
            &keys,
            &spec,
            provisioner.as_ref(),
            row.person.clone(),
            "SSH certificate renewed",
        )?;
        Ok(cert)
    }

    /// Revokes an SSH certificate; the revocation list includes it immediately.
    pub(crate) fn revoke_ssh_serial(
        &self,
        ca: &Ca,
        serial: &str,
        reason_code: i64,
        reason: &str,
    ) -> R<()> {
        let code = parse_reason(reason_code)?;
        let row = ca
            .with_db(|c| store::get(c, serial))?
            .ok_or_else(item_not_found)?;
        if row.revoked_at.is_some()
            || !ca.with_db(|c| store::revoke(c, serial, now(), code, reason.trim()))?
        {
            return Err(invalid("The certificate is already revoked."));
        }
        ca.log.info(
            "SSH certificate revoked",
            &[("serial", serial), ("reason_code", &code.to_string())],
        );
        Ok(())
    }

    // ---- Web UI ----------------------------------------------------------------

    pub(crate) fn ssh_info(&self, req: GetSsh) -> R<SshInfo> {
        let ca = self.ca(&req.id)?;
        let limits = |kind| {
            let l = Limits::ssh_web(kind);
            SshLimits {
                min: format_duration(l.min),
                default: format_duration(l.default),
                max: format_duration(l.max),
            }
        };
        let keys = ca.meta().ssh;
        Ok(SshInfo {
            enabled: keys.is_some(),
            krl_path: None,
            user_public_key: keys
                .as_ref()
                .map(|k| k.user.clone() + "\n")
                .unwrap_or_default(),
            host_public_key: keys.map(|k| k.host + "\n").unwrap_or_default(),
            user_limits: limits(CertType::User),
            host_limits: limits(CertType::Host),
        })
    }

    /// Enables SSH; a running CA is restarted in the process.
    pub(crate) fn enable_ssh(&self, req: EnableSsh) -> R<ApplyResult> {
        let ca = self.editable_ca(&req.id)?;
        let _op = lock(&ca.op);
        if ca.meta().ssh.is_some() {
            return Err(invalid("SSH is already enabled for this CA."));
        }
        let keys = ca.with_db(|c| {
            let tx = c.unchecked_transaction().map_err(db::db_err)?;
            let keys = create_keys(&tx, &self.sbox, &ca.id)?;
            db::set_ssh_keys(&tx, &keys)?;
            tx.commit().map_err(db::db_err)?;
            Ok(keys)
        })?;
        ca.ssh_enabled(keys);
        ca.reload_provisioners()?;
        ca.log.info("SSH enabled", &[]);
        let mut res = ApplyResult {
            changed: true,
            version: config::version(&ca.raw_config()),
            ..Default::default()
        };
        if ca.running() {
            Self::stop_locked(&ca);
            match self.start_locked(&ca) {
                Ok(()) => res.restarted = true,
                Err(e) => res.start_error = Some(e.message),
            }
        }
        Ok(res)
    }

    pub(crate) fn ssh_files(&self, req: GetSshFiles) -> R<SshFiles> {
        let ca = self.ca(&req.id)?;
        if ca.archived() {
            return Err(NodeError::not_found());
        }
        let meta = ca.meta();
        let keys = meta.ssh.ok_or_else(disabled)?;
        let revoked = ca.with_db(|c| store::revoked(c, now()))?;
        let parse = |line: &str| PublicKey::parse(line).map_err(pki);
        let (user, host) = (parse(&keys.user)?, parse(&keys.host)?);
        // Without a new revocation the file stays the same.
        let krl = ssh::create_krl(
            unix(revoked.last.unwrap_or(meta.created_at)),
            &format!("CA Manager: {}", meta.name),
            &[(&user, &revoked.user), (&host, &revoked.host)],
        );
        Ok(SshFiles {
            user_ca: keys.user + "\n",
            host_ca: keys.host + "\n",
            krl: STANDARD.encode(krl),
        })
    }

    fn ssh_ca(&self, id: &str) -> R<Arc<Ca>> {
        let ca = self.ca(id)?;
        if ca.meta().ssh.is_none() {
            return Err(disabled());
        }
        Ok(ca)
    }

    pub(crate) fn list_ssh_certs(&self, req: ListSshCerts) -> R<SshCertList> {
        let ca = self.ssh_ca(&req.id)?;
        let t = now();
        let query = store::Query {
            term: req.query.trim().to_lowercase(),
            status: req.status,
            kind: req.kind,
            now: t,
            offset: req.offset,
            limit: if req.limit == 0 || req.limit > 500 {
                50
            } else {
                req.limit
            },
        };
        let ((rows, total), counts) =
            ca.with_db(|c| Ok((store::list(c, &query)?, store::counts(c, t)?)))?;
        Ok(SshCertList {
            items: rows
                .iter()
                .map(|r| view_row(r, t, false))
                .collect::<R<_>>()?,
            total,
            counts: counts
                .into_iter()
                .map(|(k, n)| (k.to_string(), n))
                .collect(),
        })
    }

    pub(crate) fn get_ssh_cert(&self, req: GetSshCert) -> R<SshCert> {
        let serial = parse_serial(&req.serial)?;
        let ca = self.ssh_ca(&req.id)?;
        let row = ca
            .with_db(|c| store::get(c, &serial))?
            .ok_or_else(item_not_found)?;
        view_row(&row, now(), true)
    }

    pub(crate) fn issue_ssh(&self, req: IssueSshCert) -> R<SshIssueResult> {
        let input = req.input;
        let kind = match input.kind.as_str() {
            "user" => CertType::User,
            "host" => CertType::Host,
            k => return Err(invalid(format!("Unknown certificate type “{k}”."))),
        };
        let principals = clean_principals(kind, &input.principals)?;
        let key_id = match input.key_id.trim() {
            "" => principals[0].clone(),
            id => id.to_string(),
        };
        let validity = parse_validity(&input.validity)?;
        let ca = self.ssh_ca(&req.id)?;
        ca.ssh_signer()?; // check before generating the key
        let key = IssuedKey::new(&input.public_key, &input.key_type, &input.passphrase)?;
        let t = now();
        let (cert, row) = self.sign_ssh(
            &ca,
            SshOrder {
                kind,
                key: key.public.clone(),
                key_id,
                principals,
                not_before: None,
                not_after: validity.map(|d: Duration| t.saturating_add(secs(d))),
                limits: Limits {
                    backdate: ca.config()?.durations()?.backdate,
                    ..Limits::ssh_web(kind)
                },
                provisioner: None,
                x5c: None,
                person: None,
            },
        )?;
        key.result(&cert, view(&cert, &row, t, true))
    }

    pub(crate) fn revoke_ssh(&self, req: RevokeSshCert) -> R<()> {
        let serial = parse_serial(&req.serial)?;
        let ca = self.ssh_ca(&req.id)?;
        ca.ssh_signer()?;
        self.revoke_ssh_serial(&ca, &serial, req.reason_code, &req.reason)
    }

    pub(crate) fn revoke_ssh_person(&self, req: RevokeSshPerson) -> R<RevokedCount> {
        let serial = parse_serial(&req.serial)?;
        let code = parse_reason(req.reason_code)?;
        let ca = self.ssh_ca(&req.id)?;
        ca.ssh_signer()?;
        let person = ca
            .with_db(|c| store::get(c, &serial))?
            .ok_or_else(item_not_found)?
            .person
            .ok_or_else(|| invalid("The certificate does not belong to a signed-in person."))?;
        let count =
            ca.with_db(|c| store::revoke_person(c, &person, now(), code, req.reason.trim()))?;
        ca.log.info(
            "SSH certificates of a person revoked",
            &[("person", &person.name), ("count", &count.to_string())],
        );
        Ok(RevokedCount { count })
    }
}
