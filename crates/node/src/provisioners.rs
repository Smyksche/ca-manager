//! Provisioners: who gets certificates, and by which means.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ca_pki::jose::{self, Jwk};
use ca_pki::ssh::CertType;
use ca_pki::{ParsedCert, ProvisionerId, hex, random_bytes};
use ca_protocol::*;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::ca::Ca;
use crate::config::CaConfig;
use crate::db::{self, ProvisionerRow};
use crate::webhooks::Webhook;
use crate::{Inner, R, internal, invalid, lock, oidc};

/// Placeholder for secrets; saving it unchanged means “keep”.
pub const MASK: &str = "********";
const MIN_PASSWORD: usize = 12;
const HOUR: Duration = Duration::from_secs(3600);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Kind {
    Jwk,
    Oidc,
    Acme,
    X5c,
    Sshpop,
}

/// Name of the provisioner created together with the SSH CA.
pub const SSHPOP_NAME: &str = "sshpop";

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Jwk => "JWK",
            Self::Oidc => "OIDC",
            Self::Acme => "ACME",
            Self::X5c => "X5C",
            Self::Sshpop => "SSHPOP",
        }
    }

    /// Number in the step-ca certificate extension.
    pub fn number(self) -> u8 {
        match self {
            Self::Jwk => 1,
            Self::Oidc => 2,
            Self::Acme => 6,
            Self::X5c => 7,
            Self::Sshpop => 9,
        }
    }

    pub fn from_number(n: u8) -> Option<Self> {
        [Self::Jwk, Self::Oidc, Self::Acme, Self::X5c, Self::Sshpop]
            .into_iter()
            .find(|k| k.number() == n)
    }
}

fn no(b: &bool) -> bool {
    !b
}

/// A provisioner as edited by the web UI (linkedca format).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provisioner {
    #[serde(default)]
    pub id: String,
    #[serde(rename = "type")]
    pub kind: Kind,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub details: Details,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claims: Option<Claims>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub webhooks: Vec<Webhook>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE", default, deny_unknown_fields)]
pub struct Details {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jwk: Option<JwkDetails>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oidc: Option<OidcDetails>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acme: Option<AcmeDetails>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x5c: Option<X5cDetails>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sshpop: Option<SshpopDetails>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SshpopDetails {}

/// Both fields are base64-encoded: the JWK (JSON) and the JWE.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct JwkDetails {
    pub public_key: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub encrypted_private_key: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct OidcDetails {
    pub client_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub client_secret: String,
    pub configuration_endpoint: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub admins: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub listen_address: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub tenant_id: String,
    /// Token field with the SSH username (Keycloak: `preferred_username`).
    /// Empty: the name is derived from the email address.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub username_claim: String,
    /// Usernames that only admins of the provisioner get, such as local
    /// emergency accounts. `root` and system accounts are always blocked.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub reserved_usernames: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct AcmeDetails {
    #[serde(skip_serializing_if = "no")]
    pub force_cn: bool,
    #[serde(skip_serializing_if = "no")]
    pub require_eab: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub challenges: Vec<String>,
}

/// Root certificates, each a base64-encoded PEM.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct X5cDetails {
    pub roots: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct Claims {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x509: Option<X509Claims>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssh: Option<SshClaims>,
    #[serde(skip_serializing_if = "no")]
    pub disable_renewal: bool,
    #[serde(skip_serializing_if = "no")]
    pub allow_renewal_after_expiry: bool,
    #[serde(skip_serializing_if = "no")]
    pub disable_smallstep_extensions: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct X509Claims {
    pub enabled: Option<bool>,
    pub durations: Durations,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct SshClaims {
    #[serde(skip_serializing_if = "no")]
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_durations: Option<Durations>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_durations: Option<Durations>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Durations {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub default: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub min: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub max: String,
}

fn dur(v: &str) -> R<Option<Duration>> {
    match v.trim() {
        "" => Ok(None),
        t => parse_duration(t)
            .filter(|d| !d.is_zero())
            .map(Some)
            .ok_or_else(|| {
                bad(format!(
                    "“{t}” is not a valid duration (examples: 90m, 24h, 720h)."
                ))
            }),
    }
}

impl Durations {
    /// Checks the values and normalizes their notation.
    fn normalize(&mut self) -> R<()> {
        for v in [&mut self.default, &mut self.min, &mut self.max] {
            *v = dur(v)?.map(format_duration).unwrap_or_default();
        }
        let (def, min, max) = (dur(&self.default)?, dur(&self.min)?, dur(&self.max)?);
        let ordered = |a: Option<Duration>, b: Option<Duration>| match (a, b) {
            (Some(a), Some(b)) => a <= b,
            _ => true,
        };
        if ordered(min, def) && ordered(def, max) && ordered(min, max) {
            Ok(())
        } else {
            Err(bad(
                "The default lifetime must be between the minimum and the maximum.",
            ))
        }
    }
}

fn bad(msg: impl std::fmt::Display) -> NodeError {
    invalid(format!("Invalid provisioner data: {msg}"))
}

fn b64_text(s: &str) -> Option<String> {
    String::from_utf8(STANDARD.decode(s).ok()?).ok()
}

/// Limits that apply to a provisioner (or the web UI).
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub min: Duration,
    pub default: Duration,
    pub max: Duration,
    pub backdate: Duration,
    pub renewal: bool,
    pub renewal_after_expiry: bool,
}

impl Limits {
    /// Limits for SSH certificates; without values of its own, the
    /// provisioner uses the step-ca defaults.
    pub fn ssh(cfg: &CaConfig, p: Option<&Provisioner>, kind: CertType) -> R<Self> {
        let base = Self::new(cfg, p)?;
        let Some(p) = p else {
            return Ok(Self {
                backdate: base.backdate,
                renewal: base.renewal,
                renewal_after_expiry: base.renewal_after_expiry,
                ..Self::ssh_web(kind)
            });
        };
        let claims = p
            .claims
            .as_ref()
            .and_then(|c| c.ssh.clone())
            .unwrap_or_default();
        let (own, default, max) = match kind {
            CertType::User => (claims.user_durations, 16, 24),
            CertType::Host => (claims.host_durations, 30 * 24, 70 * 24),
        };
        let own = own.unwrap_or_default();
        let min = dur(&own.min)?.unwrap_or(Duration::from_secs(300));
        // A longer default or a larger minimum raises the usual limit.
        let max = dur(&own.max)?.unwrap_or(
            HOUR.saturating_mul(max)
                .max(min)
                .max(dur(&own.default)?.unwrap_or_default()),
        );
        Ok(Self {
            min: min.min(max),
            max,
            default: dur(&own.default)?
                .unwrap_or_else(|| HOUR.saturating_mul(default).min(max).max(min)),
            ..base
        })
    }

    /// Limits for issuing in the web UI.
    pub fn ssh_web(kind: CertType) -> Self {
        Self {
            min: Duration::from_secs(300),
            default: match kind {
                CertType::User => HOUR * 24,
                CertType::Host => HOUR * 720,
            },
            max: HOUR * 8760,
            backdate: Duration::ZERO,
            renewal: true,
            renewal_after_expiry: false,
        }
    }

    pub fn new(cfg: &CaConfig, p: Option<&Provisioner>) -> R<Self> {
        let d = cfg.durations()?;
        let claims = p.and_then(|p| p.claims.clone()).unwrap_or_default();
        let own = claims.x509.unwrap_or_default().durations;
        let min = dur(&own.min)?.unwrap_or(d.min);
        let max = dur(&own.max)?.unwrap_or(d.max);
        Ok(Self {
            min,
            max,
            default: dur(&own.default)?.unwrap_or_else(|| d.default.min(max).max(min)),
            backdate: d.backdate,
            renewal: !cfg.certificates.disable_renewal && !claims.disable_renewal,
            renewal_after_expiry: cfg.certificates.allow_renewal_after_expiry
                || claims.allow_renewal_after_expiry,
        })
    }
}

impl Provisioner {
    fn parse(v: Value) -> R<Self> {
        if let Some(t) = v.get("type").and_then(Value::as_str)
            && !["JWK", "OIDC", "ACME", "X5C", "SSHPOP"].contains(&t)
        {
            return Err(bad(format!("The type “{t}” is not supported.")));
        }
        serde_json::from_value(v).map_err(bad)
    }

    /// The provisioner may issue SSH certificates.
    pub fn ssh_enabled(&self) -> bool {
        self.claims
            .as_ref()
            .and_then(|c| c.ssh.as_ref())
            .is_some_and(|s| s.enabled)
    }

    /// Public key of a JWK provisioner.
    pub fn jwk(&self) -> Option<Jwk> {
        let d = self.details.jwk.as_ref()?;
        Jwk::parse(&serde_json::from_str(&b64_text(&d.public_key)?).ok()?).ok()
    }

    /// Root certificates of an X5C provisioner.
    pub fn x5c_roots(&self) -> Vec<ParsedCert> {
        self.details
            .x5c
            .iter()
            .flat_map(|d| &d.roots)
            .filter_map(|r| ParsedCert::all_from_pem(&b64_text(r)?).ok())
            .flatten()
            .collect()
    }

    /// Value for the certificate extension.
    pub fn extension(&self) -> Option<ProvisionerId> {
        if self
            .claims
            .as_ref()
            .is_some_and(|c| c.disable_smallstep_extensions)
        {
            return None;
        }
        Some(ProvisionerId {
            kind: self.kind.number(),
            name: self.name.clone(),
            credential: match self.kind {
                Kind::Jwk => self.jwk().map(|k| k.kid).unwrap_or_default(),
                Kind::Oidc => self
                    .details
                    .oidc
                    .as_ref()
                    .map(|o| o.client_id.clone())
                    .unwrap_or_default(),
                _ => String::new(),
            },
        })
    }

    /// Checks and normalizes the values; only the details of its own type are kept.
    fn validate(&mut self) -> R<()> {
        self.name = self.name.trim().to_string();
        if self.name.is_empty() {
            return Err(invalid("The provisioner needs a name."));
        }
        if self.name.chars().count() > 100 || self.name.chars().any(char::is_control) {
            return Err(bad(
                "The name must not be longer than 100 characters or contain control characters.",
            ));
        }
        if let Some(c) = &mut self.claims {
            if let Some(x) = &mut c.x509 {
                x.durations.normalize()?;
            }
            if let Some(ssh) = &mut c.ssh {
                for d in [&mut ssh.user_durations, &mut ssh.host_durations]
                    .into_iter()
                    .flatten()
                {
                    d.normalize()?;
                }
            }
        }
        let d = std::mem::take(&mut self.details);
        match self.kind {
            Kind::Jwk => {
                let mut jwk = d.jwk.unwrap_or_default();
                let key = b64_text(&jwk.public_key)
                    .and_then(|t| serde_json::from_str::<Value>(&t).ok())
                    .ok_or_else(|| bad("The public key (JWK) is missing."))?;
                let key = Jwk::parse(&key).map_err(bad)?;
                jwk.public_key = STANDARD.encode(key.json.to_string());
                if !jwk.encrypted_private_key.is_empty()
                    && b64_text(&jwk.encrypted_private_key)
                        .is_none_or(|t| t.trim().split('.').count() != 5)
                {
                    return Err(bad("The encrypted private key is not a compact JWE."));
                }
                self.details.jwk = Some(jwk);
            }
            Kind::Oidc => {
                let mut o = d.oidc.unwrap_or_default();
                for v in [
                    &mut o.client_id,
                    &mut o.configuration_endpoint,
                    &mut o.tenant_id,
                    &mut o.listen_address,
                    &mut o.username_claim,
                ] {
                    *v = v.trim().to_string();
                }
                if o.client_id.is_empty() || o.configuration_endpoint.is_empty() {
                    return Err(bad("Client ID and discovery URL are required."));
                }
                if o.username_claim.len() > 100 || o.username_claim.contains(char::is_whitespace) {
                    return Err(bad("The field for the SSH username is invalid."));
                }
                for list in [
                    &mut o.admins,
                    &mut o.domains,
                    &mut o.groups,
                    &mut o.reserved_usernames,
                ] {
                    *list = list
                        .iter()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                }
                for d in &mut o.domains {
                    *d = d.trim_start_matches('@').to_lowercase();
                }
                self.details.oidc = Some(o);
            }
            Kind::Acme => {
                let a = d.acme.unwrap_or_default();
                if a.require_eab {
                    return Err(bad("External Account Binding (EAB) is not available."));
                }
                if let Some(c) = a
                    .challenges
                    .iter()
                    .find(|c| !["HTTP_01", "DNS_01", "TLS_ALPN_01"].contains(&c.as_str()))
                {
                    return Err(bad(format!("The challenge “{c}” is not supported.")));
                }
                self.details.acme = Some(a);
            }
            Kind::X5c => {
                let x = d.x5c.unwrap_or_default();
                let mut pem = String::new();
                for r in &x.roots {
                    let certs = b64_text(r)
                        .and_then(|t| ParsedCert::all_from_pem(&t).ok())
                        .ok_or_else(|| bad("The root certificates are not valid PEM."))?;
                    for c in certs {
                        if !c.is_ca() {
                            return Err(bad(format!(
                                "“{}” is not a CA certificate.",
                                c.info().subject
                            )));
                        }
                        pem += &c.to_pem();
                    }
                }
                if pem.is_empty() {
                    return Err(bad("At least one root certificate is required."));
                }
                self.details.x5c = Some(X5cDetails {
                    roots: vec![STANDARD.encode(pem)],
                });
            }
            Kind::Sshpop => self.details.sshpop = Some(SshpopDetails {}),
        }
        Ok(())
    }

    /// View for the web UI; secrets are masked.
    fn view(&self) -> R<ProvisionerItem> {
        let mut p = self.clone();
        if let Some(o) = &mut p.details.oidc
            && !o.client_secret.is_empty()
        {
            o.client_secret = MASK.into();
        }
        p.webhooks.iter_mut().for_each(Webhook::mask);
        Ok(ProvisionerItem {
            provisioner: serde_json::to_value(&p).map_err(|e| internal(e.to_string()))?,
        })
    }

    /// Entry for `/provisioners` in the step CLI format. Public!
    pub fn listing(&self) -> Value {
        let mut m = Map::new();
        m.insert("type".into(), self.kind.as_str().into());
        m.insert("name".into(), self.name.clone().into());
        let mut set = |k: &str, v: Value| {
            let empty = match &v {
                Value::Null => true,
                Value::String(s) => s.is_empty(),
                Value::Array(a) => a.is_empty(),
                Value::Bool(b) => !b,
                _ => false,
            };
            if !empty {
                m.insert(k.into(), v);
            }
        };
        match self.kind {
            Kind::Jwk => {
                set("key", self.jwk().map(|k| k.json).unwrap_or_default());
                set("encryptedKey", self.encrypted_key().into());
            }
            Kind::Oidc => {
                let o = self.details.oidc.clone().unwrap_or_default();
                set("clientID", o.client_id.into());
                // The step CLI needs the client secret for signing in.
                set("clientSecret", o.client_secret.into());
                set("configurationEndpoint", o.configuration_endpoint.into());
                set("tenantID", o.tenant_id.into());
                set("admins", o.admins.into());
                set("domains", o.domains.into());
                set("groups", o.groups.into());
                set("listenAddress", o.listen_address.into());
            }
            Kind::Acme => {
                let a = self.details.acme.clone().unwrap_or_default();
                set("forceCN", a.force_cn.into());
                let ch: Vec<String> = a
                    .challenges
                    .iter()
                    .map(|c| c.to_lowercase().replace('_', "-"))
                    .collect();
                set("challenges", ch.into());
            }
            Kind::X5c => {
                let roots = self
                    .details
                    .x5c
                    .as_ref()
                    .and_then(|x| x.roots.first().cloned());
                set("roots", roots.unwrap_or_default().into());
            }
            Kind::Sshpop => {}
        }
        if let Some(c) = &self.claims {
            let d = c.x509.clone().unwrap_or_default().durations;
            let ssh = c.ssh.clone().unwrap_or_default();
            let user = ssh.user_durations.unwrap_or_default();
            let host = ssh.host_durations.unwrap_or_default();
            let mut claims = Map::new();
            for (k, v) in [
                ("minTLSCertDuration", d.min),
                ("maxTLSCertDuration", d.max),
                ("defaultTLSCertDuration", d.default),
                ("minUserSSHCertDuration", user.min),
                ("maxUserSSHCertDuration", user.max),
                ("defaultUserSSHCertDuration", user.default),
                ("minHostSSHCertDuration", host.min),
                ("maxHostSSHCertDuration", host.max),
                ("defaultHostSSHCertDuration", host.default),
            ] {
                if !v.is_empty() {
                    claims.insert(k.into(), v.into());
                }
            }
            for (k, v) in [
                ("enableSSHCA", ssh.enabled),
                ("disableRenewal", c.disable_renewal),
                ("allowRenewalAfterExpiry", c.allow_renewal_after_expiry),
            ] {
                if v {
                    claims.insert(k.into(), true.into());
                }
            }
            if !claims.is_empty() {
                set("claims", Value::Object(claims));
            }
        }
        Value::Object(m)
    }

    pub fn encrypted_key(&self) -> String {
        self.details
            .jwk
            .as_ref()
            .and_then(|d| b64_text(&d.encrypted_private_key))
            .unwrap_or_default()
    }

    fn row(&self) -> R<ProvisionerRow> {
        let mut p = self.clone();
        p.webhooks.clear(); // separate table
        Ok(ProvisionerRow {
            id: p.id.clone(),
            name: p.name.clone(),
            doc: serde_json::to_string(&p).map_err(|e| internal(e.to_string()))?,
        })
    }
}

/// Entry that a CA gets when it is created with the “ACME” option.
pub fn default_acme() -> R<ProvisionerRow> {
    default_row(
        Kind::Acme,
        "acme",
        Details {
            acme: Some(AcmeDetails::default()),
            ..Default::default()
        },
    )
}

/// Entry created together with the SSH CA.
pub fn default_sshpop() -> R<ProvisionerRow> {
    default_row(
        Kind::Sshpop,
        SSHPOP_NAME,
        Details {
            sshpop: Some(SshpopDetails {}),
            ..Default::default()
        },
    )
}

fn default_row(kind: Kind, name: &str, details: Details) -> R<ProvisionerRow> {
    Provisioner {
        id: new_id()?,
        kind,
        name: name.into(),
        details,
        claims: None,
        webhooks: Vec::new(),
    }
    .row()
}

pub fn new_id() -> R<String> {
    Ok(hex(&random_bytes::<16>().map_err(|e| internal(e.0))?))
}

/// Random password (160 bits, base32-like in groups).
fn random_password() -> R<String> {
    const ALPHABET: &[u8; 32] = b"abcdefghijkmnpqrstuvwxyz23456789";
    let b = random_bytes::<32>().map_err(|e| internal(e.0))?;
    let chars: Vec<char> = b
        .iter()
        .map(|b| char::from(ALPHABET[usize::from(b & 31)]))
        .collect();
    Ok(chars
        .chunks(8)
        .map(|c| c.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join("-"))
}

fn not_found() -> NodeError {
    NodeError::new(ErrorCode::ItemNotFound, "Not found.")
}

impl Ca {
    /// Reads all provisioners including webhooks (without their secrets).
    pub(crate) fn load_provisioners(c: &rusqlite::Connection) -> R<Vec<Provisioner>> {
        let hooks = db::webhooks(c)?;
        db::provisioners(c)?
            .into_iter()
            .map(|row| {
                let mut p: Provisioner = serde_json::from_str(&row.doc)
                    .map_err(|e| internal(format!("Provisioner “{}”: {e}", row.name)))?;
                p.id = row.id;
                p.webhooks = hooks
                    .iter()
                    .filter(|h| h.provisioner == p.id)
                    .map(|h| {
                        serde_json::from_str(&h.doc)
                            .map_err(|e| internal(format!("Webhook “{}”: {e}", h.name)))
                    })
                    .collect::<R<_>>()?;
                Ok(p)
            })
            .collect()
    }

    pub(crate) fn provisioner(&self, name: &str) -> R<Provisioner> {
        self.provisioners()
            .iter()
            .find(|p| p.name == name)
            .cloned()
            .ok_or_else(not_found)
    }

    pub(crate) fn provisioner_by_id(&self, id: &str) -> Option<Provisioner> {
        self.provisioners().iter().find(|p| p.id == id).cloned()
    }

    pub(crate) fn reload_provisioners(&self) -> R<()> {
        let list = self.with_db(Self::load_provisioners)?;
        self.set_provisioners(Arc::new(list));
        Ok(())
    }

    fn name_free(&self, name: &str, except: &str) -> R<()> {
        if self
            .provisioners()
            .iter()
            .any(|p| p.id != except && p.name == name)
        {
            return Err(invalid(format!(
                "There is already a provisioner with the name “{name}”."
            )));
        }
        Ok(())
    }
}

impl Inner {
    pub(crate) fn provisioners(&self, req: ListProvisioners) -> R<Vec<ProvisionerItem>> {
        let ca = self.ca(&req.id)?;
        ca.provisioners().iter().map(Provisioner::view).collect()
    }

    pub(crate) fn create_provisioner(&self, req: CreateProvisioner) -> R<CreatedProvisioner> {
        let ca = self.editable_ca(&req.id)?;
        let mut p = Provisioner::parse(req.provisioner)?;
        if !p.webhooks.is_empty() {
            return Err(bad(
                "Webhooks can only be added after the provisioner has been created.",
            ));
        }
        let mut password = None;
        if p.kind == Kind::Jwk
            && p.details
                .jwk
                .as_ref()
                .is_none_or(|j| j.public_key.is_empty())
            && !p.name.trim().is_empty()
        {
            let pw = if req.jwk_password.is_empty() {
                let pw = random_password()?;
                password = Some(pw.clone());
                pw
            } else if req.jwk_password.chars().count() < MIN_PASSWORD {
                return Err(invalid(format!(
                    "The password must be at least {MIN_PASSWORD} characters long: the encrypted key can be retrieved by anyone who can reach the CA."
                )));
            } else {
                req.jwk_password
            };
            let (public, jwe) = jose::generate_jwk(&pw).map_err(|e| internal(e.0))?;
            p.details.jwk = Some(JwkDetails {
                public_key: STANDARD.encode(public.json.to_string()),
                encrypted_private_key: STANDARD.encode(jwe),
            });
        }
        p.validate()?;
        p.id = new_id()?;
        if let Some(o) = &p.details.oidc {
            oidc::check(self, &ca, o)?;
        }
        let _op = lock(&ca.op);
        ca.name_free(&p.name, "")?;
        let row = p.row()?;
        ca.with_db(|c| db::insert_provisioner(c, &row))?;
        ca.reload_provisioners()?;
        ca.log.info(
            "Provisioner created",
            &[("name", &p.name), ("type", p.kind.as_str())],
        );
        Ok(CreatedProvisioner {
            provisioner: p.view()?,
            jwk_password: password,
        })
    }

    pub(crate) fn update_provisioner(&self, req: UpdateProvisioner) -> R<ProvisionerItem> {
        let ca = self.editable_ca(&req.id)?;
        let mut p = Provisioner::parse(req.provisioner)?;
        let old = ca.provisioner(&req.name)?;
        if p.kind != old.kind {
            return Err(bad("The type cannot be changed."));
        }
        p.id.clone_from(&old.id);
        if let (Some(new), Some(old)) = (&mut p.details.oidc, &old.details.oidc)
            && new.client_secret == MASK
        {
            new.client_secret.clone_from(&old.client_secret);
        }
        if p.details
            .jwk
            .as_ref()
            .is_none_or(|j| j.public_key.is_empty())
        {
            p.details.jwk.clone_from(&old.details.jwk);
        }
        p.validate()?;
        if let Some(o) = &p.details.oidc {
            oidc::check(self, &ca, o)?;
        }
        let _op = lock(&ca.op);
        ca.name_free(&p.name, &p.id)?;
        let row = p.row()?;
        if !ca.with_db(|c| db::update_provisioner(c, &row))? {
            return Err(not_found());
        }
        ca.reload_provisioners()?;
        ca.forget_oidc(&p.id);
        ca.log.info("Provisioner changed", &[("name", &p.name)]);
        ca.provisioner(&p.name)?.view()
    }

    pub(crate) fn delete_provisioner(&self, req: DeleteProvisioner) -> R<()> {
        let ca = self.editable_ca(&req.id)?;
        let _op = lock(&ca.op);
        let p = ca.provisioner(&req.name)?;
        ca.with_db(|c| db::delete_provisioner(c, &p.id))?;
        ca.reload_provisioners()?;
        ca.forget_oidc(&p.id);
        ca.log.info("Provisioner deleted", &[("name", &p.name)]);
        Ok(())
    }
}

/// Response to `GET /provisioners`.
pub fn listing(list: &[Provisioner]) -> Value {
    json!({
        "provisioners": list.iter().map(Provisioner::listing).collect::<Vec<_>>(),
        "nextCursor": "",
    })
}
