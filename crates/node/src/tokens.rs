//! Verification of the one-time tokens that clients (step CLI) identify themselves with.

use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ca_pki::jose::Jws;
use ca_pki::ssh::Certificate;
use ca_pki::{ParsedCert, hex, sha256};
use ca_protocol::NodeError;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::WebPkiClientVerifier;
use serde_json::Value;

use crate::ca::Ca;
use crate::provisioners::{Kind, OidcDetails, Provisioner};
use crate::ssh::store::{self, SshRow};
use crate::url::{Url, percent_decode};
use crate::{Inner, db, now, oidc};

/// Allowed clock skew.
const LEEWAY: i64 = 60;
const LEGACY_AUDIENCE: &str = "step-certificate-authority";
const RENEW_ISSUER: &str = "step-ca-client/1.0";
const CNF: &str = "x5rt#S256";

/// Rejection of a request: HTTP status and message for the client.
#[derive(Debug)]
pub struct Denied {
    pub status: u16,
    pub message: String,
}

pub type D<T> = Result<T, Denied>;

pub fn denied(status: u16, message: impl Into<String>) -> Denied {
    Denied {
        status,
        message: message.into(),
    }
}

impl From<NodeError> for Denied {
    fn from(e: NodeError) -> Self {
        use ca_protocol::ErrorCode::*;
        match e.code {
            Invalid => denied(403, e.message),
            NotFound | ItemNotFound => denied(404, e.message),
            SshDisabled => denied(501, e.message),
            Archived | NotRunning | Moving => denied(503, e.message),
            _ => {
                tracing::error!(err = %e, "Request to the CA failed");
                denied(500, "Internal error.")
            }
        }
    }
}

fn unauthorized(message: impl Into<String>) -> Denied {
    denied(401, message)
}

/// What a token is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Sign,
    Renew,
    Revoke,
    SshSign,
    SshRenew,
    SshRekey,
    SshRevoke,
}

impl Method {
    fn name(self) -> &'static str {
        match self {
            Self::Sign => "sign",
            Self::Renew => "renew",
            Self::Revoke => "revoke",
            Self::SshSign => "ssh/sign",
            Self::SshRenew => "ssh/renew",
            Self::SshRekey => "ssh/rekey",
            Self::SshRevoke => "ssh/revoke",
        }
    }
}

/// Who identified themselves with the token.
#[derive(Debug)]
pub enum Identity {
    /// Token from the provisioner key (JWK) or from a certificate (X5C).
    Token {
        subject: String,
        sans: Vec<String>,
        /// Fingerprint of the only permitted CSR.
        csr: Option<String>,
        x5c: Option<Box<ParsedCert>>,
        /// Requirements for an SSH certificate.
        ssh: Value,
    },
    Oidc {
        subject: String,
        email: String,
        issuer: String,
        admin: bool,
        /// Content of the token, for the username.
        claims: Value,
    },
}

#[derive(Debug)]
pub struct Authorized {
    pub provisioner: Provisioner,
    pub identity: Identity,
}

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_default()
}

/// Checks the claims of an ID token against the provisioner's rules: email,
/// domain and groups.
pub(crate) fn oidc_identity(o: &OidcDetails, issuer: &str, p: &Value) -> D<Identity> {
    let subject = text(p, "sub").to_string();
    if subject.is_empty() {
        return Err(unauthorized("The token has no subject."));
    }
    let email = match text(p, "email").rsplit_once('@') {
        Some((l, d)) => format!("{l}@{}", d.to_lowercase()),
        None => String::new(),
    };
    // Depending on its settings, Keycloak lists groups with a path (“/admins”).
    let groups: Vec<String> = list(&p["groups"])
        .iter()
        .map(|g| group_name(g).to_string())
        .collect();
    let is_admin = |name: &str| {
        o.admins.iter().any(|a| match a.rsplit_once('@') {
            Some((l, d)) => format!("{l}@{}", d.to_lowercase()) == name,
            None => group_name(a) == name,
        })
    };
    let admin = (!email.is_empty() && is_admin(&email)) || groups.iter().any(|g| is_admin(g));
    if !email.is_empty() && p["email_verified"] == Value::Bool(false) {
        return Err(unauthorized("The email address is not verified."));
    }
    if !o.domains.is_empty()
        && !admin
        && !email
            .rsplit_once('@')
            .is_some_and(|(_, d)| o.domains.iter().any(|x| x == d))
    {
        return Err(unauthorized(
            "This email domain is not allowed for the provisioner.",
        ));
    }
    if !o.groups.is_empty()
        && !o
            .groups
            .iter()
            .any(|g| groups.iter().any(|x| x == group_name(g)))
    {
        return Err(unauthorized(
            "None of the groups in the token is allowed for the provisioner.",
        ));
    }
    Ok(Identity::Oidc {
        subject,
        email,
        issuer: issuer.to_string(),
        admin,
        claims: p.clone(),
    })
}

fn group_name(g: &str) -> &str {
    g.strip_prefix('/').unwrap_or(g)
}

fn list(v: &Value) -> Vec<String> {
    match v {
        Value::String(s) => vec![s.clone()],
        Value::Array(a) => a
            .iter()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect(),
        _ => Vec::new(),
    }
}

/// Checks the time claims and returns the expiry.
#[allow(clippy::cast_possible_truncation)]
fn check_times(p: &Value) -> D<i64> {
    let time = |k: &str| -> D<Option<i64>> {
        match &p[k] {
            Value::Null => Ok(None),
            v => v
                .as_f64()
                .map(|f| Some(f as i64))
                .ok_or_else(|| unauthorized(format!("The token contains an invalid “{k}”."))),
        }
    };
    let t = now();
    let exp = time("exp")?.ok_or_else(|| unauthorized("The token has no expiry date."))?;
    if t >= exp.saturating_add(LEEWAY) {
        return Err(unauthorized("The token has expired."));
    }
    for k in ["nbf", "iat"] {
        if time(k)?.is_some_and(|v| v > t + LEEWAY) {
            return Err(unauthorized(
                "The token is not valid yet. Is the clock correct on both machines?",
            ));
        }
    }
    Ok(exp)
}

/// Matching audience for this CA. Returns the fragment (`x5c/<name>`)
/// verbatim; the step CLI does not always encode the name in it.
fn match_audience(dns: &[String], p: &Value, method: Method) -> Option<String> {
    list(&p["aud"]).into_iter().find_map(|aud| {
        let (base, fragment) = aud.split_once('#').unwrap_or((&aud, ""));
        if base == LEGACY_AUDIENCE && matches!(method, Method::Sign | Method::Revoke) {
            return Some(fragment.to_string());
        }
        let u = Url::parse(base)?;
        let path = u.path().strip_prefix("/1.0").unwrap_or(u.path());
        (u.scheme == "https"
            && !u.userinfo
            && path.strip_prefix('/') == Some(method.name())
            && dns
                .iter()
                .any(|d| d.trim_matches(['[', ']']).eq_ignore_ascii_case(&u.host)))
        .then(|| fragment.to_string())
    })
}

/// Provisioner named by the fragment (`x5c/<name>`) and issuer of the token.
fn named<'a>(
    list: &'a [Provisioner],
    kind: Kind,
    fragment: &str,
    p: &Value,
) -> Option<&'a Provisioner> {
    let prefix = format!("{}/", kind.as_str().to_lowercase());
    let decoded = percent_decode(fragment);
    let names = [fragment, &decoded].map(|f| f.strip_prefix(&prefix));
    list.iter()
        .find(|x| x.kind == kind && names.contains(&Some(&x.name)) && text(p, "iss") == x.name)
}

/// Certificates from a header field of the token.
fn header_certs(jws: &Jws, name: &str) -> D<Vec<ParsedCert>> {
    let bad = || unauthorized("The certificate in the token is invalid.");
    let certs = jws
        .header
        .get(name)
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty() && a.len() <= 10)
        .ok_or_else(bad)?
        .iter()
        .map(|c| {
            let der = STANDARD.decode(c.as_str()?).ok()?;
            ParsedCert::from_der(&der).ok()
        })
        .collect::<Option<Vec<_>>>()
        .ok_or_else(bad)?;
    Ok(certs)
}

/// Verifies a certificate chain against the roots: valid and intended for clients.
fn verify_chain(chain: &[ParsedCert], roots: &[ParsedCert]) -> Result<(), String> {
    let (leaf, rest) = chain.split_first().ok_or("empty chain")?;
    let mut store = rustls::RootCertStore::empty();
    store.add_parsable_certificates(roots.iter().map(|r| CertificateDer::from(r.der().to_vec())));
    let verifier = WebPkiClientVerifier::builder_with_provider(
        Arc::new(store),
        Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
    )
    .build()
    .map_err(|e| e.to_string())?;
    let rest: Vec<CertificateDer<'_>> = rest.iter().map(|c| c.der().into()).collect();
    verifier
        .verify_client_cert(&leaf.der().into(), &rest, UnixTime::now())
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// Invalidates a token. Fails if it has already been used – even before a
/// restart, because the list is kept in the database.
fn consume(ca: &Ca, provisioner: &str, id: &[u8], exp: i64) -> D<()> {
    let mut key = provisioner.as_bytes().to_vec();
    key.push(0);
    key.extend_from_slice(id);
    let key = hex(&sha256(&key));
    if ca.with_db(|c| db::use_token(c, &key, exp.saturating_add(2 * LEEWAY)))? {
        Ok(())
    } else {
        Err(unauthorized("The token has already been used."))
    }
}

/// Identifier for single use: `claim`, otherwise the hash of the token.
fn token_id(jws: &Jws, claim: &str) -> Vec<u8> {
    match text(&jws.payload, claim) {
        "" => jws.content_hash().to_vec(),
        id => format!("{claim}:{id}").into_bytes(),
    }
}

fn parse(token: &str) -> D<Jws> {
    Jws::parse(token).map_err(|e| unauthorized(e.0))
}

/// An SSH certificate its holder identified themselves with.
#[derive(Debug)]
pub struct SshProof {
    pub provisioner: Provisioner,
    pub cert: Certificate,
    pub row: SshRow,
    pub subject: String,
}

/// The token comes from the holder of an SSH certificate (SSHPOP).
pub fn is_sshpop(token: &str) -> bool {
    Jws::parse(token).is_ok_and(|j| j.header.contains_key("sshpop"))
}

impl Inner {
    /// Verifies a token signed with the key of an SSH certificate from this CA
    /// and invalidates it. Whether the certificate has expired is
    /// checked by the caller.
    pub(crate) fn authorize_sshpop(&self, ca: &Ca, token: &str, method: Method) -> D<SshProof> {
        let jws = parse(token)?;
        let p = &jws.payload;
        let provisioners = ca.provisioners();
        let prov = match_audience(&ca.config()?.dns_names, p, method)
            .and_then(|f| named(&provisioners, Kind::Sshpop, &f, p))
            .ok_or_else(|| {
                unauthorized("There is no matching provisioner for this token on this CA.")
            })?;
        let cert = jws
            .header_str("sshpop")
            .and_then(|s| STANDARD.decode(s).ok())
            .and_then(|b| Certificate::from_blob(&b).ok())
            .ok_or_else(|| unauthorized("The SSH certificate in the token is invalid."))?;
        // The whole certificate is compared, not just the serial number.
        let row = ca
            .with_db(|c| store::get(c, &cert.spec.serial.to_string()))?
            .filter(|r| r.blob == cert.blob())
            .ok_or_else(|| unauthorized("The certificate was not issued by this CA."))?;
        let key = cert.spec.key.spki().map_err(|e| unauthorized(e.0))?;
        jws.verify(&key).map_err(|e| unauthorized(e.0))?;
        if row.revoked_at.is_some() {
            return Err(unauthorized("The certificate is revoked."));
        }
        let exp = check_times(p)?;
        let subject = text(p, "sub").to_string();
        if subject.is_empty() {
            return Err(unauthorized("The token has no subject."));
        }
        consume(ca, &prov.id, &token_id(&jws, "jti"), exp)?;
        Ok(SshProof {
            provisioner: prov.clone(),
            cert,
            row,
            subject,
        })
    }

    /// Verifies a one-time token for issuing or revoking and invalidates it.
    pub(crate) fn authorize(&self, ca: &Ca, token: &str, method: Method) -> D<Authorized> {
        let jws = parse(token)?;
        let dns = ca.config()?.dns_names;
        let provisioners = ca.provisioners();
        let unknown =
            || unauthorized("There is no matching provisioner for this token on this CA.");
        let p = &jws.payload;
        match match_audience(&dns, p, method) {
            Some(fragment) if fragment.is_empty() => {
                let kid = jws.header_str("kid").unwrap_or_default();
                let prov = provisioners
                    .iter()
                    .find(|x| x.kind == Kind::Jwk && x.name == text(p, "iss"))
                    .ok_or_else(unknown)?;
                let key = prov.jwk().filter(|k| k.kid == kid).ok_or_else(unknown)?;
                jws.verify(&key.spki).map_err(|e| unauthorized(e.0))?;
                Self::finish(ca, prov, &jws, None)
            }
            Some(fragment) => {
                let prov = named(&provisioners, Kind::X5c, &fragment, p).ok_or_else(unknown)?;
                let chain = header_certs(&jws, "x5c")?;
                verify_chain(&chain, &prov.x5c_roots()).map_err(|e| {
                    ca.log.warn("X5C certificate rejected", &[("err", &e)]);
                    unauthorized(
                        "The certificate in the token is not valid or does not come from a trusted CA.",
                    )
                })?;
                let leaf = chain.into_iter().next().ok_or_else(unknown)?;
                if !leaf.may_sign() {
                    return Err(unauthorized(
                        "The certificate in the token must not be used for signing.",
                    ));
                }
                jws.verify(leaf.spki()).map_err(|e| unauthorized(e.0))?;
                // If the certificate comes from this CA, revocation counts as well.
                if self.is_revoked(ca, &leaf)? {
                    return Err(unauthorized("The certificate in the token is revoked."));
                }
                Self::finish(ca, prov, &jws, Some(leaf))
            }
            None => self.authorize_oidc(ca, &provisioners, &jws, method, unknown),
        }
    }

    /// Common checks for JWK and X5C after the signature.
    fn finish(ca: &Ca, prov: &Provisioner, jws: &Jws, leaf: Option<ParsedCert>) -> D<Authorized> {
        let p = &jws.payload;
        let exp = check_times(p)?;
        let subject = text(p, "sub").to_string();
        if subject.is_empty() {
            return Err(unauthorized("The token has no subject."));
        }
        let csr = match &p["cnf"][CNF] {
            Value::Null => None,
            Value::String(s) => Some(s.clone()),
            _ => return Err(unauthorized("The token contains an invalid binding.")),
        };
        consume(ca, &prov.id, &token_id(jws, "jti"), exp)?;
        let mut sans = list(&p["sans"]);
        if sans.is_empty() {
            sans.push(subject.clone());
        }
        Ok(Authorized {
            provisioner: prov.clone(),
            identity: Identity::Token {
                subject,
                sans,
                csr,
                x5c: leaf.map(Box::new),
                ssh: p["step"]["ssh"].clone(),
            },
        })
    }

    fn authorize_oidc(
        &self,
        ca: &Ca,
        provisioners: &[Provisioner],
        jws: &Jws,
        method: Method,
        unknown: impl Fn() -> Denied,
    ) -> D<Authorized> {
        let p = &jws.payload;
        let (aud, azp, kid) = (list(&p["aud"]), text(p, "azp"), jws.header_str("kid"));
        for prov in provisioners.iter().filter(|x| x.kind == Kind::Oidc) {
            let o = prov.details.oidc.clone().unwrap_or_default();
            if !aud.contains(&o.client_id) || !(azp.is_empty() || azp == o.client_id) {
                continue;
            }
            let keys = oidc::keys(self, ca, prov, kid).map_err(|e| denied(503, e.message))?;
            if text(p, "iss") != keys.issuer {
                continue; // same client ID at another provider
            }
            if !keys.select(kid).iter().any(|k| jws.verify(&k.spki).is_ok()) {
                return Err(unauthorized("The signature of the token is invalid."));
            }
            let exp = check_times(p)?;
            let identity = oidc_identity(&o, &keys.issuer, p)?;
            let admin = matches!(&identity, Identity::Oidc { admin: true, .. });
            if matches!(method, Method::Revoke | Method::SshRevoke) && !admin {
                return Err(unauthorized(
                    "With OIDC, only the admins of the provisioner may revoke.",
                ));
            }
            consume(ca, &prov.id, &token_id(jws, "nonce"), exp)?;
            return Ok(Authorized {
                provisioner: prov.clone(),
                identity,
            });
        }
        Err(unknown())
    }

    /// Token for renewal: signed with the key of the certificate in its
    /// header. Needed when the certificate has already expired for mTLS.
    pub(crate) fn authorize_renew(&self, ca: &Ca, token: &str) -> D<ParsedCert> {
        let jws = parse(token)?;
        let leaf = header_certs(&jws, "x5cInsecure")?
            .into_iter()
            .next()
            .ok_or_else(|| unauthorized("The token contains no certificate."))?;
        jws.verify(leaf.spki()).map_err(|e| unauthorized(e.0))?;
        // Only certificates from this CA; this replaces the chain verification,
        // which would fail for expired certificates.
        let row = self.issued(ca, &leaf)?;
        let p = &jws.payload;
        let exp = check_times(p)?;
        let info = leaf.info();
        let iss = text(p, "iss");
        if match_audience(&ca.config()?.dns_names, p, Method::Renew).is_none()
            || (iss != RENEW_ISSUER && iss != row.provisioner)
            || text(p, "sub") != info.common_name
        {
            return Err(unauthorized("The token does not match this renewal."));
        }
        consume(ca, "renew", &token_id(&jws, "jti"), exp)?;
        Ok(leaf)
    }
}
