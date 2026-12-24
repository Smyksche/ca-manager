//! Endpoints for `step ssh`: issue, renew, revoke.

use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ca_pki::ParsedCert;
use ca_pki::ssh::{CertType, Certificate, PublicKey};
use ca_protocol::SshPerson;
use serde::Deserialize;
use serde_json::{Value, json};

use super::store::SshRow;
use super::{SshOrder, parse_serial, time, valid_principal};
use crate::api::{Handle, body, when};
use crate::ca::Ca;
use crate::now;
use crate::provisioners::{Limits, OidcDetails};
use crate::sign::When;
use crate::tokens::{Authorized, D, Identity, Method, denied, is_sshpop};
use crate::{Inner, invalid};

pub fn routes() -> Router<Handle> {
    Router::new()
        .route("/ssh/sign", post(sign))
        .route("/ssh/renew", post(renew))
        .route("/ssh/rekey", post(rekey))
        .route("/ssh/revoke", post(revoke))
        .route("/ssh/roots", get(roots))
        .route("/ssh/federation", get(roots))
}

/// Certificate details, in the request as well as in the token.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(super) struct Options {
    cert_type: String,
    #[serde(rename = "keyID")]
    key_id: String,
    principals: Vec<String>,
    valid_after: Value,
    valid_before: Value,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct SignBody {
    public_key: String,
    ott: String,
    add_user_public_key: Option<String>,
    #[serde(flatten)]
    options: Options,
}

/// Verified details for issuance.
#[derive(Debug)]
pub(super) struct Wanted {
    kind: CertType,
    key_id: String,
    pub(super) principals: Vec<String>,
    after: Option<When>,
    before: Option<When>,
}

fn kind(s: &str) -> D<Option<CertType>> {
    match s {
        "" => Ok(None),
        "user" => Ok(Some(CertType::User)),
        "host" => Ok(Some(CertType::Host)),
        _ => Err(denied(400, format!("Unknown certificate type “{s}”."))),
    }
}

fn public_key(b64: &str) -> D<PublicKey> {
    STANDARD
        .decode(b64)
        .ok()
        .filter(|b| !b.is_empty())
        .ok_or_else(|| denied(400, "The public SSH key is missing or invalid."))
        .and_then(|b| PublicKey::from_blob(&b).map_err(|e| denied(400, e.0)))
}

/// Details from the token take precedence; if the request specifies them too,
/// they must match.
fn agree<T: PartialEq>(token: Option<T>, request: Option<T>, what: &str) -> D<Option<T>> {
    match (token, request) {
        (Some(t), Some(r)) if t != r => {
            Err(denied(403, format!("{what} does not match the token.")))
        }
        (t, r) => Ok(t.or(r)),
    }
}

fn sorted(list: &[String]) -> Vec<String> {
    let mut v: Vec<String> = list.iter().map(|p| p.to_lowercase()).collect();
    v.sort();
    v.dedup();
    v
}

/// Username as in step-ca: the part before the @, without dots and with `_`
/// instead of other special characters.
fn sanitize(local: &str) -> String {
    local
        .to_lowercase()
        .chars()
        .filter(|c| *c != '.')
        .map(|c| match c {
            'a'..='z' | '0'..='9' | '-' => c,
            _ => '_',
        })
        .collect()
}

/// Accounts that Linux distributions create themselves, plus common accounts
/// with administrative rights in cloud images. Names starting with `_` or
/// `systemd-` count as well.
const SYSTEM_USERS: &[&str] = &[
    "root",
    "daemon",
    "bin",
    "sys",
    "sync",
    "games",
    "man",
    "lp",
    "mail",
    "news",
    "uucp",
    "proxy",
    "www-data",
    "backup",
    "list",
    "irc",
    "gnats",
    "nobody",
    "messagebus",
    "syslog",
    "sshd",
    "sssd",
    "polkitd",
    "uuidd",
    "tcpdump",
    "landscape",
    "adm",
    "operator",
    "halt",
    "shutdown",
    "ftp",
    "http",
    "nginx",
    "apache",
    "mysql",
    "postgres",
    "redis",
    "git",
    "docker",
    "ubuntu",
    "debian",
    "admin",
    "ec2-user",
    "centos",
    "fedora",
    "rocky",
    "almalinux",
    "cloud-user",
    "core",
    "vagrant",
];

/// The name belongs to a system account or is reserved on the provisioner.
fn reserved(o: &OidcDetails, name: &str) -> bool {
    let n = name.to_lowercase();
    SYSTEM_USERS.contains(&n.as_str())
        || n.starts_with('_')
        || n.starts_with("systemd-")
        || o.reserved_usernames.iter().any(|r| r.to_lowercase() == n)
}

/// Username that Linux accepts without special cases.
fn linux_user(name: &str) -> bool {
    name.len() <= 32
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "._-".contains(c))
}

/// Username from the configured claim of the token. It is never adjusted:
/// otherwise two people could end up with the same name.
fn claimed_principal(o: &OidcDetails, claims: &Value) -> D<String> {
    let field = &o.username_claim;
    let name = claims[field.as_str()].as_str().unwrap_or_default();
    if name.is_empty() {
        return Err(denied(
            403,
            format!("The token is missing the username (claim “{field}”)."),
        ));
    }
    if !linux_user(name) {
        return Err(denied(
            403,
            format!("“{name}” is not a valid Linux username."),
        ));
    }
    if reserved(o, name) {
        return Err(denied(403, format!("The username “{name}” is reserved.")));
    }
    Ok(name.to_string())
}

/// Details about the person for the certificate list.
fn person(o: &OidcDetails, identity: &Identity) -> Option<SshPerson> {
    let Identity::Oidc {
        subject,
        email,
        issuer,
        claims,
        ..
    } = identity
    else {
        return None;
    };
    let name = [o.username_claim.as_str(), "preferred_username"]
        .into_iter()
        .find_map(|k| claims[k].as_str().filter(|n| !n.is_empty()))
        .or(Some(email.as_str()).filter(|e| !e.is_empty()))
        .unwrap_or(subject);
    Some(SshPerson {
        name: name.chars().filter(|c| !c.is_control()).take(255).collect(),
        email: email.clone(),
        issuer: issuer.clone(),
        subject: subject.clone(),
    })
}

/// Principals that a signed-in person without admin rights gets from their
/// email address. Reserved names such as `root` are never included, not even
/// for root@example.com.
fn own_principals(o: &OidcDetails, email: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if let Some((local, _)) = email.rsplit_once('@') {
        for p in [sanitize(local), local.to_string(), email.to_string()] {
            if valid_principal(&p) && !reserved(o, &p) && !out.contains(&p) {
                out.push(p);
            }
        }
    }
    out
}

pub(super) fn wanted(o: &OidcDetails, identity: &Identity, req: &Options) -> D<Wanted> {
    let req_kind = kind(&req.cert_type)?;
    let (req_after, req_before) = (when(&req.valid_after)?, when(&req.valid_before)?);
    let some = |s: &str| (!s.is_empty()).then(|| s.to_string());
    match identity {
        Identity::Token { subject, ssh, .. } => {
            if !ssh.is_object() {
                return Err(denied(401, "The token is not valid for SSH certificates."));
            }
            let t: Options = serde_json::from_value(ssh.clone())
                .map_err(|_| denied(401, "The token contains invalid SSH details."))?;
            let kind = kind(&t.cert_type)?.unwrap_or(CertType::User);
            let key_id = some(&t.key_id).unwrap_or_else(|| subject.clone());
            let principals = if t.principals.is_empty() {
                vec![subject.clone()]
            } else {
                t.principals
            };
            agree(Some(kind), req_kind, "The certificate type")?;
            agree(Some(&key_id), some(&req.key_id).as_ref(), "The key ID")?;
            let asked = Some(sorted(&req.principals)).filter(|p| !p.is_empty());
            agree(Some(sorted(&principals)), asked, "The list of principals")?;
            Ok(Wanted {
                kind,
                key_id,
                principals,
                after: agree(
                    when(&t.valid_after)?,
                    req_after,
                    "The start of the lifetime",
                )?,
                before: agree(
                    when(&t.valid_before)?,
                    req_before,
                    "The end of the lifetime",
                )?,
            })
        }
        // Admins choose the type and names themselves.
        Identity::Oidc { admin: true, .. } => Ok(Wanted {
            kind: req_kind.unwrap_or(CertType::User),
            key_id: some(&req.key_id)
                .or_else(|| req.principals.first().cloned())
                .ok_or_else(|| denied(400, "The key ID is missing."))?,
            principals: req.principals.clone(),
            after: req_after,
            before: req_before,
        }),
        Identity::Oidc { email, claims, .. } => {
            if req_kind == Some(CertType::Host) {
                return Err(denied(
                    403,
                    "Only admins of the provisioner can get host certificates via OIDC.",
                ));
            }
            let principals = if o.username_claim.is_empty() {
                own_principals(o, email)
            } else {
                vec![claimed_principal(o, claims)?]
            };
            if principals.is_empty() {
                return Err(denied(
                    403,
                    "The token does not contain an email address from which a username can be derived.",
                ));
            }
            Ok(Wanted {
                kind: CertType::User,
                key_id: some(email).unwrap_or_else(|| principals[0].clone()),
                principals,
                after: req_after,
                before: req_before,
            })
        }
    }
}

fn created(cert: &Certificate) -> Response {
    let body = json!({ "crt": STANDARD.encode(cert.blob()) });
    (StatusCode::CREATED, Json(body)).into_response()
}

fn no_token() -> crate::tokens::Denied {
    denied(400, "The token is missing.")
}

impl Inner {
    pub(super) fn sign_ssh_token(
        &self,
        ca: &Ca,
        auth: &Authorized,
        key: PublicKey,
        req: &Options,
    ) -> D<(Certificate, SshRow)> {
        let oidc = auth.provisioner.details.oidc.clone().unwrap_or_default();
        let w = wanted(&oidc, &auth.identity, req)?;
        let x5c: Option<&ParsedCert> = match &auth.identity {
            Identity::Token { x5c, .. } => x5c.as_deref(),
            Identity::Oidc { .. } => None,
        };
        let t = now();
        let not_before = w.after.map(|v| v.resolve(t));
        Ok(self.sign_ssh(
            ca,
            SshOrder {
                kind: w.kind,
                key,
                key_id: w.key_id,
                principals: w.principals,
                not_before,
                not_after: w.before.map(|v| v.resolve(not_before.unwrap_or(t))),
                limits: Limits::ssh(&ca.config()?, Some(&auth.provisioner), w.kind)?,
                provisioner: Some(&auth.provisioner),
                x5c,
                person: person(&oidc, &auth.identity),
            },
        )?)
    }

    fn renew_ssh_token(
        &self,
        ca: &Ca,
        ott: &str,
        method: Method,
        key: Option<PublicKey>,
    ) -> D<Response> {
        if ott.is_empty() {
            return Err(no_token());
        }
        ca.ssh_signer()?;
        let proof = self.authorize_sshpop(ca, ott, method)?;
        let cert = self.renew_ssh(ca, &proof.provisioner, &proof.cert, &proof.row, key)?;
        Ok(created(&cert))
    }
}

async fn sign(State(h): State<Handle>, b: Bytes) -> Response {
    h.run(move |inner, ca| {
        let req: SignBody = body(&b)?;
        let key = public_key(&req.public_key)?;
        if req.ott.is_empty() {
            return Err(no_token());
        }
        if req.add_user_public_key.is_some_and(|k| !k.is_empty()) {
            return Err(denied(
                501,
                "Creating users on servers (addUser) is not supported.",
            ));
        }
        ca.ssh_signer()?;
        let auth = inner.authorize(ca, &req.ott, Method::SshSign)?;
        let (cert, _) = inner.sign_ssh_token(ca, &auth, key, &req.options)?;
        Ok(created(&cert))
    })
    .await
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct RenewBody {
    ott: String,
    public_key: String,
}

async fn renew(State(h): State<Handle>, b: Bytes) -> Response {
    h.run(move |inner, ca| {
        let req: RenewBody = body(&b)?;
        inner.renew_ssh_token(ca, &req.ott, Method::SshRenew, None)
    })
    .await
}

async fn rekey(State(h): State<Handle>, b: Bytes) -> Response {
    h.run(move |inner, ca| {
        let req: RenewBody = body(&b)?;
        let key = public_key(&req.public_key)?;
        inner.renew_ssh_token(ca, &req.ott, Method::SshRekey, Some(key))
    })
    .await
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct RevokeBody {
    serial: String,
    ott: String,
    reason_code: i64,
    reason: String,
    passive: bool,
}

async fn revoke(State(h): State<Handle>, b: Bytes) -> Response {
    h.run(move |inner, ca| {
        let req: RevokeBody = body(&b)?;
        let serial = parse_serial(&req.serial).map_err(|e| denied(400, e.message))?;
        if !req.passive {
            return Err(denied(501, "Only passive revocation is supported."));
        }
        if req.ott.is_empty() {
            return Err(no_token());
        }
        ca.ssh_signer()?;
        let subject = if is_sshpop(&req.ott) {
            let proof = inner.authorize_sshpop(ca, &req.ott, Method::SshRevoke)?;
            if now() >= time(proof.cert.spec.valid_before) {
                return Err(denied(401, "The certificate has expired."));
            }
            if proof.cert.spec.serial.to_string() != serial {
                return Err(denied(403, "A certificate can only revoke itself."));
            }
            Some(proof.subject)
        } else {
            match inner.authorize(ca, &req.ott, Method::SshRevoke)?.identity {
                Identity::Token { subject, .. } => Some(subject),
                Identity::Oidc { .. } => None, // admins only
            }
        };
        if subject.is_some_and(|s| parse_serial(&s).ok().as_ref() != Some(&serial)) {
            return Err(denied(403, "The token is for a different serial number."));
        }
        inner
            .revoke_ssh_serial(ca, &serial, req.reason_code, &req.reason)
            .map_err(|e| match e.code {
                ca_protocol::ErrorCode::Invalid => denied(400, e.message),
                _ => e.into(),
            })?;
        Ok(Json(json!({ "status": "ok" })))
    })
    .await
}

async fn roots(State(h): State<Handle>) -> Response {
    h.run(|_, ca| {
        let keys = ca
            .meta()
            .ssh
            .ok_or_else(|| denied(404, "SSH is not enabled for this CA."))?;
        let blob = |line: &str| -> D<Value> {
            let key = PublicKey::parse(line).map_err(|e| invalid(e.0))?;
            Ok(STANDARD.encode(key.blob()).into())
        };
        Ok(Json(json!({
            "userKey": [blob(&keys.user)?],
            "hostKey": [blob(&keys.host)?],
        })))
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn principals_from_email() {
        let own = |email| own_principals(&OidcDetails::default(), email);
        assert_eq!(
            own("Alice.Doe@example.com"),
            ["alicedoe", "Alice.Doe", "Alice.Doe@example.com"]
        );
        assert_eq!(own("bob@example.com"), ["bob", "bob@example.com"]);
        assert_eq!(own("root@example.com"), ["root@example.com"]);
        assert_eq!(own("r.oot@example.com"), ["r.oot", "r.oot@example.com"]);
        assert_eq!(own("a,root@example.com"), ["a_root"]);
        assert!(own("").is_empty());
        assert_eq!(own("ubuntu@example.com"), ["ubuntu@example.com"]);
    }

    #[test]
    fn principal_from_claim() {
        let o = OidcDetails {
            username_claim: "preferred_username".into(),
            reserved_usernames: vec!["breakglass".into()],
            ..Default::default()
        };
        let get = |v: Value| claimed_principal(&o, &json!({ "preferred_username": v }));
        for good in ["alice", "alice.doe", "a-b_c2"] {
            assert_eq!(get(good.into()).expect(good), good);
        }
        for bad in [
            "",
            "Alice",
            "alice@example.com",
            "root",
            "www-data",
            "systemd-network",
            "_apt",
            "breakglass",
            "-a",
            "1000",
            "a b",
            "a,root",
            "a\nb",
            "ä",
            "ubuntu",
        ] {
            assert_eq!(get(bad.into()).expect_err(bad).status, 403, "{bad}");
        }
        assert!(get("a".repeat(33).into()).is_err());
        assert!(get(json!(["alice"])).is_err());
        assert!(claimed_principal(&o, &json!({"email": "alice@test.com"})).is_err());
    }
}
