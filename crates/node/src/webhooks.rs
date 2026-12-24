//! Webhooks: ask an external service for permission before issuing.
//!
//! Format and signature as in step-ca. Only “authorizing”: enriching
//! webhooks are for certificate templates, which are not supported here.

use std::time::Duration;

use axum::http::Method;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ca_pki::ssh::{CertSpec, CertType, PublicKey, USER_EXTENSIONS};
use ca_pki::{ParsedCert, San, hex, hmac_sha256, random_bytes};
use ca_protocol::*;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::ca::Ca;
use crate::db::{self, WebhookRow};
use crate::provisioners::{MASK, Provisioner, new_id};
use crate::url::Url;
use crate::{Inner, R, internal, invalid, lock};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct Webhook {
    pub id: String,
    pub name: String,
    pub url: String,
    pub kind: String,
    pub cert_type: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub secret: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bearer_token: Option<BearerToken>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub basic_auth: Option<BasicAuth>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub disable_tls_client_auth: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct BearerToken {
    pub bearer_token: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BasicAuth {
    pub username: String,
    pub password: String,
}

/// Secret values; stored sealed in the database.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Secrets {
    pub secret: String,
    pub credential: String,
}

fn bad(msg: impl std::fmt::Display) -> NodeError {
    invalid(format!("Invalid webhook data: {msg}"))
}

pub(crate) fn aad(ca: &str, webhook: &str) -> Vec<u8> {
    format!("ca:{ca}:webhook:{webhook}").into_bytes()
}

impl Webhook {
    fn parse(v: Value) -> R<Self> {
        let mut w: Self = serde_json::from_value(v).map_err(bad)?;
        w.name = w.name.trim().to_string();
        if w.name.is_empty() || w.name.chars().count() > 100 {
            return Err(bad("The name must be 1–100 characters long."));
        }
        match w.kind.as_str() {
            "AUTHORIZING" => {}
            "ENRICHING" => {
                return Err(bad(
                    "Enriching webhooks are not supported because there are no certificate templates.",
                ));
            }
            k => return Err(bad(format!("The kind “{k}” is not supported."))),
        }
        match w.cert_type.as_str() {
            "" => w.cert_type = "ALL".into(),
            "ALL" | "X509" | "SSH" => {}
            t => return Err(bad(format!("The certificate type “{t}” is unknown."))),
        }
        w.url = w.url.trim().to_string();
        match Url::parse(&w.url) {
            Some(u) if u.scheme != "https" || u.host.is_empty() => {
                return Err(bad("The URL must start with https://."));
            }
            Some(u) if u.userinfo => {
                return Err(bad(
                    "Credentials do not belong in the URL; use the authentication settings instead.",
                ));
            }
            Some(_) => {}
            None => return Err(bad("The URL is invalid.")),
        }
        if w.bearer_token.is_some() && w.basic_auth.is_some() {
            return Err(bad("Either bearer token or basic auth, not both."));
        }
        Ok(w)
    }

    fn credential(&mut self) -> Option<&mut String> {
        match (&mut self.bearer_token, &mut self.basic_auth) {
            (Some(b), _) => Some(&mut b.bearer_token),
            (_, Some(b)) => Some(&mut b.password),
            _ => None,
        }
    }

    pub fn mask(&mut self) {
        self.secret = MASK.into();
        if let Some(c) = self.credential() {
            *c = MASK.into();
        }
    }

    /// Separates the secrets and checks characters that end up in headers.
    fn split(&mut self, secret: String) -> R<Secrets> {
        self.secret.clear();
        let credential = self.credential().map(std::mem::take).unwrap_or_default();
        if (self.bearer_token.is_some() && !credential.bytes().all(|b| b.is_ascii_graphic()))
            || credential.chars().any(char::is_control)
        {
            return Err(bad("The credentials contain invalid characters."));
        }
        if self.bearer_token.is_some() && credential.is_empty() {
            return Err(bad("The bearer token is missing."));
        }
        if self
            .basic_auth
            .as_ref()
            .is_some_and(|b| b.username.is_empty() || b.username.contains(':'))
        {
            return Err(bad("The username is missing or contains a colon."));
        }
        Ok(Secrets { secret, credential })
    }
}

/// Details of the certificate a webhook decides on.
pub(crate) struct Subject<'a> {
    pub common_name: &'a str,
    pub sans: &'a [San],
    pub public_key: Vec<u8>,
    pub key_algorithm: &'static str,
    pub not_before: i64,
    pub not_after: i64,
    /// Certificate the client identified itself with (X5C).
    pub x5c: Option<&'a ParsedCert>,
}

fn key_algorithm(name: &str) -> &'static str {
    match name {
        n if n.starts_with("RSA") => "RSA",
        "Ed25519" => "Ed25519",
        _ => "ECDSA",
    }
}

impl<'a> Subject<'a> {
    pub fn new(
        common_name: &'a str,
        sans: &'a [San],
        public_key: Vec<u8>,
        algorithm: &str,
        (not_before, not_after): (i64, i64),
        x5c: Option<&'a ParsedCert>,
    ) -> Self {
        Self {
            common_name,
            sans,
            public_key,
            key_algorithm: key_algorithm(algorithm),
            not_before,
            not_after,
            x5c,
        }
    }

    fn body(&self) -> R<Value> {
        let (mut dns, mut ips, mut emails, mut uris) = (vec![], vec![], vec![], vec![]);
        for s in self.sans {
            match s {
                San::Dns(d) => dns.push(d.clone()),
                San::Ip(i) => ips.push(i.to_string()),
                San::Email(e) => emails.push(e.clone()),
                San::Uri(u) => uris.push(u.clone()),
            }
        }
        let mut body = json!({
            "x509Certificate": {
                "version": 3,
                "subject": { "commonName": self.common_name },
                "dnsNames": dns,
                "ipAddresses": ips,
                "emailAddresses": emails,
                "uris": uris,
                "keyUsage": ["digitalSignature"],
                "extKeyUsage": ["serverAuth", "clientAuth"],
                "publicKey": STANDARD.encode(&self.public_key),
                "publicKeyAlgorithm": self.key_algorithm,
                "notBefore": Timestamp(self.not_before),
                "notAfter": Timestamp(self.not_after),
                "raw": null,
            },
        });
        add_x5c(&mut body, self.x5c)?;
        Ok(body)
    }
}

fn add_x5c(body: &mut Value, x5c: Option<&ParsedCert>) -> R<()> {
    let Some(c) = x5c else { return Ok(()) };
    let info = c.info();
    body["x5cCertificate"] = json!({
        "raw": STANDARD.encode(c.der()),
        "publicKey": STANDARD.encode(c.spki_der().map_err(|e| internal(e.0))?),
        "publicKeyAlgorithm": key_algorithm(&info.key_algorithm),
        "notBefore": Timestamp(info.not_before),
        "notAfter": Timestamp(info.not_after),
    });
    body["authorizationPrincipal"] = info.common_name.into();
    Ok(())
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Decision {
    allow: bool,
    error: Option<DecisionError>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct DecisionError {
    code: String,
    message: String,
}

impl Inner {
    /// Asks the provisioner's webhooks about a TLS certificate.
    pub(crate) fn authorize_webhooks(
        &self,
        ca: &Ca,
        p: &Provisioner,
        subject: &Subject<'_>,
    ) -> R<()> {
        self.ask_webhooks(ca, p, "SSH", subject.body()?)
    }

    /// Asks the provisioner's webhooks about an SSH certificate.
    pub(crate) fn authorize_ssh_webhooks(
        &self,
        ca: &Ca,
        p: &Provisioner,
        spec: &CertSpec,
        signer: &PublicKey,
        x5c: Option<&ParsedCert>,
    ) -> R<()> {
        let (kind, extensions) = match spec.kind {
            CertType::User => ("user", &USER_EXTENSIONS[..]),
            CertType::Host => ("host", &[][..]),
        };
        let extensions: Map<String, Value> = extensions
            .iter()
            .map(|e| ((*e).to_string(), "".into()))
            .collect();
        let mut body = json!({
            "sshCertificate": {
                "nonce": null,
                "serial": spec.serial,
                "type": kind,
                "keyId": spec.key_id,
                "principals": spec.principals,
                "criticalOptions": {},
                "extensions": extensions,
                "reserved": null,
                "publicKey": STANDARD.encode(spec.key.blob()),
                "signatureKey": STANDARD.encode(signer.blob()),
                "validBefore": spec.valid_before,
                "validAfter": spec.valid_after,
            },
        });
        add_x5c(&mut body, x5c)?;
        self.ask_webhooks(ca, p, "X509", body)
    }

    /// Asks all webhooks except those for the certificate type `other`. Without
    /// the explicit approval of every single one, nothing is issued.
    fn ask_webhooks(&self, ca: &Ca, p: &Provisioner, other: &str, mut body: Value) -> R<()> {
        body["timestamp"] = json!(Timestamp::now());
        body["provisionerName"] = p.name.clone().into();
        let body = body.to_string();
        for w in p.webhooks.iter().filter(|w| w.cert_type != other) {
            self.call_webhook(ca, w, &body).map_err(|reason| {
                ca.log.warn(
                    "Webhook denied the request",
                    &[
                        ("webhook", &w.name),
                        ("provisioner", &p.name),
                        ("err", &reason),
                    ],
                );
                invalid(format!(
                    "The webhook “{}” did not approve the certificate.",
                    w.name
                ))
            })?;
        }
        Ok(())
    }

    fn call_webhook(&self, ca: &Ca, w: &Webhook, body: &str) -> Result<(), String> {
        let text = |e: NodeError| e.message;
        let secrets = self.webhook_secrets(ca, &w.id).map_err(text)?;
        let url = Url::parse(&w.url).ok_or("Invalid URL")?;
        let key = STANDARD
            .decode(&secrets.secret)
            .map_err(|_| "Invalid secret")?;
        let mut headers = vec![
            ("content-type", "application/json".to_string()),
            (
                "x-smallstep-signature",
                hex(&hmac_sha256(&key, body.as_bytes())),
            ),
            ("x-smallstep-webhook-id", w.id.clone()),
        ];
        if w.bearer_token.is_some() {
            headers.push(("authorization", format!("Bearer {}", secrets.credential)));
        } else if let Some(b) = &w.basic_auth {
            let token = STANDARD.encode(format!("{}:{}", b.username, secrets.credential));
            headers.push(("authorization", format!("Basic {token}")));
        }
        let client = ca.http().map_err(text)?;
        let send = || {
            self.rt
                .block_on(client.send(Method::POST, &url, &headers, body.as_bytes().to_vec()))
        };
        let mut res = send();
        // A second attempt after network and server errors.
        if match &res {
            Ok(r) => r.status >= 500,
            Err(e) => !e.timeout,
        } {
            std::thread::sleep(Duration::from_secs(1));
            res = send();
        }
        let res = res.map_err(|e| format!("{}: {}", url.origin(), e.message))?;
        if res.status >= 300 {
            return Err(format!(
                "{} responds with status {}",
                url.origin(),
                res.status
            ));
        }
        let d: Decision =
            serde_json::from_slice(&res.body).map_err(|_| "The response is not valid JSON")?;
        match (d.allow, d.error) {
            (true, _) => Ok(()),
            (false, Some(e)) => Err(format!("{} {}", e.code, e.message)),
            (false, None) => Err("denied".into()),
        }
    }

    fn webhook_secrets(&self, ca: &Ca, id: &str) -> R<Secrets> {
        let sealed = ca
            .with_db(|c| db::webhook_sealed(c, id))?
            .ok_or_else(|| internal("The webhook is missing from the database."))?;
        let plain = self
            .sbox
            .open(&sealed, &aad(&ca.id, id))
            .map_err(|e| internal(format!("Decrypting the webhook secret: {e}")))?;
        serde_json::from_slice(&plain).map_err(|e| internal(e.to_string()))
    }

    fn webhook_row(&self, ca: &Ca, provisioner: &str, w: &Webhook, s: &Secrets) -> R<WebhookRow> {
        let json = |v: serde_json::Result<String>| v.map_err(|e| internal(e.to_string()));
        Ok(WebhookRow {
            id: w.id.clone(),
            provisioner: provisioner.to_string(),
            name: w.name.clone(),
            doc: json(serde_json::to_string(w))?,
            sealed: self
                .sbox
                .seal(
                    json(serde_json::to_string(s))?.as_bytes(),
                    &aad(&ca.id, &w.id),
                )
                .map_err(|e| internal(e.0))?,
        })
    }

    /// Secrets of all webhooks of a CA for the backup.
    pub(crate) fn all_webhook_secrets(&self, ca: &Ca) -> R<Vec<Value>> {
        let mut out = Vec::new();
        for p in ca.provisioners().iter() {
            for w in &p.webhooks {
                let s = self.webhook_secrets(ca, &w.id)?;
                out.push(json!({
                    "provisioner": p.name, "webhook": w.name,
                    "secret": s.secret, "credential": s.credential,
                }));
            }
        }
        Ok(out)
    }

    pub(crate) fn create_webhook(&self, req: CreateWebhook) -> R<Value> {
        let ca = self.editable_ca(&req.id)?;
        let mut w = Webhook::parse(req.webhook)?;
        let _op = lock(&ca.op);
        let p = ca.provisioner(&req.provisioner)?;
        if p.webhooks.iter().any(|x| x.name == w.name) {
            return Err(invalid(format!(
                "There is already a webhook with the name “{}”.",
                w.name
            )));
        }
        w.id = new_id()?;
        let secret = STANDARD.encode(random_bytes::<64>().map_err(|e| internal(e.0))?);
        let secrets = w.split(secret)?;
        let row = self.webhook_row(&ca, &p.id, &w, &secrets)?;
        ca.with_db(|c| db::put_webhook(c, &row))?;
        ca.reload_provisioners()?;
        ca.log.info(
            "Webhook created",
            &[("provisioner", &p.name), ("webhook", &w.name)],
        );
        w.mask();
        w.secret = secrets.secret; // shown only now
        serde_json::to_value(w).map_err(|e| internal(e.to_string()))
    }

    pub(crate) fn update_webhook(&self, req: UpdateWebhook) -> R<Value> {
        let ca = self.editable_ca(&req.id)?;
        let mut w = Webhook::parse(req.webhook)?;
        let _op = lock(&ca.op);
        let p = ca.provisioner(&req.provisioner)?;
        let old = p
            .webhooks
            .iter()
            .find(|x| x.name == req.name)
            .ok_or_else(|| NodeError::new(ErrorCode::ItemNotFound, "Not found."))?;
        w.id.clone_from(&old.id);
        w.name.clone_from(&old.name);
        let same_auth = w.bearer_token.is_some() == old.bearer_token.is_some()
            && w.basic_auth.is_some() == old.basic_auth.is_some();
        let stored = self.webhook_secrets(&ca, &old.id)?;
        if same_auth
            && let Some(c) = w.credential()
            && (c.is_empty() || c == MASK)
        {
            c.clone_from(&stored.credential);
        }
        let secrets = w.split(stored.secret)?;
        let row = self.webhook_row(&ca, &p.id, &w, &secrets)?;
        ca.with_db(|c| db::put_webhook(c, &row))?;
        ca.reload_provisioners()?;
        ca.log.info(
            "Webhook changed",
            &[("provisioner", &p.name), ("webhook", &w.name)],
        );
        w.mask();
        serde_json::to_value(w).map_err(|e| internal(e.to_string()))
    }

    pub(crate) fn delete_webhook(&self, req: DeleteWebhook) -> R<()> {
        let ca = self.editable_ca(&req.id)?;
        let _op = lock(&ca.op);
        let p = ca.provisioner(&req.provisioner)?;
        let w = p
            .webhooks
            .iter()
            .find(|x| x.name == req.name)
            .ok_or_else(|| NodeError::new(ErrorCode::ItemNotFound, "Not found."))?;
        ca.with_db(|c| db::delete_webhook(c, &w.id))?;
        ca.reload_provisioners()?;
        ca.log.info(
            "Webhook deleted",
            &[("provisioner", &p.name), ("webhook", &w.name)],
        );
        Ok(())
    }
}
