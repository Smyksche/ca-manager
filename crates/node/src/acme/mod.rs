//! ACME server (RFC 8555) for the ACME provisioners of a CA, available at
//! `/acme/<provisioner>/directory`.
//!
//! Every request except the directory is signed with the account key and
//! carries a nonce that is valid only once. Checks run in the background
//! ([`Inner::start_check`]) and are retried for about 30 s.

mod checks;
mod dns;
pub mod store;
mod verify;

use std::collections::{HashSet, VecDeque};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ca_pki::jose::{Jwk, Jws};
use ca_pki::{ParsedCert, San, Sans, base64url, hex, random_bytes};
use ca_protocol::{NodeError, Timestamp};
use serde_json::{Map, Value, json};
use tokio::sync::Semaphore;

use crate::api::Handle;
use crate::ca::{Ca, public_url};
use crate::certs::REASONS;
use crate::provisioners::{Kind, Limits, Provisioner};
use crate::sign;
use crate::tokens::Denied;
use crate::url::Url;
use crate::{Inner, R, db, internal, lock, now};

use store::{Account, Authz, Challenge, Identifier, Order, Status};
pub use verify::Net;

const MAX_BODY: usize = 64 * 1024;
const MAX_NONCES: usize = 20_000;
const ORDER_LIFETIME: i64 = 86_400;
/// Maximum number of names per order.
const MAX_NAMES: usize = 100;
/// Maximum number of open or failed orders per account and day.
const MAX_OPEN_ORDERS: i64 = 300;
/// Maximum number of new accounts per hour and CA.
const MAX_NEW_ACCOUNTS: i64 = 500;
const MAX_CONTACTS: usize = 10;

const ALGORITHMS: [&str; 10] = [
    "ES256", "ES384", "ES512", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "EdDSA",
];

// ---- Errors ----------------------------------------------------------------------

/// Error in RFC 7807 format; `kind` is the ACME error type.
#[derive(Debug)]
struct Problem {
    status: u16,
    kind: &'static str,
    detail: String,
}

type P<T> = Result<T, Problem>;

fn problem(kind: &'static str, detail: impl Into<String>) -> Problem {
    let status = match kind {
        "unauthorized" => 401,
        "orderNotReady" => 403,
        "rateLimited" => 429,
        "serverInternal" => 500,
        _ => 400,
    };
    Problem {
        status,
        kind,
        detail: detail.into(),
    }
}

fn malformed(detail: impl Into<String>) -> Problem {
    problem("malformed", detail)
}

fn not_found(what: &str) -> Problem {
    Problem {
        status: 404,
        ..malformed(format!("{what} does not exist."))
    }
}

impl From<NodeError> for Problem {
    fn from(e: NodeError) -> Self {
        let d = Denied::from(e);
        Self {
            status: d.status,
            kind: match d.status {
                403 => "unauthorized",
                404 => "malformed",
                _ => "serverInternal",
            },
            detail: d.message,
        }
    }
}

fn problem_json(kind: &str, detail: &str) -> Value {
    json!({ "type": format!("urn:ietf:params:acme:error:{kind}"), "detail": detail })
}

impl IntoResponse for Problem {
    fn into_response(self) -> Response {
        let mut body = problem_json(self.kind, &self.detail);
        body["status"] = self.status.into();
        if self.kind == "badSignatureAlgorithm" {
            body["algorithms"] = json!(ALGORITHMS);
        }
        let mut res = reply(self.status, &body);
        res.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/problem+json"),
        );
        res
    }
}

fn reply(status: u16, body: &Value) -> Response {
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (status, axum::Json(body)).into_response()
}

fn set(res: &mut Response, name: header::HeaderName, value: &str) {
    if let Ok(v) = HeaderValue::from_str(value) {
        res.headers_mut().append(name, v);
    }
}

// ---- State -----------------------------------------------------------------------

/// Valid nonces. They live in memory only: after a restart of the CA the
/// client gets a new one via `badNonce`.
#[derive(Debug, Default)]
struct Nonces {
    known: HashSet<String>,
    order: VecDeque<String>,
}

#[derive(Debug)]
pub struct Acme {
    nonces: Mutex<Nonces>,
    slots: Arc<Semaphore>,
}

impl Default for Acme {
    fn default() -> Self {
        Self {
            nonces: Mutex::default(),
            slots: Arc::new(Semaphore::new(checks::PARALLEL_CHECKS)),
        }
    }
}

impl Acme {
    fn nonce(&self) -> R<String> {
        let n = base64url(&random_bytes::<16>().map_err(|e| internal(e.0))?);
        let mut s = lock(&self.nonces);
        s.known.insert(n.clone());
        s.order.push_back(n.clone());
        // Used nonces are still in `order` and drop out here as well.
        while s.order.len() > MAX_NONCES {
            if let Some(old) = s.order.pop_front() {
                s.known.remove(&old);
            }
        }
        Ok(n)
    }

    fn use_nonce(&self, nonce: &str) -> bool {
        lock(&self.nonces).known.remove(nonce)
    }
}

fn new_id() -> P<String> {
    Ok(hex(&random_bytes::<16>().map_err(|e| internal(e.0))?))
}

// ---- Requests --------------------------------------------------------------------

pub fn routes() -> Router<Handle> {
    Router::new()
        .route("/acme/{provisioner}/{*path}", any(dispatch))
        .layer(DefaultBodyLimit::max(MAX_BODY))
}

async fn dispatch(
    State(h): State<Handle>,
    method: Method,
    Path((provisioner, path)): Path<(String, String)>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let work = move || {
        let gone = || Problem {
            status: 503,
            ..problem("serverInternal", "The CA was stopped.")
        };
        let Some(inner) = h.inner.upgrade() else {
            return gone().into_response();
        };
        let Ok(ca) = inner.ca(&h.id) else {
            return gone().into_response();
        };
        let host = headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        let ctx = match Ctx::new(&inner, &ca, host, &provisioner) {
            Ok(c) => c,
            Err(p) => return p.into_response(),
        };
        let mut res = ctx
            .handle(&method, &path, &uri, &headers, &body)
            .unwrap_or_else(|p| {
                ca.log.warn(
                    "ACME request rejected",
                    &[("type", p.kind), ("err", &p.detail)],
                );
                p.into_response()
            });
        if method != Method::GET
            && let Ok(n) = ca.acme.nonce()
        {
            set(
                &mut res,
                header::HeaderName::from_static("replay-nonce"),
                &n,
            );
        }
        set(&mut res, header::CACHE_CONTROL, "no-store");
        let index = format!("<{}/directory>;rel=\"index\"", ctx.base);
        set(&mut res, header::LINK, &index);
        res
    };
    tokio::task::spawn_blocking(work)
        .await
        .unwrap_or_else(|_| problem("serverInternal", "Internal error.").into_response())
}

/// Encodes a name as a path segment.
fn path_segment(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// What a request is signed with.
enum Signer {
    /// Key in the request itself (new account, revocation).
    Key(Box<Jwk>),
    Account(Account),
}

struct Ctx<'a> {
    inner: &'a Inner,
    ca: &'a Arc<Ca>,
    provisioner: Provisioner,
    /// Hostname and port from the request.
    host: Option<Url>,
    /// `https://ca:9000/acme/<provisioner>`
    base: String,
}

impl<'a> Ctx<'a> {
    fn new(inner: &'a Inner, ca: &'a Arc<Ca>, host: &str, name: &str) -> P<Self> {
        let provisioner = ca
            .provisioners()
            .iter()
            .find(|p| p.kind == Kind::Acme && p.name == name)
            .cloned()
            .ok_or_else(|| not_found("This ACME provisioner"))?;
        let cfg = ca.config()?;
        let host = Url::parse(&format!("https://{host}"))
            .filter(|u| !u.userinfo && !u.host.is_empty() && u.target.is_empty());
        // Links use the name by which the client addresses the CA (also behind
        // port forwarding), but only if it belongs to the CA.
        let origin = host
            .as_ref()
            .filter(|u| {
                cfg.dns_names
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(&u.host))
            })
            .map_or_else(|| public_url(&cfg.dns_names, cfg.port), Url::origin);
        Ok(Self {
            inner,
            ca,
            base: format!("{origin}/acme/{}", path_segment(&provisioner.name)),
            provisioner,
            host,
        })
    }

    fn handle(
        &self,
        method: &Method,
        path: &str,
        uri: &Uri,
        headers: &HeaderMap,
        body: &[u8],
    ) -> P<Response> {
        let segments: Vec<&str> = path.split('/').collect();
        match (method.as_str(), segments.as_slice()) {
            ("GET", ["directory"]) => return Ok(self.directory()),
            ("HEAD", ["new-nonce"]) => return Ok(StatusCode::OK.into_response()),
            ("GET", ["new-nonce"]) => {
                let mut res = StatusCode::NO_CONTENT.into_response();
                let nonce = self.ca.acme.nonce()?;
                set(
                    &mut res,
                    header::HeaderName::from_static("replay-nonce"),
                    &nonce,
                );
                return Ok(res);
            }
            ("POST", _) => {}
            _ => {
                return Err(Problem {
                    status: 405,
                    ..malformed("This address only accepts signed POST requests.")
                });
            }
        }
        let (payload, signer) = self.verify_request(uri, headers, body)?;
        let account = match (signer, segments.as_slice()) {
            (Signer::Key(key), ["new-account"]) => return self.new_account(&payload, &key),
            (signer, ["revoke-cert"]) => return self.revoke(&payload, &signer),
            (Signer::Account(a), _) => a,
            (Signer::Key(_), _) => {
                return Err(malformed(
                    "The request must name the account (“kid” instead of “jwk”).",
                ));
            }
        };
        match segments.as_slice() {
            ["new-account"] => Err(malformed(
                "A new account is requested with its key (“jwk” instead of “kid”).",
            )),
            ["account", id] => self.account(&payload, account, id),
            ["account", id, "orders"] => self.orders(&account, id),
            ["new-order"] => self.new_order(&payload, &account),
            ["order", id] => Ok(self.order_response(200, &self.order(&account, id)?)),
            ["order", id, "finalize"] => self.finalize(&payload, &account, id),
            ["authz", id] => self.authz(&payload, &account, id),
            ["challenge", authz, id] => self.challenge(&payload, &account, authz, id),
            ["certificate", serial] => self.certificate(&account, serial),
            ["key-change"] => Err(Problem {
                status: 501,
                ..problem(
                    "serverInternal",
                    "Changing the account key is not supported.",
                )
            }),
            _ => Err(not_found("This address")),
        }
    }

    fn directory(&self) -> Response {
        let url = |p: &str| format!("{}/{p}", self.base);
        reply(
            200,
            &json!({
                "newNonce": url("new-nonce"),
                "newAccount": url("new-account"),
                "newOrder": url("new-order"),
                "revokeCert": url("revoke-cert"),
                "keyChange": url("key-change"),
            }),
        )
    }

    /// Checks format, nonce, address and signature of a request.
    fn verify_request(&self, uri: &Uri, headers: &HeaderMap, body: &[u8]) -> P<(Value, Signer)> {
        let content_type = headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .unwrap_or_default();
        if !content_type
            .trim()
            .eq_ignore_ascii_case("application/jose+json")
        {
            return Err(Problem {
                status: 415,
                ..malformed("The Content-Type must be “application/jose+json”.")
            });
        }
        let jws = Jws::parse_flattened(body).map_err(|e| malformed(e.0))?;
        if !self
            .ca
            .acme
            .use_nonce(jws.header_str("nonce").unwrap_or_default())
        {
            return Err(problem("badNonce", "The nonce is unknown or already used."));
        }
        if !self.same_url(jws.header_str("url").unwrap_or_default(), uri) {
            return Err(problem(
                "unauthorized",
                "The signed address (“url”) is not that of the request.",
            ));
        }
        if !ALGORITHMS.contains(&jws.header_str("alg").unwrap_or_default()) {
            return Err(problem(
                "badSignatureAlgorithm",
                "This signature algorithm is not supported.",
            ));
        }
        let (key, signer) = match (jws.header.get("jwk"), jws.header_str("kid")) {
            (Some(v), None) => {
                let key = public_key(v)?;
                (key.clone(), Signer::Key(Box::new(key)))
            }
            (None, Some(kid)) => {
                let account = self.find_account(kid)?;
                let key = Jwk::parse(&account.jwk).map_err(|e| internal(e.0))?;
                (key, Signer::Account(account))
            }
            _ => {
                return Err(malformed("The request must contain either “jwk” or “kid”."));
            }
        };
        jws.verify(&key.spki)
            .map_err(|_| malformed("The signature of the request is invalid."))?;
        if let Signer::Account(a) = &signer
            && a.deactivated
        {
            return Err(problem("unauthorized", "The account is deactivated."));
        }
        Ok((jws.payload, signer))
    }

    fn same_url(&self, signed: &str, uri: &Uri) -> bool {
        let (Some(signed), Some(own)) = (Url::parse(signed), &self.host) else {
            return false;
        };
        let port = |u: &Url| u.port.unwrap_or(443);
        signed.scheme == "https"
            && signed.host == own.host
            && port(&signed) == port(own)
            && uri
                .path_and_query()
                .is_some_and(|p| p.as_str() == signed.target)
    }

    // ---- Accounts ----------------------------------------------------------------

    fn find_account(&self, kid: &str) -> P<Account> {
        let missing = || {
            problem(
                "accountDoesNotExist",
                "This account does not exist at the CA.",
            )
        };
        // The hostname may have changed since registration.
        let url = Url::parse(kid).ok_or_else(missing)?;
        let prefix = format!("/acme/{}/account/", path_segment(&self.provisioner.name));
        let id = url.target.strip_prefix(&prefix).ok_or_else(missing)?;
        self.ca
            .with_db(|c| store::account(c, &self.provisioner.id, id))?
            .ok_or_else(missing)
    }

    fn account_response(&self, status: u16, a: &Account) -> Response {
        let url = format!("{}/account/{}", self.base, a.id);
        let mut res = reply(
            status,
            &json!({
                "status": if a.deactivated { "deactivated" } else { "valid" },
                "contact": a.contact,
                "orders": format!("{url}/orders"),
            }),
        );
        set(&mut res, header::LOCATION, &url);
        res
    }

    fn new_account(&self, payload: &Value, key: &Jwk) -> P<Response> {
        if !payload.is_object() {
            return Err(malformed("The account details are missing."));
        }
        let find = || {
            self.ca
                .with_db(|c| store::account_by_key(c, &self.provisioner.id, &key.thumbprint))
        };
        if let Some(a) = find()? {
            if a.deactivated {
                return Err(problem("unauthorized", "The account is deactivated."));
            }
            return Ok(self.account_response(200, &a));
        }
        if payload["onlyReturnExisting"] == true {
            return Err(problem(
                "accountDoesNotExist",
                "There is no account for this key.",
            ));
        }
        let account = Account {
            id: new_id()?,
            jwk: key.json.clone(),
            contact: contacts(&payload["contact"])?.unwrap_or_default(),
            deactivated: false,
        };
        let t = now();
        if self.ca.with_db(|c| store::accounts_since(c, t - 3600))? >= MAX_NEW_ACCOUNTS {
            return Err(problem(
                "rateLimited",
                "Too many new accounts were created. Try again later.",
            ));
        }
        self.ca.with_db(|c| {
            store::insert_account(c, &account, &self.provisioner.id, &key.thumbprint, t)
        })?;
        // If two requests arrive at the same time, the first one wins.
        let a = find()?.ok_or_else(|| internal("ACME account missing after creation."))?;
        if a.id != account.id {
            return Ok(self.account_response(200, &a));
        }
        self.ca.log.info(
            "ACME account created",
            &[("account", &a.id), ("provisioner", &self.provisioner.name)],
        );
        Ok(self.account_response(201, &a))
    }

    fn account(&self, payload: &Value, mut account: Account, id: &str) -> P<Response> {
        own(account.id == id)?;
        let contact = contacts(&payload["contact"])?;
        let deactivate = match &payload["status"] {
            Value::Null => false,
            Value::String(s) if s == "deactivated" => true,
            Value::String(s) if s == "valid" => false,
            _ => return Err(malformed("An account can only be deactivated.")),
        };
        if contact.is_some() || deactivate {
            account.contact = contact.unwrap_or(account.contact);
            account.deactivated = deactivate;
            self.ca.with_db(|c| store::update_account(c, &account))?;
            if deactivate {
                self.ca
                    .log
                    .info("ACME account deactivated", &[("account", &account.id)]);
            }
        }
        Ok(self.account_response(200, &account))
    }

    fn orders(&self, account: &Account, id: &str) -> P<Response> {
        own(account.id == id)?;
        let ids = self
            .ca
            .with_db(|c| store::orders_of(c, &account.id, now()))?;
        let urls: Vec<String> = ids
            .iter()
            .map(|id| format!("{}/order/{id}", self.base))
            .collect();
        Ok(reply(200, &json!({ "orders": urls })))
    }

    // ---- Orders --------------------------------------------------------------------

    fn order(&self, account: &Account, id: &str) -> P<Order> {
        let o = self
            .ca
            .with_db(|c| store::order(c, id, now()))?
            .ok_or_else(|| not_found("This order"))?;
        own(o.account == account.id)?;
        Ok(o)
    }

    fn order_response(&self, status: u16, o: &Order) -> Response {
        let url = format!("{}/order/{}", self.base, o.id);
        let mut body = json!({
            "status": o.status.name(),
            "expires": Timestamp(o.expires_at).to_string(),
            "identifiers": o.authzs.iter().map(|a| json!({
                "type": a.identifier.kind(),
                "value": a.identifier.san().to_string(),
            })).collect::<Vec<_>>(),
            "authorizations": o.authzs.iter()
                .map(|a| format!("{}/authz/{}", self.base, a.id))
                .collect::<Vec<_>>(),
            "finalize": format!("{url}/finalize"),
        });
        for (k, v) in [("notBefore", o.not_before), ("notAfter", o.not_after)] {
            if let Some(t) = v {
                body[k] = Timestamp(t).to_string().into();
            }
        }
        if let (Status::Valid, Some(serial)) = (o.status, &o.serial) {
            body["certificate"] = format!("{}/certificate/{serial}", self.base).into();
        }
        let mut res = reply(status, &body);
        set(&mut res, header::LOCATION, &url);
        if o.status == Status::Processing {
            set(&mut res, header::RETRY_AFTER, "1");
        }
        res
    }

    fn new_order(&self, payload: &Value, account: &Account) -> P<Response> {
        let list = payload["identifiers"]
            .as_array()
            .filter(|l| !l.is_empty())
            .ok_or_else(|| malformed("The order does not contain any names."))?;
        if list.len() > MAX_NAMES {
            return Err(malformed(format!(
                "An order may contain at most {MAX_NAMES} names."
            )));
        }
        let mut names: Vec<Identifier> = Vec::new();
        for v in list {
            let id = identifier(v)?;
            if !names.contains(&id) {
                names.push(id);
            }
        }
        let sans: Vec<San> = names.iter().map(Identifier::san).collect();
        self.ca
            .policy()
            .check("", &sans)
            .map_err(|e| problem("rejectedIdentifier", e))?;
        let t = now();
        if self.ca.with_db(|c| store::open_orders(c, &account.id, t))? >= MAX_OPEN_ORDERS {
            return Err(problem(
                "rateLimited",
                "The account has too many open orders. Try again later.",
            ));
        }
        let mut order = Order {
            id: new_id()?,
            account: account.id.clone(),
            status: Status::Pending,
            expires_at: t + ORDER_LIFETIME,
            not_before: time(&payload["notBefore"])?,
            not_after: time(&payload["notAfter"])?,
            serial: None,
            authzs: Vec::new(),
        };
        for identifier in names {
            let kinds = self.challenge_kinds(&identifier);
            if kinds.is_empty() {
                return Err(problem(
                    "rejectedIdentifier",
                    format!(
                        "No suitable check for {} is enabled on the provisioner “{}”.",
                        identifier.san(),
                        self.provisioner.name
                    ),
                ));
            }
            let challenges = kinds
                .into_iter()
                .map(|kind| {
                    Ok(Challenge {
                        id: new_id()?,
                        kind: kind.into(),
                        token: base64url(&random_bytes::<32>().map_err(|e| internal(e.0))?),
                        status: Status::Pending,
                        error: None,
                        validated_at: None,
                    })
                })
                .collect::<P<_>>()?;
            order.authzs.push(Authz {
                id: new_id()?,
                identifier,
                status: Status::Pending,
                challenges,
            });
        }
        self.ca.with_db(|c| store::insert_order(c, &order))?;
        let names: Vec<String> = sans.iter().map(ToString::to_string).collect();
        self.ca.log.info(
            "ACME order created",
            &[
                ("order", &order.id),
                ("account", &account.id),
                ("names", &names.join(", ")),
            ],
        );
        Ok(self.order_response(201, &order))
    }

    /// Checks that are possible for a name and enabled on the provisioner.
    fn challenge_kinds(&self, id: &Identifier) -> Vec<&'static str> {
        let enabled = self
            .provisioner
            .details
            .acme
            .as_ref()
            .map(|a| a.challenges.as_slice())
            .unwrap_or_default();
        [
            ("HTTP_01", "http-01", !id.wildcard()),
            ("DNS_01", "dns-01", matches!(id, Identifier::Dns { .. })),
            ("TLS_ALPN_01", "tls-alpn-01", !id.wildcard()),
        ]
        .into_iter()
        .filter(|(key, _, possible)| {
            *possible && (enabled.is_empty() || enabled.iter().any(|c| c == key))
        })
        .map(|(_, kind, _)| kind)
        .collect()
    }

    fn finalize(&self, payload: &Value, account: &Account, id: &str) -> P<Response> {
        let order = self.order(account, id)?;
        match order.status {
            Status::Ready => {}
            Status::Valid | Status::Processing => return Ok(self.order_response(200, &order)),
            Status::Pending => {
                return Err(problem(
                    "orderNotReady",
                    "Not all names have been validated yet.",
                ));
            }
            _ => {
                return Err(problem("orderNotReady", "The order has expired or failed."));
            }
        }
        let bad = |m: String| problem("badCSR", m);
        let der = decode(&payload["csr"]).ok_or_else(|| bad("The CSR is missing.".into()))?;
        let csr = ca_pki::parse_csr_der(&der).map_err(|e| bad(e.0))?;
        let sans: Vec<San> = order.authzs.iter().map(|a| a.identifier.san()).collect();
        check_csr(&csr, &sans).map_err(bad)?;
        if Jwk::parse(&account.jwk).is_ok_and(|k| k.spki == csr.spki) {
            return Err(bad(
                "The certificate needs a different key than the account.".into(),
            ));
        }
        let force_cn = self
            .provisioner
            .details
            .acme
            .as_ref()
            .is_some_and(|a| a.force_cn);
        let common_name = if csr.common_name.is_empty() && force_cn {
            // A common name holds at most 64 characters.
            sans.iter()
                .map(ToString::to_string)
                .find(|s| s.len() <= 64)
                .unwrap_or_default()
        } else {
            csr.common_name
        };
        let limits = Limits::new(&self.ca.config()?, Some(&self.provisioner))?;
        if !self.ca.with_db(|c| store::claim_order(c, &order.id))? {
            return Ok(self.order_response(200, &self.order(account, id)?));
        }
        let res = self
            .inner
            .sign(
                self.ca,
                sign::Order {
                    common_name,
                    sans: Sans(sans),
                    spki: csr.spki,
                    key_algorithm: csr.key_algorithm,
                    not_before: order.not_before,
                    not_after: order.not_after,
                    limits,
                    provisioner: Some(&self.provisioner),
                    x5c: None,
                },
            )
            .and_then(|issued| {
                let serial = issued.cert.info().serial;
                self.ca
                    .with_db(|c| store::complete_order(c, &order, &serial))
            });
        if let Err(e) = res {
            // After a rejection (policy, webhook) the client may try again.
            self.ca.with_db(|c| store::release_order(c, &order.id))?;
            return Err(e.into());
        }
        Ok(self.order_response(200, &self.order(account, id)?))
    }

    fn certificate(&self, account: &Account, serial: &str) -> P<Response> {
        let (row, owner) = self
            .ca
            .with_db(|c| Ok((db::get_cert(c, serial)?, store::cert_account(c, serial)?)))?;
        let row = row.ok_or_else(|| not_found("This certificate"))?;
        own(owner == account.id)?;
        let cert = ParsedCert::from_der(&row.der).map_err(|e| internal(e.0))?;
        let chain = cert.to_pem() + &self.ca.intermediate().to_pem();
        let mut res = chain.into_response();
        res.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/pem-certificate-chain"),
        );
        Ok(res)
    }

    // ---- Authorizations --------------------------------------------------------------

    fn find_authz(&self, account: &Account, id: &str) -> P<(Order, Authz)> {
        let missing = || not_found("This authorization");
        let order = self
            .ca
            .with_db(|c| store::order_of_authz(c, id))?
            .ok_or_else(missing)?;
        let mut order = self.order(account, &order)?;
        let i = order
            .authzs
            .iter()
            .position(|a| a.id == id)
            .ok_or_else(missing)?;
        let authz = order.authzs.swap_remove(i);
        Ok((order, authz))
    }

    fn challenge_json(&self, authz: &Authz, ch: &Challenge) -> Value {
        let mut v = json!({
            "type": ch.kind,
            "url": format!("{}/challenge/{}/{}", self.base, authz.id, ch.id),
            "token": ch.token,
            "status": ch.status.name(),
        });
        if let Some(t) = ch.validated_at {
            v["validated"] = Timestamp(t).to_string().into();
        }
        if let Some((kind, detail)) = &ch.error {
            v["error"] = problem_json(kind, detail);
        }
        v
    }

    fn authz(&self, payload: &Value, account: &Account, id: &str) -> P<Response> {
        let (mut order, mut authz) = self.find_authz(account, id)?;
        match &payload["status"] {
            Value::Null => {}
            Value::String(s) if s == "deactivated" => {
                self.ca.with_db(|c| store::deactivate_authz(c, id))?;
                (order, authz) = self.find_authz(account, id)?;
            }
            _ => return Err(malformed("An authorization can only be deactivated.")),
        }
        let mut body = json!({
            "identifier": { "type": authz.identifier.kind(), "value": authz.identifier.host() },
            "status": authz.status.name(),
            "expires": Timestamp(order.expires_at).to_string(),
            "challenges": authz.challenges.iter()
                .map(|ch| self.challenge_json(&authz, ch))
                .collect::<Vec<_>>(),
        });
        if authz.identifier.wildcard() {
            body["wildcard"] = true.into();
        }
        let mut res = reply(200, &body);
        if authz
            .challenges
            .iter()
            .any(|c| c.status == Status::Processing)
        {
            set(&mut res, header::RETRY_AFTER, "1");
        }
        Ok(res)
    }

    fn challenge(&self, payload: &Value, account: &Account, authz: &str, id: &str) -> P<Response> {
        let find = || {
            let (_, a) = self.find_authz(account, authz)?;
            let ch = a
                .challenges
                .iter()
                .find(|c| c.id == id)
                .cloned()
                .ok_or_else(|| not_found("This challenge"))?;
            P::Ok((a, ch))
        };
        let (mut a, mut ch) = find()?;
        // An empty payload only queries the state, `{}` starts the check.
        if payload.is_object() && a.status == Status::Pending && ch.status == Status::Pending {
            self.inner.start_check(self.ca, &ch.id)?;
            (a, ch) = find()?;
        }
        let mut res = reply(200, &self.challenge_json(&a, &ch));
        let up = format!("<{}/authz/{}>;rel=\"up\"", self.base, a.id);
        set(&mut res, header::LINK, &up);
        if ch.status == Status::Processing {
            set(&mut res, header::RETRY_AFTER, "1");
        }
        Ok(res)
    }

    // ---- Revocation --------------------------------------------------------------------

    fn revoke(&self, payload: &Value, signer: &Signer) -> P<Response> {
        let cert = decode(&payload["certificate"])
            .and_then(|der| ParsedCert::from_der(&der).ok())
            .ok_or_else(|| malformed("The certificate is missing or invalid."))?;
        let serial = cert.info().serial;
        let (row, owner) = self
            .ca
            .with_db(|c| Ok((db::get_cert(c, &serial)?, store::cert_account(c, &serial)?)))?;
        let row = row
            .filter(|r| r.der == cert.der() && r.provisioner_id == self.provisioner.id)
            .ok_or_else(|| {
                problem(
                    "unauthorized",
                    "The certificate was not issued through this ACME provisioner.",
                )
            })?;
        // Revocation is open to the account that ordered the certificate, or to
        // whoever holds its private key.
        let allowed = match signer {
            Signer::Account(a) => a.id == owner,
            Signer::Key(k) => k.spki == *cert.spki(),
        };
        if !allowed {
            return Err(problem(
                "unauthorized",
                "This account or key is not allowed to revoke the certificate.",
            ));
        }
        let reason = match &payload["reason"] {
            Value::Null => 0,
            v => v
                .as_i64()
                .filter(|r| u8::try_from(*r).is_ok_and(|r| REASONS.contains(&r)))
                .ok_or_else(|| problem("badRevocationReason", "Unknown revocation reason."))?,
        };
        if row.revoked_at.is_some() {
            return Err(problem(
                "alreadyRevoked",
                "The certificate is already revoked.",
            ));
        }
        self.inner
            .revoke_serial(self.ca, &serial, reason, "", true)?;
        Ok(StatusCode::OK.into_response())
    }
}

/// Access to own objects only.
fn own(mine: bool) -> P<()> {
    if mine {
        return Ok(());
    }
    Err(problem("unauthorized", "This belongs to another account."))
}

fn decode(v: &Value) -> Option<Vec<u8>> {
    // Some clients append padding characters.
    URL_SAFE_NO_PAD
        .decode(v.as_str()?.trim_end_matches('='))
        .ok()
        .filter(|b| !b.is_empty())
}

/// Reads an account's key and keeps only the required fields.
fn public_key(v: &Value) -> P<Jwk> {
    let bad = |m: String| problem("badPublicKey", m);
    let fields: Map<String, Value> = ["kty", "crv", "x", "y", "n", "e", "d", "k"]
        .iter()
        .filter_map(|k| Some(((*k).to_string(), v.get(*k)?.clone())))
        .collect();
    let key = Jwk::parse(&Value::Object(fields)).map_err(|e| bad(e.0))?;
    if let Some(n) = decode(&key.json["n"])
        && !(256..=1024).contains(&n.iter().skip_while(|b| **b == 0).count())
    {
        return Err(bad("RSA keys must have 2048 to 8192 bits.".into()));
    }
    Ok(key)
}

fn contacts(v: &Value) -> P<Option<Vec<String>>> {
    let bad = |m: &str| problem("invalidContact", m);
    let list = match v {
        Value::Null => return Ok(None),
        Value::Array(l) if l.len() <= MAX_CONTACTS => l,
        _ => return Err(bad("The contact details are invalid.")),
    };
    list.iter()
        .map(|c| {
            let c = c.as_str().unwrap_or_default();
            if !c.starts_with("mailto:") {
                return Err(problem(
                    "unsupportedContact",
                    "Only email addresses (mailto:) are supported as contacts.",
                ));
            }
            if c.len() > 320 || !c.contains('@') || c.contains(char::is_control) {
                return Err(bad("The email address in the contact is invalid."));
            }
            Ok(c.to_string())
        })
        .collect::<P<_>>()
        .map(Some)
}

fn time(v: &Value) -> P<Option<i64>> {
    match v {
        Value::Null => Ok(None),
        Value::String(s) if s.is_empty() => Ok(None),
        v => v
            .as_str()
            .and_then(Timestamp::parse)
            .map(|t| Some(t.0))
            .ok_or_else(|| malformed("Invalid time in the order.")),
    }
}

/// Reads a name from an order.
fn identifier(v: &Value) -> P<Identifier> {
    let value = v["value"].as_str().unwrap_or_default();
    let bad = || problem("rejectedIdentifier", format!("Invalid name “{value}”."));
    match v["type"].as_str() {
        Some("ip") => value
            .parse::<std::net::IpAddr>()
            .map(|ip| Identifier::Ip(ip.to_canonical()))
            .map_err(|_| bad()),
        Some("dns") => {
            let Ok(San::Dns(name)) = San::parse(value) else {
                return Err(bad());
            };
            let base = name.strip_prefix("*.");
            let host = base.unwrap_or(&name);
            // If the name ends in a number, the system would read it as an IP address
            // (`10.1` = 10.0.0.1).
            let last = host.rsplit('.').next().unwrap_or_default();
            let number = last.bytes().all(|b| b.is_ascii_digit()) || last.starts_with("0x");
            if name.len() != value.len() || number {
                return Err(bad());
            }
            Ok(Identifier::Dns {
                name: host.to_string(),
                wildcard: base.is_some(),
            })
        }
        _ => Err(problem(
            "unsupportedIdentifier",
            "Certificates are only available for DNS names and IP addresses.",
        )),
    }
}

/// The names in the CSR must be exactly those of the order.
fn check_csr(csr: &ca_pki::Csr, order: &[San]) -> Result<(), String> {
    let mut names: HashSet<String> = HashSet::new();
    let mut add = |san: &San| match san {
        San::Dns(d) => {
            names.insert(d.to_lowercase());
            Ok(())
        }
        San::Ip(ip) => {
            names.insert(ip.to_canonical().to_string());
            Ok(())
        }
        other => Err(format!("The CSR contains the disallowed name “{other}”.")),
    };
    csr.sans.iter().try_for_each(&mut add)?;
    if !csr.common_name.is_empty() {
        San::parse(&csr.common_name)
            .map_err(|e| e.0)
            .and_then(|san| add(&san))?;
    }
    if names == order.iter().map(ToString::to_string).collect() {
        Ok(())
    } else {
        Err("The names in the CSR do not match those of the order.".into())
    }
}

#[cfg(test)]
mod tests;
