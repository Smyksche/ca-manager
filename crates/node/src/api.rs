//! Endpoints for the step CLI: request, renew and revoke certificates.

use std::sync::{Arc, Weak};

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use ca_pki::{Csr, ParsedCert};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::ca::Ca;
use crate::server::{PeerCert, error};
use crate::sign::{Issued, When};
use crate::tokens::{D, Denied, Identity, Method, denied};
use crate::{Inner, certs, provisioners, ssh};

const MAX_BODY: usize = 256 * 1024;

/// Gives the HTTP endpoints access to their CA without keeping it alive.
#[derive(Clone)]
pub struct Handle {
    pub inner: Weak<Inner>,
    pub id: String,
}

impl IntoResponse for Denied {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        error(status, &self.message)
    }
}

impl Handle {
    /// Runs a request in a blocking thread and logs rejections.
    pub(crate) async fn run<T: IntoResponse + Send + 'static>(
        self,
        f: impl FnOnce(&Inner, &Arc<Ca>) -> D<T> + Send + 'static,
    ) -> Response {
        let gone = || denied(503, "The CA has been shut down.");
        let work = move || -> D<T> {
            let inner = self.inner.upgrade().ok_or_else(gone)?;
            let ca = inner.ca(&self.id)?;
            f(&inner, &ca).inspect_err(|e| {
                ca.log.warn(
                    "Request rejected",
                    &[("status", &e.status.to_string()), ("err", &e.message)],
                );
            })
        };
        match tokio::task::spawn_blocking(work).await {
            Ok(Ok(v)) => v.into_response(),
            Ok(Err(e)) => e.into_response(),
            Err(_) => denied(500, "Internal error.").into_response(),
        }
    }
}

/// The paths without a prefix; the caller also mounts them under `/1.0`.
pub fn routes() -> Router<Handle> {
    Router::new()
        .route("/version", get(version))
        .route("/provisioners", get(list_provisioners))
        .route("/provisioners/{kid}/encrypted-key", get(encrypted_key))
        .route("/sign", post(sign))
        .route("/renew", post(renew))
        .route("/rekey", post(rekey))
        .route("/revoke", post(revoke))
        .merge(ssh::api::routes())
        .layer(DefaultBodyLimit::max(MAX_BODY))
}

pub(crate) fn body<T: DeserializeOwned>(b: &Bytes) -> D<T> {
    serde_json::from_slice(b).map_err(|e| denied(400, format!("Invalid request: {e}")))
}

fn csr(pem: &str) -> D<Csr> {
    if pem.trim().is_empty() {
        return Err(denied(400, "The CSR is missing."));
    }
    ca_pki::parse_csr(pem).map_err(|e| denied(400, e.0))
}

pub(crate) fn when(v: &Value) -> D<Option<When>> {
    match v {
        Value::Null => Ok(None),
        Value::String(s) => When::parse(s).ok_or_else(|| {
            denied(
                400,
                format!("“{s}” is neither a point in time nor a duration."),
            )
        }),
        _ => Err(denied(400, "Invalid time value.")),
    }
}

fn sign_response(i: &Issued) -> Response {
    let (leaf, ca) = (i.cert.to_pem(), i.signer.cert().to_pem());
    let body = json!({ "crt": leaf, "ca": ca, "certChain": [leaf, ca] });
    (StatusCode::CREATED, Json(body)).into_response()
}

async fn version(State(h): State<Handle>) -> Response {
    h.run(|inner, _| Ok(Json(json!({ "version": inner.opts.version }))))
        .await
}

async fn list_provisioners(State(h): State<Handle>) -> Response {
    h.run(|_, ca| Ok(Json(provisioners::listing(&ca.provisioners()))))
        .await
}

async fn encrypted_key(State(h): State<Handle>, Path(kid): Path<String>) -> Response {
    h.run(move |_, ca| {
        ca.provisioners()
            .iter()
            .find(|p| p.jwk().is_some_and(|k| k.kid == kid))
            .map(provisioners::Provisioner::encrypted_key)
            .filter(|k| !k.is_empty())
            .map(|key| Json(json!({ "key": key })))
            .ok_or_else(|| denied(404, "There is no key with this key ID."))
    })
    .await
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct SignBody {
    csr: String,
    ott: String,
    not_before: Value,
    not_after: Value,
}

async fn sign(State(h): State<Handle>, b: Bytes) -> Response {
    h.run(move |inner, ca| {
        let req: SignBody = body(&b)?;
        let csr = csr(&req.csr)?;
        if req.ott.is_empty() {
            return Err(denied(400, "The token is missing."));
        }
        let (nb, na) = (when(&req.not_before)?, when(&req.not_after)?);
        let auth = inner.authorize(ca, &req.ott, Method::Sign)?;
        Ok(sign_response(&inner.sign_csr(ca, &auth, csr, nb, na)?))
    })
    .await
}

fn peer_cert(p: PeerCert) -> D<Option<ParsedCert>> {
    p.0.map(|der| ParsedCert::from_der(&der).map_err(|e| denied(400, e.0)))
        .transpose()
}

fn no_client_cert() -> Denied {
    denied(400, "The client certificate is missing.")
}

async fn renew(
    State(h): State<Handle>,
    Extension(peer): Extension<PeerCert>,
    headers: HeaderMap,
) -> Response {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::to_string);
    h.run(move |inner, ca| {
        let cert = match (peer_cert(peer)?, token) {
            (Some(c), _) => c,
            (None, Some(t)) => inner.authorize_renew(ca, &t)?,
            (None, None) => return Err(no_client_cert()),
        };
        Ok(sign_response(&inner.renew(ca, &cert, None)?))
    })
    .await
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RekeyBody {
    csr: String,
}

async fn rekey(
    State(h): State<Handle>,
    Extension(peer): Extension<PeerCert>,
    b: Bytes,
) -> Response {
    h.run(move |inner, ca| {
        let cert = peer_cert(peer)?.ok_or_else(no_client_cert)?;
        let req: RekeyBody = body(&b)?;
        let csr = csr(&req.csr)?;
        Ok(sign_response(&inner.renew(ca, &cert, Some(csr.spki))?))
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

async fn revoke(
    State(h): State<Handle>,
    Extension(peer): Extension<PeerCert>,
    b: Bytes,
) -> Response {
    h.run(move |inner, ca| {
        let req: RevokeBody = body(&b)?;
        // Like the step CLI: decimal, or hexadecimal with 0x.
        let serial = match req.serial.strip_prefix("0x") {
            Some(_) => certs::normalize_serial(&req.serial),
            None => Some(req.serial.as_str())
                .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
                .and_then(certs::normalize_serial),
        }
        .ok_or_else(|| denied(400, "The serial number is invalid."))?;
        if !req.passive {
            return Err(denied(501, "Only passive revocation is supported."));
        }
        if req.ott.is_empty() {
            let cert = peer_cert(peer)?.ok_or_else(|| {
                denied(400, "Revoking requires a token or the certificate itself.")
            })?;
            inner.issued(ca, &cert)?;
            if ca_pki::serial_to_decimal(&cert.serial_bytes()) != serial {
                return Err(denied(403, "A certificate can only revoke itself."));
            }
        } else {
            let auth = inner.authorize(ca, &req.ott, Method::Revoke)?;
            if let Identity::Token { subject, .. } = &auth.identity
                && certs::normalize_serial(subject).as_deref() != Some(serial.as_str())
            {
                return Err(denied(403, "The token is for a different serial number."));
            }
        }
        inner
            .revoke_serial(ca, &serial, req.reason_code, &req.reason, false)
            .map_err(|e| match e.code {
                ca_protocol::ErrorCode::Invalid => denied(400, e.message),
                _ => e.into(),
            })?;
        Ok(Json(json!({ "status": "ok" })))
    })
    .await
}
