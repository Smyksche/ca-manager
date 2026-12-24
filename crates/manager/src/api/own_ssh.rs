//! “My SSH access”: anyone who signed in via OIDC can get a certificate here
//! themselves. Whether and for which name is decided by the CA server, based
//! on the rules of the provisioner that trusts the same issuer.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use ca_protocol::*;
use futures_util::future::join_all;
use serde::Deserialize;
use serde_json::{Value, json};

use super::cas::{Res, St, audit, audit_text, ca_event, change, node_err};
use super::error::JsonBody;
use super::middleware::{ClientIp, CurrentUser};
use super::session::Authed;
use super::{ApiError, AppState};
use crate::audit::action;
use crate::store::IdpType;

/// Maximum age of the sign-in when issuing. Anyone locked out at the provider
/// gets no new certificates after that.
const FRESH_MS: i64 = 3_600_000;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/me/ssh", get(overview))
        .route("/me/ssh/{id}/certificates", post(issue))
        .route("/me/ssh/{id}/certificates/{serial}/revoke", post(revoke))
}

/// Claims of the ID token; `None` if the session has none.
fn claims(a: &Authed) -> Option<Value> {
    serde_json::from_str(&a.session.claims).ok()
}

fn fresh(s: &AppState, a: &Authed) -> bool {
    s.clock.now_ms() - a.session.created_at < FRESH_MS
}

fn reauth() -> ApiError {
    ApiError::new(
        StatusCode::FORBIDDEN,
        "reauth_required",
        "Your sign-in is too old. Please sign in again.",
    )
}

async fn overview(State(s): St, CurrentUser(me): CurrentUser) -> Res {
    let oidc = me.user.source.as_ref().filter(|p| p.kind == IdpType::Oidc);
    let claims = claims(&me).filter(|_| oidc.is_some());
    let mut items = Vec::new();
    let mut incomplete = false;
    if let Some(claims) = &claims {
        let cas = s.nodes.list_cas(false).await.map_err(node_err)?;
        let (online, offline): (Vec<_>, Vec<_>) =
            cas.iter().partition(|c| c["node"]["online"] != false);
        incomplete = !offline.is_empty();
        let calls = online.into_iter().map(|ca| {
            let id = ca["id"].as_str().unwrap_or_default().to_string();
            let claims = claims.clone();
            let nodes = &s.nodes;
            async move { (ca, nodes.call(&id.clone(), GetSshOwn { id, claims }).await) }
        });
        for (ca, res) in join_all(calls).await {
            match res {
                Ok(own) if own.options.is_empty() && own.certificates.is_empty() => {}
                Ok(own) => items.push(json!({
                    "ca": { "id": ca["id"], "name": ca["name"] },
                    "options": own.options,
                    "certificates": own.certificates,
                })),
                Err(e) if matches!(e.code, ErrorCode::SshDisabled | ErrorCode::NotFound) => {}
                Err(e) => {
                    tracing::warn!(ca = %ca["id"], err = %e, "fetch own SSH access");
                    incomplete = true;
                }
            }
        }
    }
    Ok(Json(json!({
        "available": oidc.is_some(),
        "fresh": claims.is_some() && fresh(&s, &me),
        "incomplete": incomplete,
        "items": items,
    })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct IssueRequest {
    provisioner: String,
    #[serde(default)]
    public_key: String,
    #[serde(default)]
    passphrase: String,
}

async fn issue(
    State(s): St,
    ClientIp(ip): ClientIp,
    CurrentUser(me): CurrentUser,
    Path(id): Path<String>,
    JsonBody(req): JsonBody<IssueRequest>,
) -> Res<Response> {
    let claims = claims(&me).filter(|_| fresh(&s, &me)).ok_or_else(reauth)?;
    let generated = req.public_key.trim().is_empty();
    let mut d = json!({
        "self": true, "type": "user", "provisioner": req.provisioner,
        "mode": if generated { "generated" } else { "publicKey" },
    });
    let msg = IssueSshOwn {
        id: id.clone(),
        claims,
        provisioner: req.provisioner,
        public_key: req.public_key,
        passphrase: req.passphrase,
    };
    let res = s.nodes.call(&id, msg).await;
    match &res {
        Ok(r) => {
            d["serial"] = json!(r.certificate.serial);
            d["principals"] = json!(r.certificate.principals);
            d["validBefore"] = json!(r.certificate.valid_before);
        }
        Err(e) => d["error"] = json!(audit_text(e)),
    }
    let ev = ca_event(action::CA_SSH_ISSUE, &id, res.is_ok()).details(d);
    audit(&s, &me, &ip, ev).await;
    let res = res.map_err(node_err)?;
    Ok((StatusCode::CREATED, Json(json!(res))).into_response())
}

/// Revoking also works with an older sign-in: a lost key should not have to
/// wait.
async fn revoke(
    State(s): St,
    ClientIp(ip): ClientIp,
    CurrentUser(me): CurrentUser,
    Path((id, serial)): Path<(String, String)>,
) -> Res<StatusCode> {
    let claims = claims(&me).ok_or_else(reauth)?;
    let details = json!({ "self": true, "serial": serial });
    let msg = RevokeSshOwn {
        id: id.clone(),
        claims,
        serial,
    };
    change(&s, &me, &ip, action::CA_SSH_REVOKE, &id, msg, details).await?;
    s.nodes.remember_ssh_files(&id).await;
    Ok(StatusCode::NO_CONTENT)
}
