//! SSH CA: manages certificates and serves the public files.

use std::collections::HashMap;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ca_protocol::*;
use serde_json::json;

use super::cas::{
    Admin, Res, RevokeRequest, St, audit, audit_text, ca_event, change, node, node_err,
    status_filter,
};
use super::error::JsonBody;
use super::middleware::ClientIp;
use super::{ApiError, AppState};
use crate::audit::action;

const KRL_FILE: &str = "revoked_keys.krl";
/// Sets up an SSH server; the same for every CA.
const SETUP_FILE: &str = "setup.sh";
const SETUP: &str = include_str!("ssh-setup.sh");

pub fn routes() -> axum::Router<Arc<AppState>> {
    axum::Router::new()
        .route("/cas/{id}/ssh", get(info))
        .route("/cas/{id}/ssh/enable", post(enable))
        .route("/cas/{id}/ssh/certificates", get(list).post(issue))
        .route("/cas/{id}/ssh/certificates/{serial}", get(get_cert))
        .route("/cas/{id}/ssh/certificates/{serial}/revoke", post(revoke))
        .route(
            "/cas/{id}/ssh/certificates/{serial}/revoke-person",
            post(revoke_person),
        )
}

async fn info(State(s): St, Path(id): Path<String>) -> Res {
    let mut info = node(&s, &id, GetSsh { id: id.clone() }).await?;
    if info.enabled {
        info.krl_path = Some(format!("/api/public/cas/{id}/ssh/{KRL_FILE}"));
    }
    Ok(Json(json!(info)))
}

async fn enable(
    State(s): St,
    ClientIp(ip): ClientIp,
    Admin(me): Admin,
    Path(id): Path<String>,
) -> Res {
    let res = s.nodes.call(&id, EnableSsh { id: id.clone() }).await;
    let d = match &res {
        Ok(ApplyResult {
            start_error: Some(e),
            ..
        }) => json!({ "restarted": false, "startError": e }),
        Ok(r) => json!({ "restarted": r.restarted }),
        Err(e) => json!({ "error": audit_text(e) }),
    };
    let ev = ca_event(action::CA_SSH_ENABLE, &id, res.is_ok()).details(d);
    audit(&s, &me, &ip, ev).await;
    let res = res.map_err(node_err)?;
    s.nodes.remember_ssh_files(&id).await;
    Ok(Json(json!(res)))
}

async fn list(
    State(s): St,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Res {
    let status = status_filter(&q)?;
    let kind = match q.get("type").map(String::as_str).unwrap_or("") {
        "" => None,
        "user" => Some(SshCertType::User),
        "host" => Some(SshCertType::Host),
        _ => return Err(ApiError::bad_request("invalid", "Unknown type filter.")),
    };
    let num = |k: &str| q.get(k).and_then(|v| v.parse().ok()).unwrap_or(0);
    let msg = ListSshCerts {
        id: id.clone(),
        query: q.get("q").cloned().unwrap_or_default(),
        status,
        kind,
        offset: num("offset"),
        limit: num("limit"),
    };
    Ok(Json(json!(node(&s, &id, msg).await?)))
}

async fn get_cert(State(s): St, Path((id, serial)): Path<(String, String)>) -> Res {
    let msg = GetSshCert {
        id: id.clone(),
        serial,
    };
    Ok(Json(json!({ "certificate": node(&s, &id, msg).await? })))
}

async fn issue(
    State(s): St,
    ClientIp(ip): ClientIp,
    Admin(me): Admin,
    Path(id): Path<String>,
    JsonBody(input): JsonBody<SshIssueInput>,
) -> Res<Response> {
    let mut d = json!({
        "type": input.kind, "keyId": input.key_id, "principals": input.principals, "mode": "publicKey",
    });
    if input.public_key.trim().is_empty() {
        d["mode"] = json!("generated");
        d["keyType"] = json!(input.key_type);
    }
    let msg = IssueSshCert {
        id: id.clone(),
        input,
    };
    let res = s.nodes.call(&id, msg).await;
    match &res {
        Ok(r) => {
            d["serial"] = json!(r.certificate.serial);
            d["validBefore"] = json!(r.certificate.valid_before);
        }
        Err(e) => d["error"] = json!(audit_text(e)),
    }
    let ev = ca_event(action::CA_SSH_ISSUE, &id, res.is_ok()).details(d);
    audit(&s, &me, &ip, ev).await;
    let res = res.map_err(node_err)?;
    Ok((StatusCode::CREATED, Json(json!(res))).into_response())
}

async fn revoke(
    State(s): St,
    ClientIp(ip): ClientIp,
    Admin(me): Admin,
    Path((id, serial)): Path<(String, String)>,
    JsonBody(req): JsonBody<RevokeRequest>,
) -> Res<StatusCode> {
    let details = json!({ "serial": serial, "reasonCode": req.reason_code });
    let msg = RevokeSshCert {
        id: id.clone(),
        serial,
        reason_code: req.reason_code,
        reason: req.reason,
    };
    change(&s, &me, &ip, action::CA_SSH_REVOKE, &id, msg, details).await?;
    s.nodes.remember_ssh_files(&id).await;
    Ok(StatusCode::NO_CONTENT)
}

async fn revoke_person(
    State(s): St,
    ClientIp(ip): ClientIp,
    Admin(me): Admin,
    Path((id, serial)): Path<(String, String)>,
    JsonBody(req): JsonBody<RevokeRequest>,
) -> Res {
    let details = json!({ "serial": serial, "reasonCode": req.reason_code, "allOfPerson": true });
    let msg = RevokeSshPerson {
        id: id.clone(),
        serial,
        reason_code: req.reason_code,
        reason: req.reason,
    };
    let res = change(&s, &me, &ip, action::CA_SSH_REVOKE, &id, msg, details).await?;
    s.nodes.remember_ssh_files(&id).await;
    Ok(Json(json!(res)))
}

/// Public keys and revocation list without sign-in, so that servers can
/// fetch them automatically.
pub async fn public_file(State(s): St, Path((id, file)): Path<(String, String)>) -> Response {
    let not_found = || (StatusCode::NOT_FOUND, "Not found\n").into_response();
    let pick: fn(SshFiles) -> Option<Vec<u8>> = match file.as_str() {
        "user_ca.pub" => |f| Some(f.user_ca.into_bytes()),
        "host_ca.pub" => |f| Some(f.host_ca.into_bytes()),
        SETUP_FILE => |_| Some(SETUP.as_bytes().to_vec()),
        KRL_FILE => |f| STANDARD.decode(f.krl).ok(),
        _ => return not_found(),
    };
    let data = match s.nodes.ssh_files(&id).await {
        Ok(f) => pick(f),
        Err(e) => match e.code {
            ErrorCode::NotFound | ErrorCode::SshDisabled => return not_found(),
            ErrorCode::Unavailable => {
                return (StatusCode::SERVICE_UNAVAILABLE, "CA not reachable\n").into_response();
            }
            _ => {
                tracing::error!(%file, err = %e, "SSH file not available");
                None
            }
        },
    };
    let Some(data) = data else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Internal error\n").into_response();
    };
    let kind = if file == KRL_FILE {
        "application/octet-stream"
    } else {
        "text/plain; charset=utf-8"
    };
    let headers = [
        (header::CONTENT_TYPE, kind.to_string()),
        (
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{file}\""),
        ),
    ];
    (headers, data).into_response()
}
