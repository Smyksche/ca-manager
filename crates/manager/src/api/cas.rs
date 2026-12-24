//! CA management: forwards requests from the web UI to the responsible CA server,
//! checks permissions and writes the audit log.

use std::collections::HashMap;
use std::sync::Arc;

use axum::Json;
use axum::extract::{FromRequestParts, Path, Query, State};
use axum::http::request::Parts;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ca_protocol::*;
use serde::Deserialize;
use serde_json::{Value, json};

use super::error::JsonBody;
use super::middleware::{ClientIp, CurrentUser};
use super::session::Authed;
use super::{ApiError, AppState};
use crate::audit::{Event, action};
use crate::nodes::{MoveInput, MoveJob, random_id};
use crate::store::{CaMove, Role};

pub(super) type St = State<Arc<AppState>>;
pub(super) type Res<T = Json<Value>> = Result<T, ApiError>;

/// Routes under `/api` (sign-in is checked by the caller).
pub fn routes() -> axum::Router<Arc<AppState>> {
    axum::Router::new()
        .route("/cas", get(list).post(create))
        .route("/cas/defaults", get(defaults))
        .route("/cas/{id}", get(get_ca).patch(update).delete(delete))
        .route("/cas/{id}/start", post(start))
        .route("/cas/{id}/stop", post(stop))
        .route("/cas/{id}/restart", post(restart))
        .route("/cas/{id}/archive", post(archive))
        .route("/cas/{id}/restore", post(restore))
        .route("/cas/{id}/move", post(move_start))
        .route("/cas/{id}/move/resume", post(move_resume))
        .route("/cas/{id}/move/abort", post(move_abort))
        .route("/cas/{id}/backup", post(backup))
        .route("/cas/{id}/secrets", post(secrets_gone))
        .route("/cas/{id}/logs", get(logs))
        .route("/cas/{id}/certs/{which}", get(ca_cert))
        .route("/cas/{id}/config", get(config))
        .route("/cas/{id}/config/history/{hid}", get(config_history))
        .route("/cas/{id}/config/validate", post(config_validate))
        .route("/cas/{id}/config/settings", put(config_settings))
        .route("/cas/{id}/config/raw", put(config_raw))
        .route("/cas/{id}/certificates", get(list_certs).post(issue))
        .route("/cas/{id}/certificates/{serial}", get(get_cert))
        .route("/cas/{id}/certificates/{serial}/revoke", post(revoke))
        .route("/cas/{id}/crl", get(crl))
        .route(
            "/cas/{id}/provisioners",
            get(provisioners).post(provisioner_create),
        )
        .route(
            "/cas/{id}/provisioners/{name}",
            put(provisioner_update).delete(provisioner_delete),
        )
        .route(
            "/cas/{id}/provisioners/{name}/webhooks",
            post(webhook_create),
        )
        .route(
            "/cas/{id}/provisioners/{name}/webhooks/{webhook}",
            put(webhook_update).delete(webhook_delete),
        )
        .route(
            "/cas/{id}/policy",
            get(policy).put(policy_set).delete(policy_delete),
        )
}

/// Signed-in administrator; 403 for other roles.
pub(super) struct Admin(pub(super) Authed);

impl<S: Send + Sync> FromRequestParts<S> for Admin {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, s: &S) -> Result<Self, ApiError> {
        let CurrentUser(a) = CurrentUser::from_request_parts(parts, s).await?;
        if a.user.role == Role::Admin {
            Ok(Self(a))
        } else {
            Err(ApiError::forbidden())
        }
    }
}

/// Maps node errors to HTTP responses.
pub(super) fn node_err(e: NodeError) -> ApiError {
    let (status, code) = match e.code {
        ErrorCode::Invalid => (StatusCode::BAD_REQUEST, "invalid"),
        ErrorCode::NotFound => {
            return ApiError::new(StatusCode::NOT_FOUND, "not_found", "CA not found.");
        }
        ErrorCode::ItemNotFound => (StatusCode::NOT_FOUND, "not_found"),
        ErrorCode::Archived => (StatusCode::CONFLICT, "archived"),
        ErrorCode::Moving => (StatusCode::CONFLICT, "moving"),
        ErrorCode::NotArchived => (StatusCode::CONFLICT, "not_archived"),
        ErrorCode::NotRunning => (StatusCode::CONFLICT, "not_running"),
        ErrorCode::ConfigConflict => (StatusCode::CONFLICT, "config_conflict"),
        ErrorCode::SshDisabled => (StatusCode::CONFLICT, "ssh_disabled"),
        ErrorCode::ActionFailed => (StatusCode::CONFLICT, "ca_action_failed"),
        ErrorCode::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, "node_unavailable"),
        ErrorCode::UnknownOp | ErrorCode::Internal => {
            tracing::error!(err = %e.message, "CA operation failed");
            (StatusCode::INTERNAL_SERVER_ERROR, "ca_error")
        }
    };
    ApiError::new(status, code, e.message)
}

/// Message for the audit log: user errors verbatim, anything else generic.
pub(super) fn audit_text(e: &NodeError) -> &str {
    match e.code {
        ErrorCode::Internal | ErrorCode::UnknownOp => "internal error",
        _ => &e.message,
    }
}

pub(super) async fn node<C: Call>(s: &AppState, id: &str, msg: C) -> Result<C::Reply, ApiError> {
    s.nodes.call(id, msg).await.map_err(node_err)
}

pub(super) async fn audit(s: &AppState, a: &Authed, ip: &str, ev: Event) {
    s.audit.record(&a.actor(ip), ev).await;
}

pub(super) fn ca_event(act: &'static str, id: &str, ok: bool) -> Event {
    let ev = if ok {
        Event::ok(act)
    } else {
        Event::failed(act)
    };
    ev.target("ca", id)
}

/// File name derived from a CA name (`[^A-Za-z0-9._-]` → `-`).
fn safe_filename(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
            out.push(c);
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    let t = out.trim_matches('-');
    if t.is_empty() { "ca".into() } else { t.into() }
}

fn download(content_type: &'static str, filename: &str, body: Vec<u8>) -> Response {
    (
        [
            (header::CONTENT_TYPE, content_type.to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{filename}\""),
            ),
        ],
        body,
    )
        .into_response()
}

// ---- CAs ---------------------------------------------------------------------

async fn list(State(s): St, Query(q): Query<HashMap<String, String>>) -> Res {
    let archived = q.get("archived").is_some_and(|v| v == "true");
    let items = s.nodes.list_cas(archived).await.map_err(node_err)?;
    Ok(Json(json!({ "items": items })))
}

/// `?node=<id>` selects the CA server; the default is the local one.
#[derive(Debug, Deserialize)]
struct NodeQuery {
    node: Option<String>,
}

async fn defaults(State(s): St, _: Admin, Query(q): Query<NodeQuery>) -> Res {
    let d = s.nodes.defaults(q.node.as_deref()).await;
    Ok(Json(json!(d.map_err(node_err)?)))
}

async fn get_ca(State(s): St, Path(id): Path<String>) -> Res {
    Ok(Json(
        json!({ "ca": s.nodes.get_ca(&id).await.map_err(node_err)? }),
    ))
}

async fn create(
    State(s): St,
    ClientIp(ip): ClientIp,
    Admin(me): Admin,
    Query(q): Query<NodeQuery>,
    JsonBody(input): JsonBody<CreateInput>,
) -> Res<Response> {
    let id = random_id("ca").map_err(node_err)?;
    let (name, start_now) = (input.name.clone(), input.start_now);
    let created_by = me.user.username.clone();
    let msg = CreateCa {
        id,
        created_by,
        input,
    };
    let (reply, server) = match s.nodes.create_ca(q.node.as_deref(), msg).await {
        Ok(r) => r,
        Err(e) => {
            let ev = Event::failed(action::CA_CREATE)
                .target("ca", "")
                .details(json!({ "name": name, "error": audit_text(&e) }));
            audit(&s, &me, &ip, ev).await;
            return Err(node_err(e));
        }
    };
    let ca = &reply.ca;
    let mut details = json!({ "name": ca.name, "port": ca.port, "rootMode": ca.root_mode, "keyType": ca.key_type });
    if let Some(server) = server {
        details["node"] = json!(server);
    }
    audit(
        &s,
        &me,
        &ip,
        ca_event(action::CA_CREATE, &ca.id, true).details(details),
    )
    .await;
    if start_now {
        let mut ev = ca_event(action::CA_START, &ca.id, reply.start_error.is_none());
        if let Some(e) = &reply.start_error {
            ev = ev.details(json!({ "error": e }));
        }
        audit(&s, &me, &ip, ev).await;
    }
    let mut body = json!(reply);
    body["ca"] = s.nodes.present(reply.ca).await;
    Ok((StatusCode::CREATED, Json(body)).into_response())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateRequest {
    name: Option<String>,
    description: Option<String>,
    autostart: Option<bool>,
}

async fn update(
    State(s): St,
    ClientIp(ip): ClientIp,
    Admin(me): Admin,
    Path(id): Path<String>,
    JsonBody(req): JsonBody<UpdateRequest>,
) -> Res {
    let mut details = serde_json::Map::new();
    if let Some(n) = &req.name {
        details.insert("name".into(), json!(n));
    }
    if req.description.is_some() {
        details.insert("description".into(), json!(true));
    }
    if let Some(a) = req.autostart {
        details.insert("autostart".into(), json!(a));
    }
    let msg = UpdateCa {
        id: id.clone(),
        name: req.name,
        description: req.description,
        autostart: req.autostart,
    };
    let ca = s.nodes.update_ca(msg).await.map_err(node_err)?;
    audit(
        &s,
        &me,
        &ip,
        ca_event(action::CA_UPDATE, &id, true).details(Value::Object(details)),
    )
    .await;
    Ok(Json(json!({ "ca": s.nodes.present(ca).await })))
}

/// Logs start, stop, restart, archive and restore.
async fn lifecycle(
    s: &AppState,
    me: &Authed,
    ip: &str,
    act: &'static str,
    id: &str,
    res: Result<CaView, NodeError>,
) -> Res {
    let mut ev = ca_event(act, id, res.is_ok());
    if let Err(e) = &res {
        if e.code == ErrorCode::NotFound {
            return Err(node_err(e.clone()));
        }
        ev = ev.details(json!({ "error": audit_text(e) }));
    }
    audit(s, me, ip, ev).await;
    let ca = res.map_err(node_err)?;
    Ok(Json(json!({ "ca": s.nodes.present(ca).await })))
}

async fn start(
    State(s): St,
    ClientIp(ip): ClientIp,
    Admin(me): Admin,
    Path(id): Path<String>,
) -> Res {
    let res = s.nodes.call(&id, StartCa { id: id.clone() }).await;
    lifecycle(&s, &me, &ip, action::CA_START, &id, res).await
}

async fn stop(
    State(s): St,
    ClientIp(ip): ClientIp,
    Admin(me): Admin,
    Path(id): Path<String>,
) -> Res {
    let res = s.nodes.call(&id, StopCa { id: id.clone() }).await;
    lifecycle(&s, &me, &ip, action::CA_STOP, &id, res).await
}

async fn restart(
    State(s): St,
    ClientIp(ip): ClientIp,
    Admin(me): Admin,
    Path(id): Path<String>,
) -> Res {
    let res = s.nodes.call(&id, RestartCa { id: id.clone() }).await;
    lifecycle(&s, &me, &ip, action::CA_RESTART, &id, res).await
}

async fn archive(
    State(s): St,
    ClientIp(ip): ClientIp,
    Admin(me): Admin,
    Path(id): Path<String>,
) -> Res {
    let res = s.nodes.call(&id, ArchiveCa { id: id.clone() }).await;
    lifecycle(&s, &me, &ip, action::CA_ARCHIVE, &id, res).await
}

async fn restore(
    State(s): St,
    ClientIp(ip): ClientIp,
    Admin(me): Admin,
    Path(id): Path<String>,
) -> Res {
    let res = s.nodes.restore_ca(RestoreCa { id: id.clone() }).await;
    lifecycle(&s, &me, &ip, action::CA_RESTORE, &id, res).await
}

fn move_details(s: &AppState, m: &CaMove) -> Value {
    json!({
        "from": s.nodes.node_name(&m.source), "to": s.nodes.node_name(&m.target),
        "port": m.port, "dnsNames": m.dns_names,
    })
}

/// Runs the move in the background; the UI polls its progress.
async fn move_run(s: Arc<AppState>, me: &Authed, ip: &str, (m, job): (CaMove, MoveJob)) -> Res {
    let (state, actor) = (s.clone(), me.actor(ip));
    let id = m.ca_id.clone();
    tokio::spawn(async move {
        let res = state.nodes.run_move(job).await;
        let mut details = move_details(&state, &m);
        if let Err(e) = &res {
            details["error"] = json!(audit_text(e));
        }
        let ev = ca_event(action::CA_MOVE, &m.ca_id, res.is_ok()).details(details);
        state.audit.record(&actor, ev).await;
    });
    get_ca(State(s), Path(id)).await
}

async fn move_start(
    State(s): St,
    ClientIp(ip): ClientIp,
    Admin(me): Admin,
    Path(id): Path<String>,
    JsonBody(input): JsonBody<MoveInput>,
) -> Res {
    let to = s.nodes.node_name(&input.node);
    match s.nodes.prepare_move(&id, input, &me.user.username).await {
        Ok(job) => move_run(s, &me, &ip, job).await,
        Err(e) => {
            if e.code != ErrorCode::NotFound {
                let ev = ca_event(action::CA_MOVE, &id, false)
                    .details(json!({ "to": to, "error": audit_text(&e) }));
                audit(&s, &me, &ip, ev).await;
            }
            Err(node_err(e))
        }
    }
}

async fn move_resume(
    State(s): St,
    ClientIp(ip): ClientIp,
    Admin(me): Admin,
    Path(id): Path<String>,
) -> Res {
    let job = s.nodes.resume_move(&id).await.map_err(node_err)?;
    move_run(s, &me, &ip, job).await
}

async fn move_abort(
    State(s): St,
    ClientIp(ip): ClientIp,
    Admin(me): Admin,
    Path(id): Path<String>,
) -> Res {
    let res = s.nodes.abort_move(&id).await;
    let mut ev = ca_event(action::CA_MOVE_ABORT, &id, res.is_ok());
    if let Err(e) = &res {
        if e.code == ErrorCode::NotFound {
            return Err(node_err(e.clone()));
        }
        ev = ev.details(json!({ "error": audit_text(e) }));
    }
    audit(&s, &me, &ip, ev).await;
    res.map_err(node_err)?;
    get_ca(State(s), Path(id)).await
}

/// Permanently deletes an archived CA; `?confirm=` must contain its name.
async fn delete(
    State(s): St,
    ClientIp(ip): ClientIp,
    Admin(me): Admin,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Res<StatusCode> {
    let ca = node(&s, &id, GetCa { id: id.clone() }).await?;
    if q.get("confirm") != Some(&ca.name) {
        return Err(ApiError::bad_request(
            "confirm_mismatch",
            "To confirm, enter the exact name of the CA.",
        ));
    }
    let res = s.nodes.delete_ca(DeleteCa { id: id.clone() }).await;
    let details = json!({ "name": ca.name, "rootFingerprint": ca.root_fingerprint });
    audit(
        &s,
        &me,
        &ip,
        ca_event(action::CA_DELETE, &id, res.is_ok()).details(details),
    )
    .await;
    res.map(|()| StatusCode::NO_CONTENT).map_err(node_err)
}

async fn logs(
    State(s): St,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Res {
    let lines = q
        .get("lines")
        .and_then(|v| v.parse().ok())
        .filter(|n| (1..=5000).contains(n))
        .unwrap_or(500);
    Ok(Json(
        json!({ "lines": node(&s, &id, GetLogs { id: id.clone(), lines }).await? }),
    ))
}

async fn ca_cert(State(s): St, Path((id, which)): Path<(String, String)>) -> Res<Response> {
    let pem = node(
        &s,
        &id,
        GetCaCert {
            id: id.clone(),
            which: which.clone(),
        },
    )
    .await?;
    let ca = node(&s, &id, GetCa { id: id.clone() }).await?;
    let name = format!("{}_{which}.crt", safe_filename(&ca.name));
    Ok(download("application/x-pem-file", &name, pem.into_bytes()))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BackupRequest {
    #[serde(default)]
    password: String,
}

async fn backup(
    State(s): St,
    ClientIp(ip): ClientIp,
    Admin(me): Admin,
    Path(id): Path<String>,
    JsonBody(req): JsonBody<BackupRequest>,
) -> Res<Response> {
    let ca = node(&s, &id, GetCa { id: id.clone() }).await?;
    let res = s
        .nodes
        .call(
            &id,
            Backup {
                id: id.clone(),
                password: req.password,
            },
        )
        .await;
    let mut ev = ca_event(action::CA_BACKUP, &id, res.is_ok());
    if let Err(e) = &res {
        ev = ev.details(json!({ "error": audit_text(e) }));
    }
    audit(&s, &me, &ip, ev).await;
    let zip = STANDARD.decode(res.map_err(node_err)?.zip).map_err(|e| {
        tracing::error!(err = %e, "decode backup");
        ApiError::internal()
    })?;
    let ts = Timestamp::now().to_string();
    let ts = format!(
        "{}-{}",
        ts[..10].replace('-', ""),
        ts[11..19].replace(':', "")
    );
    let name = format!("{}_backup_{ts}.zip", safe_filename(&ca.name));
    Ok(download("application/zip", &name, zip))
}

async fn secrets_gone(_: Admin) -> ApiError {
    ApiError::new(
        StatusCode::GONE,
        "gone",
        "Credentials are no longer displayed. The keys only leave the CA server encrypted in a backup.",
    )
}

// ---- Configuration -------------------------------------------------------------

async fn config(State(s): St, Path(id): Path<String>) -> Res {
    Ok(Json(json!(
        node(&s, &id, GetConfig { id: id.clone() }).await?
    )))
}

async fn config_history(State(s): St, Path((id, hid)): Path<(String, String)>) -> Res {
    Ok(Json(json!(
        node(
            &s,
            &id,
            GetConfigHistory {
                id: id.clone(),
                hid
            }
        )
        .await?
    )))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ValidateRequest {
    #[serde(default)]
    raw: String,
}

async fn config_validate(
    State(s): St,
    _: Admin,
    Path(id): Path<String>,
    JsonBody(req): JsonBody<ValidateRequest>,
) -> Res {
    node(
        &s,
        &id,
        ValidateConfig {
            id: id.clone(),
            raw: req.raw,
        },
    )
    .await?;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SettingsRequest {
    #[serde(default)]
    version: String,
    #[serde(default)]
    settings: Settings,
    #[serde(default)]
    restart: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRequest {
    #[serde(default)]
    version: String,
    #[serde(default)]
    raw: String,
    #[serde(default)]
    restart: bool,
}

async fn config_settings(
    State(s): St,
    ClientIp(ip): ClientIp,
    Admin(me): Admin,
    Path(id): Path<String>,
    JsonBody(req): JsonBody<SettingsRequest>,
) -> Res {
    let change = ConfigChange::Settings(req.settings);
    apply(
        &s,
        &me,
        &ip,
        id,
        "settings",
        req.version,
        change,
        req.restart,
    )
    .await
}

async fn config_raw(
    State(s): St,
    ClientIp(ip): ClientIp,
    Admin(me): Admin,
    Path(id): Path<String>,
    JsonBody(req): JsonBody<RawRequest>,
) -> Res {
    apply(
        &s,
        &me,
        &ip,
        id,
        "json",
        req.version,
        ConfigChange::Raw(req.raw),
        req.restart,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn apply(
    s: &AppState,
    me: &Authed,
    ip: &str,
    id: String,
    mode: &str,
    version: String,
    change: ConfigChange,
    restart: bool,
) -> Res {
    let res = s
        .nodes
        .call(
            &id,
            ApplyConfig {
                id: id.clone(),
                version,
                change,
                restart,
            },
        )
        .await;
    let result = match res {
        Ok(r) => r,
        Err(e) => {
            if e.code != ErrorCode::NotFound {
                let ev = ca_event(action::CA_CONFIG_UPDATE, &id, false)
                    .details(json!({ "mode": mode, "error": audit_text(&e) }));
                audit(s, me, ip, ev).await;
            }
            return Err(node_err(e));
        }
    };
    if result.changed || result.restarted {
        let mut d = json!({
            "mode": mode, "changed": result.changed, "restarted": result.restarted, "version": result.version,
        });
        if result.rolled_back {
            d["rolledBack"] = json!(true);
            d["startError"] = json!(result.start_error);
        }
        audit(
            s,
            me,
            ip,
            ca_event(action::CA_CONFIG_UPDATE, &id, !result.rolled_back).details(d),
        )
        .await;
    }
    let ca = s.nodes.get_ca(&id).await.map_err(node_err)?;
    let config = node(s, &id, GetConfig { id: id.clone() }).await?;
    Ok(Json(
        json!({ "result": result, "ca": ca, "config": config }),
    ))
}

// ---- Certificates ------------------------------------------------------------

pub(super) fn status_filter(q: &HashMap<String, String>) -> Result<Option<CertStatus>, ApiError> {
    Ok(match q.get("status").map(String::as_str).unwrap_or("") {
        "" => None,
        "valid" => Some(CertStatus::Valid),
        "expired" => Some(CertStatus::Expired),
        "revoked" => Some(CertStatus::Revoked),
        _ => {
            return Err(ApiError::bad_request("invalid", "Unknown status filter."));
        }
    })
}

async fn list_certs(
    State(s): St,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Res {
    let status = status_filter(&q)?;
    let num = |k: &str| q.get(k).and_then(|v| v.parse().ok()).unwrap_or(0);
    let msg = ListCerts {
        id: id.clone(),
        query: q.get("q").cloned().unwrap_or_default(),
        status,
        offset: num("offset"),
        limit: num("limit"),
    };
    Ok(Json(json!(node(&s, &id, msg).await?)))
}

async fn get_cert(State(s): St, Path((id, serial)): Path<(String, String)>) -> Res {
    Ok(Json(
        json!({ "certificate": node(&s, &id, GetCert { id: id.clone(), serial }).await? }),
    ))
}

async fn issue(
    State(s): St,
    ClientIp(ip): ClientIp,
    Admin(me): Admin,
    Path(id): Path<String>,
    JsonBody(input): JsonBody<IssueInput>,
) -> Res<Response> {
    let mut d = serde_json::Map::new();
    if input.csr.trim().is_empty() {
        d.insert("mode".into(), json!("generated"));
        d.insert("keyType".into(), json!(input.key_type));
    } else {
        d.insert("mode".into(), json!("csr"));
    }
    let replaces = input.replaces.clone();
    if !replaces.is_empty() {
        d.insert("replaces".into(), json!(replaces));
    }
    let res = s
        .nodes
        .call(
            &id,
            IssueCert {
                id: id.clone(),
                input,
            },
        )
        .await;
    match &res {
        Ok(r) => {
            d.insert("serial".into(), json!(r.certificate.serial));
            d.insert("commonName".into(), json!(r.certificate.common_name));
            if r.replaced_revoked {
                d.insert("replacedRevoked".into(), json!(true));
            }
        }
        Err(e) => {
            d.insert("error".into(), json!(audit_text(e)));
        }
    }
    let ok = res.is_ok();
    audit(
        &s,
        &me,
        &ip,
        ca_event(action::CA_CERT_ISSUE, &id, ok).details(Value::Object(d)),
    )
    .await;
    let r = res.map_err(node_err)?;
    if r.replaced_revoked {
        let d = json!({ "serial": replaces, "reasonCode": 4 });
        audit(
            &s,
            &me,
            &ip,
            ca_event(action::CA_CERT_REVOKE, &id, true).details(d),
        )
        .await;
    }
    Ok((StatusCode::CREATED, Json(json!(r))).into_response())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct RevokeRequest {
    #[serde(default)]
    pub reason_code: i64,
    #[serde(default)]
    pub reason: String,
}

async fn revoke(
    State(s): St,
    ClientIp(ip): ClientIp,
    Admin(me): Admin,
    Path((id, serial)): Path<(String, String)>,
    JsonBody(req): JsonBody<RevokeRequest>,
) -> Res<StatusCode> {
    let code = req.reason_code;
    let res = s
        .nodes
        .call(
            &id,
            RevokeCert {
                id: id.clone(),
                serial: serial.clone(),
                reason_code: code,
                reason: req.reason,
            },
        )
        .await;
    let mut d = json!({ "serial": serial, "reasonCode": code });
    if let Err(e) = &res {
        d["error"] = json!(audit_text(e));
    }
    audit(
        &s,
        &me,
        &ip,
        ca_event(action::CA_CERT_REVOKE, &id, res.is_ok()).details(d),
    )
    .await;
    res.map(|()| StatusCode::NO_CONTENT).map_err(node_err)
}

async fn crl(State(s): St, Path(id): Path<String>) -> Res {
    Ok(Json(json!(node(&s, &id, GetCrl { id: id.clone() }).await?)))
}

// ---- Provisioner, Webhooks, Policy -----------------------------------------------

/// Applies a change and logs it, including any error message.
pub(super) async fn change<C: Call>(
    s: &AppState,
    me: &Authed,
    ip: &str,
    act: &'static str,
    id: &str,
    msg: C,
    mut details: Value,
) -> Result<C::Reply, ApiError> {
    let res = s.nodes.call(id, msg).await;
    if let Err(e) = &res {
        details["error"] = json!(audit_text(e));
    }
    audit(s, me, ip, ca_event(act, id, res.is_ok()).details(details)).await;
    res.map_err(node_err)
}

async fn provisioners(State(s): St, Path(id): Path<String>) -> Res {
    let items = node(&s, &id, ListProvisioners { id: id.clone() }).await?;
    Ok(Json(json!({ "items": items })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ProvisionerRequest {
    provisioner: Value,
    #[serde(default)]
    jwk_password: String,
}

async fn provisioner_create(
    State(s): St,
    ClientIp(ip): ClientIp,
    Admin(me): Admin,
    Path(id): Path<String>,
    JsonBody(req): JsonBody<ProvisionerRequest>,
) -> Res<(StatusCode, Json<Value>)> {
    let field = |k: &str| req.provisioner[k].as_str().unwrap_or_default();
    let details = json!({ "provisioner": format!("{} ({})", field("name"), field("type")) });
    let msg = CreateProvisioner {
        id: id.clone(),
        provisioner: req.provisioner,
        jwk_password: req.jwk_password,
    };
    let act = action::CA_PROVISIONER_CREATE;
    let created = change(&s, &me, &ip, act, &id, msg, details).await?;
    Ok((StatusCode::CREATED, Json(json!(created))))
}

async fn provisioner_update(
    State(s): St,
    ClientIp(ip): ClientIp,
    Admin(me): Admin,
    Path((id, name)): Path<(String, String)>,
    JsonBody(req): JsonBody<ProvisionerRequest>,
) -> Res {
    let details = json!({ "provisioner": name });
    let msg = UpdateProvisioner {
        id: id.clone(),
        name,
        provisioner: req.provisioner,
    };
    let act = action::CA_PROVISIONER_UPDATE;
    let item = change(&s, &me, &ip, act, &id, msg, details).await?;
    Ok(Json(json!({ "provisioner": item })))
}

async fn provisioner_delete(
    State(s): St,
    ClientIp(ip): ClientIp,
    Admin(me): Admin,
    Path((id, name)): Path<(String, String)>,
) -> Res<StatusCode> {
    let details = json!({ "provisioner": name });
    let msg = DeleteProvisioner {
        id: id.clone(),
        name,
    };
    let act = action::CA_PROVISIONER_DELETE;
    change(&s, &me, &ip, act, &id, msg, details).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WebhookRequest {
    webhook: Value,
}

async fn webhook_create(
    State(s): St,
    ClientIp(ip): ClientIp,
    Admin(me): Admin,
    Path((id, provisioner)): Path<(String, String)>,
    JsonBody(req): JsonBody<WebhookRequest>,
) -> Res<(StatusCode, Json<Value>)> {
    let details = json!({ "provisioner": provisioner, "webhook": req.webhook["name"].as_str() });
    let msg = CreateWebhook {
        id: id.clone(),
        provisioner,
        webhook: req.webhook,
    };
    let act = action::CA_WEBHOOK_CREATE;
    let webhook = change(&s, &me, &ip, act, &id, msg, details).await?;
    Ok((StatusCode::CREATED, Json(json!({ "webhook": webhook }))))
}

async fn webhook_update(
    State(s): St,
    ClientIp(ip): ClientIp,
    Admin(me): Admin,
    Path((id, provisioner, name)): Path<(String, String, String)>,
    JsonBody(req): JsonBody<WebhookRequest>,
) -> Res {
    let details = json!({ "provisioner": provisioner, "webhook": name });
    let msg = UpdateWebhook {
        id: id.clone(),
        provisioner,
        name,
        webhook: req.webhook,
    };
    let act = action::CA_WEBHOOK_UPDATE;
    let webhook = change(&s, &me, &ip, act, &id, msg, details).await?;
    Ok(Json(json!({ "webhook": webhook })))
}

async fn webhook_delete(
    State(s): St,
    ClientIp(ip): ClientIp,
    Admin(me): Admin,
    Path((id, provisioner, name)): Path<(String, String, String)>,
) -> Res<StatusCode> {
    let details = json!({ "provisioner": provisioner, "webhook": name });
    let msg = DeleteWebhook {
        id: id.clone(),
        provisioner,
        name,
    };
    let act = action::CA_WEBHOOK_DELETE;
    change(&s, &me, &ip, act, &id, msg, details).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn policy(State(s): St, Path(id): Path<String>) -> Res {
    let policy = node(&s, &id, GetPolicy { id: id.clone() }).await?;
    Ok(Json(json!({ "policy": policy })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyRequest {
    policy: Value,
}

async fn policy_set(
    State(s): St,
    ClientIp(ip): ClientIp,
    Admin(me): Admin,
    Path(id): Path<String>,
    JsonBody(req): JsonBody<PolicyRequest>,
) -> Res {
    let msg = SetPolicy {
        id: id.clone(),
        policy: req.policy,
    };
    let act = action::CA_POLICY_UPDATE;
    let policy = change(&s, &me, &ip, act, &id, msg, json!({})).await?;
    Ok(Json(json!({ "policy": policy })))
}

async fn policy_delete(
    State(s): St,
    ClientIp(ip): ClientIp,
    Admin(me): Admin,
    Path(id): Path<String>,
) -> Res<StatusCode> {
    let msg = DeletePolicy { id: id.clone() };
    let act = action::CA_POLICY_DELETE;
    change(&s, &me, &ip, act, &id, msg, json!({})).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_and_filenames() {
        let id = random_id("ca").expect("id");
        assert!(valid_ca_id(&id), "{id}");
        assert_eq!(safe_filename("My CA (Test)"), "My-CA-Test");
        assert_eq!(safe_filename("äöü"), "ca");
        assert_eq!(safe_filename("a.b_c-d"), "a.b_c-d");
    }
}
