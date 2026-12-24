//! Management of identity providers (administrators only).

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::error::JsonBody;
use super::middleware::{ClientIp, CurrentUser};
use super::{ApiError, AppState};
use crate::audit::{Event, action};
use crate::auth;
use crate::idp::config::{Config, Kind};
use crate::idp::{TestResult, ldap, redirect};
use crate::store::{Idp, IdpType, StoreError};

fn aad(id: &str) -> Vec<u8> {
    format!("idp:{id}:secret").into_bytes()
}

fn internal(what: &'static str) -> impl Fn(ca_pki::Error) -> ApiError {
    move |e| {
        tracing::error!(err = %e, "{what}");
        ApiError::internal()
    }
}

/// Seals a new secret. `None` = unchanged, empty = remove.
fn seal(s: &AppState, id: &str, secret: Option<&str>, old: &str) -> Result<String, ApiError> {
    match secret {
        None => Ok(old.to_string()),
        Some("") => Ok(String::new()),
        Some(v) => s
            .secrets
            .seal(v.as_bytes(), &aad(id))
            .map_err(internal("seal secret")),
    }
}

/// Client secret or password of the service account; empty = none.
pub fn secret(s: &AppState, p: &Idp) -> Result<String, String> {
    if p.secret.is_empty() {
        return Ok(String::new());
    }
    let raw = s
        .secrets
        .open(&p.secret, &aad(&p.id))
        .map_err(|e| format!("decrypt secret: {e}"))?;
    String::from_utf8(raw).map_err(|_| "secret is not text".into())
}

pub fn redirect_uri(s: &AppState, id: &str) -> Option<String> {
    let base = s.cfg.public_url.as_ref()?;
    Some(format!("{base}/api/auth/idp/{id}/callback"))
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct IdpDto {
    id: String,
    #[serde(rename = "type")]
    kind: IdpType,
    name: String,
    enabled: bool,
    position: i64,
    config: Value,
    has_secret: bool,
    user_count: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    redirect_uri: Option<String>,
    #[serde(with = "crate::clock::ts")]
    created_at: i64,
    #[serde(with = "crate::clock::ts")]
    updated_at: i64,
}

fn dto(s: &AppState, p: Idp, user_count: i64) -> IdpDto {
    IdpDto {
        redirect_uri: (p.kind != IdpType::Ldap)
            .then(|| redirect_uri(s, &p.id))
            .flatten(),
        has_secret: !p.secret.is_empty(),
        config: serde_json::from_str(&p.config).unwrap_or_default(),
        id: p.id,
        kind: p.kind,
        name: p.name,
        enabled: p.enabled,
        position: p.position,
        user_count,
        created_at: p.created_at,
        updated_at: p.updated_at,
    }
}

fn public_url(s: &AppState) -> &str {
    s.cfg.public_url.as_deref().unwrap_or_default()
}

pub async fn list(State(s): State<Arc<AppState>>) -> Result<Json<Value>, ApiError> {
    let rows = s
        .store
        .call(|db| {
            db.list_idps()?
                .into_iter()
                .map(|p| db.count_idp_users(&p.id).map(|n| (p, n)))
                .collect::<Result<Vec<_>, _>>()
        })
        .await?;
    let items: Vec<_> = rows.into_iter().map(|(p, n)| dto(&s, p, n)).collect();
    Ok(Json(json!({ "items": items, "publicUrl": public_url(&s) })))
}

async fn target(s: &AppState, id: String) -> Result<(Idp, i64), ApiError> {
    s.store
        .call(move |db| Ok((db.get_idp(&id)?, db.count_idp_users(&id)?)))
        .await
        .map_err(|e| match e {
            StoreError::NotFound => ApiError::new(
                StatusCode::NOT_FOUND,
                "not_found",
                "Identity provider not found.",
            ),
            e => e.into(),
        })
}

fn reply(s: &AppState, p: Idp, users: i64) -> Json<Value> {
    Json(json!({ "idp": dto(s, p, users), "publicUrl": public_url(s) }))
}

pub async fn get(
    State(s): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let (p, users) = target(&s, id).await?;
    Ok(reply(&s, p, users))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdpRequest {
    #[serde(default, rename = "type")]
    kind: String,
    #[serde(default)]
    name: String,
    enabled: Option<bool>,
    #[serde(default)]
    position: i64,
    #[serde(default)]
    config: Value,
    /// `null` = unchanged, empty = remove.
    secret: Option<String>,
}

fn parse_type(s: &str) -> Result<IdpType, ApiError> {
    IdpType::parse(s).ok_or_else(|| ApiError::bad_request("invalid_type", "Unknown provider type."))
}

/// Checks name and configuration; returns both normalized.
fn validate(kind: IdpType, req: &IdpRequest) -> Result<(String, String), ApiError> {
    let name = req.name.trim();
    if name.is_empty() || name.chars().count() > 64 {
        return Err(ApiError::bad_request(
            "invalid_name",
            "Name: 1–64 characters.",
        ));
    }
    let invalid = |e: String| ApiError::bad_request("invalid_config", e);
    let config = Config::parse(kind, &req.config).map_err(invalid)?;
    if let Some(why) = config.insecure() {
        tracing::warn!(provider = name, "identity provider is insecure: {why}");
    }
    let json = config.to_json().map_err(|e| invalid(e.to_string()))?;
    Ok((name.to_string(), json.to_string()))
}

fn name_taken(e: StoreError) -> ApiError {
    match e {
        StoreError::Conflict => ApiError::new(
            StatusCode::CONFLICT,
            "name_taken",
            "An identity provider with this name already exists.",
        ),
        e => e.into(),
    }
}

fn new_id() -> Result<String, ApiError> {
    let raw = auth::random_bytes::<8>().map_err(internal("random numbers"))?;
    Ok(format!("idp-{}", auth::hex(&raw)))
}

pub async fn create(
    State(s): State<Arc<AppState>>,
    ClientIp(ip): ClientIp,
    CurrentUser(me): CurrentUser,
    JsonBody(req): JsonBody<IdpRequest>,
) -> Result<Response, ApiError> {
    let kind = parse_type(&req.kind)?;
    let (name, config) = validate(kind, &req)?;
    let id = new_id()?;
    let row = Idp {
        secret: seal(&s, &id, req.secret.as_deref(), "")?,
        id,
        kind,
        name,
        enabled: req.enabled.unwrap_or(true),
        position: req.position,
        config,
        created_at: 0,
        updated_at: 0,
    };
    let p = s
        .store
        .call(move |db| db.create_idp(&row))
        .await
        .map_err(name_taken)?;
    s.audit
        .record(
            &me.actor(&ip),
            Event::ok(action::IDP_CREATE)
                .target("idp", &p.id)
                .details(json!({ "name": p.name, "type": p.kind })),
        )
        .await;
    Ok((StatusCode::CREATED, reply(&s, p, 0)).into_response())
}

pub async fn update(
    State(s): State<Arc<AppState>>,
    ClientIp(ip): ClientIp,
    CurrentUser(me): CurrentUser,
    Path(id): Path<String>,
    JsonBody(req): JsonBody<IdpRequest>,
) -> Result<Json<Value>, ApiError> {
    let (mut p, users) = target(&s, id).await?;
    if !req.kind.is_empty() && req.kind != p.kind.as_str() {
        return Err(ApiError::bad_request(
            "type_change",
            "The type of an identity provider cannot be changed.",
        ));
    }
    let enabled = req.enabled.unwrap_or(p.enabled);
    if !enabled && me.user.source.as_ref().is_some_and(|o| o.id == p.id) {
        return Err(ApiError::bad_request(
            "self_disable",
            "You are signed in via this identity provider and therefore cannot disable it.",
        ));
    }
    let (name, config) = validate(p.kind, &req)?;
    let mut details = Map::new();
    details.insert("name".into(), json!(name));
    if enabled != p.enabled {
        details.insert("enabled".into(), json!(enabled));
    }
    if req.secret.is_some() {
        details.insert("secretChanged".into(), json!(true));
    }
    p.secret = seal(&s, &p.id, req.secret.as_deref(), &p.secret)?;
    p.name = name;
    p.config = config;
    p.enabled = enabled;
    p.position = req.position;
    let p = s
        .store
        .call(move |db| {
            let p = db.update_idp(&p)?;
            if !p.enabled {
                db.delete_idp_sessions(&p.id)?;
            }
            Ok(p)
        })
        .await
        .map_err(name_taken)?;
    s.providers.forget(&p.id);
    s.audit
        .record(
            &me.actor(&ip),
            Event::ok(action::IDP_UPDATE)
                .target("idp", &p.id)
                .details(Value::Object(details)),
        )
        .await;
    Ok(reply(&s, p, users))
}

pub async fn delete(
    State(s): State<Arc<AppState>>,
    ClientIp(ip): ClientIp,
    CurrentUser(me): CurrentUser,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    if me.user.source.as_ref().is_some_and(|o| o.id == id) {
        return Err(ApiError::bad_request(
            "self_delete",
            "You are signed in via this identity provider and therefore cannot delete it.",
        ));
    }
    let _guard = s.user_lock.lock().await;
    let (p, users) = target(&s, id).await?;
    let id = p.id.clone();
    s.store.call(move |db| db.delete_idp(&id)).await?;
    s.providers.forget(&p.id);
    s.audit
        .record(
            &me.actor(&ip),
            Event::ok(action::IDP_DELETE)
                .target("idp", &p.id)
                .details(json!({ "name": p.name, "deletedUsers": users })),
        )
        .await;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestRequest {
    #[serde(default)]
    id: String,
    #[serde(default, rename = "type")]
    kind: String,
    #[serde(default)]
    config: Value,
    secret: Option<String>,
    #[serde(default)]
    username: String,
}

/// Checks a configuration, which may not be saved yet. Without a new
/// secret, the stored one of provider `id` is used.
pub async fn test(
    State(s): State<Arc<AppState>>,
    JsonBody(req): JsonBody<TestRequest>,
) -> Result<Json<TestResult>, ApiError> {
    let config = match Config::parse(parse_type(&req.kind)?, &req.config) {
        Ok(c) => c,
        Err(e) => return Ok(Json(TestResult::failed(e))),
    };
    let Kind::Ldap(ldap) = &config.kind else {
        return Ok(Json(redirect::test(config, s.clock.now_ms()).await));
    };
    let password = match req.secret {
        Some(v) => v,
        None if req.id.is_empty() => String::new(),
        None => match secret(&s, &target(&s, req.id).await?.0) {
            Ok(v) => v,
            Err(e) => return Ok(Json(TestResult::failed(e))),
        },
    };
    Ok(Json(
        ldap::test(ldap, &config.common, &password, req.username.trim()).await,
    ))
}
