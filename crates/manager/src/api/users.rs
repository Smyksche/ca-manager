//! User management (administrators only).

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::error::JsonBody;
use super::middleware::{ClientIp, CurrentUser};
use super::session::user_dto;
use super::{ApiError, AppState, blocking};
use crate::audit::{Event, action};
use crate::auth;
use crate::store::{Role, StoreError, User, UserUpdate};

fn parse_role(s: &str) -> Result<Role, ApiError> {
    Role::parse_local(s).ok_or_else(|| ApiError::bad_request("invalid_role", "Unknown role."))
}

async fn hash(password: String) -> Result<String, ApiError> {
    blocking(move || auth::hash_password(&password))
        .await?
        .map_err(|e| {
            tracing::error!(err = %e, "hash password");
            ApiError::internal()
        })
}

pub async fn list(State(s): State<Arc<AppState>>) -> Result<Json<Value>, ApiError> {
    let users = s.store.call(|db| db.list_users()).await?;
    let items: Vec<_> = users.iter().map(user_dto).collect();
    Ok(Json(json!({ "items": items })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateRequest {
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    role: String,
}

pub async fn create(
    State(s): State<Arc<AppState>>,
    ClientIp(ip): ClientIp,
    CurrentUser(me): CurrentUser,
    JsonBody(req): JsonBody<CreateRequest>,
) -> Result<Response, ApiError> {
    auth::validate_username(&req.username)
        .map_err(|e| ApiError::bad_request("invalid_username", e))?;
    let role = parse_role(&req.role)?;
    auth::validate_password(&req.password)
        .map_err(|e| ApiError::bad_request("weak_password", e))?;
    let hash = hash(req.password).await?;
    let username = req.username;
    let user = match s
        .store
        .call(move |db| db.create_user(&username, &hash, role))
        .await
    {
        Ok(u) => u,
        Err(StoreError::Conflict) => {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "username_taken",
                "This username is already taken.",
            ));
        }
        Err(e) => return Err(e.into()),
    };
    s.audit
        .record(
            &me.actor(&ip),
            Event::ok(action::USER_CREATE)
                .target("user", user.id)
                .details(json!({ "username": user.username, "role": user.role })),
        )
        .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "user": user_dto(&user) })),
    )
        .into_response())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateRequest {
    role: Option<String>,
    disabled: Option<bool>,
    password: Option<String>,
}

async fn target_user(s: &AppState, id: &str) -> Result<User, ApiError> {
    let id: i64 = id
        .parse()
        .map_err(|_| ApiError::bad_request("invalid_id", "Invalid user ID."))?;
    match s.store.call(move |db| db.get_user(id)).await {
        Ok(u) => Ok(u),
        Err(StoreError::NotFound) => Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "User not found.",
        )),
        Err(e) => Err(e.into()),
    }
}

/// Would `target` no longer be an active admin after the change, and is it the
/// last one with a local password? That account is the emergency access if an
/// identity provider fails.
async fn would_remove_last_admin(
    s: &AppState,
    target: &User,
    still_active_admin: bool,
) -> Result<bool, ApiError> {
    if target.role != Role::Admin
        || target.disabled
        || target.source.is_some()
        || still_active_admin
    {
        return Ok(false);
    }
    Ok(s.store.call(|db| db.count_active_local_admins()).await? <= 1)
}

pub async fn update(
    State(s): State<Arc<AppState>>,
    ClientIp(ip): ClientIp,
    CurrentUser(me): CurrentUser,
    Path(id): Path<String>,
    JsonBody(req): JsonBody<UpdateRequest>,
) -> Result<Response, ApiError> {
    if req.role.is_none() && req.disabled.is_none() && req.password.is_none() {
        return Err(ApiError::bad_request(
            "empty_update",
            "No changes specified.",
        ));
    }
    let role = req.role.as_deref().map(parse_role).transpose()?;
    let password_hash = match req.password {
        Some(pw) => {
            auth::validate_password(&pw).map_err(|e| ApiError::bad_request("weak_password", e))?;
            Some(hash(pw).await?)
        }
        None => None,
    };

    let _guard = s.user_lock.lock().await;
    let target = target_user(&s, &id).await?;
    if target.source.is_some() && (role.is_some() || password_hash.is_some()) {
        return Err(ApiError::bad_request(
            "external_user",
            "The role and password of this user are managed by their identity provider.",
        ));
    }
    if target.id == me.user.id
        && (role.is_some_and(|r| r != me.user.role) || req.disabled == Some(true))
    {
        return Err(ApiError::bad_request(
            "self_change",
            "You cannot change your own role or disable your own account.",
        ));
    }
    let new_role = role.unwrap_or(target.role);
    let new_disabled = req.disabled.unwrap_or(target.disabled);
    if would_remove_last_admin(&s, &target, new_role == Role::Admin && !new_disabled).await? {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "last_admin",
            "The last active administrator with a local password cannot be demoted or disabled.",
        ));
    }

    // End sessions on deactivation, role change or password reset.
    let end_sessions = password_hash.is_some()
        || req.disabled == Some(true)
        || role.is_some_and(|r| r != target.role);
    let keep = (target.id == me.user.id).then(|| me.session.id.clone());
    let mut details = Map::new();
    details.insert("username".into(), json!(target.username));
    if let Some(r) = role {
        details.insert("role".into(), json!({ "from": target.role, "to": r }));
    }
    if let Some(d) = req.disabled {
        details.insert("disabled".into(), json!(d));
    }
    if password_hash.is_some() {
        details.insert("passwordReset".into(), json!(true));
    }

    let target_id = target.id;
    let upd = UserUpdate {
        role,
        disabled: req.disabled,
        password_hash,
    };
    let updated = s
        .store
        .call(move |db| {
            let u = db.update_user(target_id, upd)?;
            if end_sessions {
                db.delete_user_sessions(target_id, keep.as_deref())?;
            }
            Ok(u)
        })
        .await?;
    s.audit
        .record(
            &me.actor(&ip),
            Event::ok(action::USER_UPDATE)
                .target("user", target_id)
                .details(Value::Object(details)),
        )
        .await;
    Ok(Json(json!({ "user": user_dto(&updated) })).into_response())
}

pub async fn delete(
    State(s): State<Arc<AppState>>,
    ClientIp(ip): ClientIp,
    CurrentUser(me): CurrentUser,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let _guard = s.user_lock.lock().await;
    let target = target_user(&s, &id).await?;
    if target.id == me.user.id {
        return Err(ApiError::bad_request(
            "self_delete",
            "You cannot delete your own account.",
        ));
    }
    if would_remove_last_admin(&s, &target, false).await? {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "last_admin",
            "The last active administrator with a local password cannot be deleted.",
        ));
    }
    let target_id = target.id;
    s.store.call(move |db| db.delete_user(target_id)).await?;
    s.audit
        .record(
            &me.actor(&ip),
            Event::ok(action::USER_DELETE)
                .target("user", target_id)
                .details(json!({ "username": target.username })),
        )
        .await;
    Ok(StatusCode::NO_CONTENT.into_response())
}
