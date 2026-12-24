//! Initial setup: creates the first administrator.

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;

use super::error::JsonBody;
use super::middleware::ClientIp;
use super::session::{self, actor_for, user_dto};
use super::{ApiError, AppState, blocking};
use crate::audit::{Event, action};
use crate::auth;
use crate::store::{Role, StoreError};

pub async fn status(State(s): State<Arc<AppState>>) -> Result<Json<serde_json::Value>, ApiError> {
    let n = s.store.call(|db| db.count_users()).await?;
    Ok(Json(json!({ "needsSetup": n == 0 })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetupRequest {
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
}

/// Creates the first administrator; only while there are no users.
pub async fn setup(
    State(s): State<Arc<AppState>>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    JsonBody(req): JsonBody<SetupRequest>,
) -> Result<Response, ApiError> {
    auth::validate_username(&req.username)
        .map_err(|e| ApiError::bad_request("invalid_username", e))?;
    auth::validate_password(&req.password)
        .map_err(|e| ApiError::bad_request("weak_password", e))?;

    let _guard = s.setup_lock.lock().await;
    if s.store.call(|db| db.count_users()).await? > 0 {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "already_setup",
            "Setup has already been completed.",
        ));
    }
    let password = req.password;
    let hash = blocking(move || auth::hash_password(&password))
        .await?
        .map_err(|e| {
            tracing::error!(err = %e, "hash password");
            ApiError::internal()
        })?;
    let username = req.username;
    let user = match s
        .store
        .call(move |db| db.create_user(&username, &hash, Role::Admin))
        .await
    {
        Ok(u) => u,
        Err(StoreError::Conflict) => {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "already_setup",
                "Setup has already been completed.",
            ));
        }
        Err(e) => return Err(e.into()),
    };
    let cookie = session::start(&s, &headers, &ip, &user, String::new(), None).await?;
    s.audit
        .record(
            &actor_for(&user, &ip),
            Event::ok(action::SETUP)
                .target("user", user.id)
                .details(json!({ "username": user.username })),
        )
        .await;
    Ok((
        StatusCode::CREATED,
        [(header::SET_COOKIE, cookie)],
        Json(json!({ "user": user_dto(&user) })),
    )
        .into_response())
}
