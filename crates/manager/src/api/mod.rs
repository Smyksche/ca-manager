//! REST API and delivery of the web UI.
//!
//! Routes, JSON formats and error codes are the contract with the web UI.

mod audit_log;
mod cas;
mod error;
mod external;
mod idps;
mod middleware;
mod nodes;
mod own_ssh;
mod session;
mod setup;
mod spa;
mod ssh;
mod users;

use std::sync::Arc;

use axum::middleware::{from_fn, from_fn_with_state};
use axum::response::IntoResponse;
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use serde_json::json;

pub use error::ApiError;

use crate::audit::Recorder;
use crate::auth::LoginLimiter;
use crate::clock::Clock;
use crate::config::Config;
use crate::idp::redirect;
use crate::nodes::Nodes;
use crate::secrets::SecretBox;
use crate::store::Store;
use crate::web::Assets;

/// Shared state of all handlers.
#[derive(Debug)]
pub struct AppState {
    pub cfg: Config,
    pub store: Store,
    pub audit: Recorder,
    pub limiter: LoginLimiter,
    pub clock: Clock,
    pub assets: Assets,
    pub nodes: Nodes,
    /// Seals the secrets of the identity providers.
    secrets: Arc<SecretBox>,
    providers: redirect::Cache,
    /// Serializes the initial setup.
    setup_lock: tokio::sync::Mutex<()>,
    /// Serializes changes that could affect the last administrator.
    user_lock: tokio::sync::Mutex<()>,
}

impl AppState {
    pub fn new(
        cfg: Config,
        store: Store,
        clock: Clock,
        assets: Assets,
        nodes: Nodes,
        secrets: Arc<SecretBox>,
    ) -> Arc<Self> {
        Arc::new(Self {
            cfg,
            audit: Recorder::new(store.clone()),
            store,
            limiter: LoginLimiter::new(clock.clone()),
            clock,
            assets,
            nodes,
            secrets,
            providers: redirect::Cache::default(),
            setup_lock: tokio::sync::Mutex::new(()),
            user_lock: tokio::sync::Mutex::new(()),
        })
    }
}

/// The complete HTTP router.
pub fn router(state: Arc<AppState>) -> Router {
    let admin = Router::new()
        .route("/users", get(users::list).post(users::create))
        .route("/users/{id}", patch(users::update).delete(users::delete))
        .route("/idps", get(idps::list).post(idps::create))
        .route("/idps/test", post(idps::test))
        .route(
            "/idps/{id}",
            get(idps::get).put(idps::update).delete(idps::delete),
        )
        .route("/nodes", get(nodes::list).post(nodes::pair))
        .route("/nodes/{id}", patch(nodes::update).delete(nodes::remove))
        .route("/audit", get(audit_log::list))
        .route_layer(from_fn(middleware::require_admin));

    let staff = Router::new()
        .merge(cas::routes())
        .merge(ssh::routes())
        .route_layer(from_fn(middleware::require_staff));

    let authed = Router::new()
        .route("/auth/me", get(session::me))
        .route("/auth/logout", post(session::logout))
        .route("/auth/password", post(session::change_password))
        .merge(own_ssh::routes())
        .merge(admin)
        .merge(staff)
        .route_layer(from_fn(middleware::require_auth));

    let api = Router::new()
        .route("/health", get(health))
        .route("/setup/status", get(setup::status))
        .route("/setup", post(setup::setup))
        .route("/auth/login", post(session::login))
        .route("/auth/providers", get(external::providers))
        .route("/auth/idp/{id}/start", get(external::start))
        .route("/auth/idp/{id}/callback", get(external::callback))
        .route("/public/cas/{id}/ssh/{file}", get(ssh::public_file))
        .merge(authed)
        .fallback(api_not_found)
        .method_not_allowed_fallback(method_not_allowed)
        .layer(from_fn_with_state(state.clone(), middleware::load_session))
        .layer(from_fn(middleware::csrf_guard))
        .layer(from_fn(middleware::no_store));

    Router::new()
        .nest("/api", api)
        .fallback(spa::serve)
        .layer(from_fn(middleware::catch_panic))
        .layer(from_fn_with_state(
            state.clone(),
            middleware::client_ip_and_log,
        ))
        .layer(from_fn(middleware::security_headers))
        .with_state(state)
}

async fn health() -> impl IntoResponse {
    Json(json!({ "status": "ok", "version": crate::VERSION }))
}

async fn api_not_found() -> ApiError {
    ApiError::new(
        axum::http::StatusCode::NOT_FOUND,
        "not_found",
        "Unknown API endpoint.",
    )
}

async fn method_not_allowed() -> ApiError {
    ApiError::new(
        axum::http::StatusCode::METHOD_NOT_ALLOWED,
        "method_not_allowed",
        "Method not allowed.",
    )
}

/// Runs CPU-intensive work (Argon2) outside the async threads.
async fn blocking<R: Send + 'static>(
    f: impl FnOnce() -> R + Send + 'static,
) -> Result<R, ApiError> {
    tokio::task::spawn_blocking(f).await.map_err(|e| {
        tracing::error!(err = %e, "background task aborted");
        ApiError::internal()
    })
}
