use std::net::SocketAddr;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::time::Instant;

use axum::extract::connect_info::MockConnectInfo;
use axum::extract::{ConnectInfo, FromRequestParts, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use futures_util::FutureExt;

use super::session::{self, Authed};
use super::{ApiError, AppState};
use crate::store::Role;

/// Must be set on all modifying API requests. Browsers only send custom
/// headers on cross-site requests after a CORS preflight, which this API
/// never allows.
const CSRF_HEADER: &str = "x-requested-with";
const CSRF_VALUE: &str = "ca-manager";

/// IP address of the client.
#[derive(Debug, Clone)]
pub struct ClientIp(pub String);

impl<S: Send + Sync> FromRequestParts<S> for ClientIp {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, ApiError> {
        Ok(parts
            .extensions
            .get::<Self>()
            .cloned()
            .unwrap_or(Self(String::new())))
    }
}

/// Signed-in user; 401 if nobody is signed in.
#[derive(Debug, Clone)]
pub struct CurrentUser(pub Authed);

impl<S: Send + Sync> FromRequestParts<S> for CurrentUser {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, ApiError> {
        authed(parts)
            .map(Self)
            .ok_or_else(ApiError::unauthenticated)
    }
}

/// Signed-in user, if any.
#[derive(Debug, Clone)]
pub struct MaybeUser(pub Option<Authed>);

impl<S: Send + Sync> FromRequestParts<S> for MaybeUser {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, ApiError> {
        Ok(Self(authed(parts)))
    }
}

fn authed(parts: &Parts) -> Option<Authed> {
    parts.extensions.get::<Option<Authed>>().cloned().flatten()
}

pub async fn security_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    let set = |h: &mut axum::http::HeaderMap, k: &'static str, v: &'static str| {
        h.insert(k, HeaderValue::from_static(v));
    };
    set(
        h,
        "content-security-policy",
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; \
         font-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
    );
    set(h, "x-content-type-options", "nosniff");
    set(h, "x-frame-options", "DENY");
    set(h, "referrer-policy", "same-origin");
    set(h, "cross-origin-opener-policy", "same-origin");
    set(
        h,
        "permissions-policy",
        "camera=(), microphone=(), geolocation=()",
    );
    resp
}

/// Determines the client IP and logs the request.
pub async fn client_ip_and_log(
    State(s): State<Arc<AppState>>,
    mut req: Request,
    next: Next,
) -> Response {
    let ip = client_ip(s.cfg.trust_proxy, &req);
    req.extensions_mut().insert(ClientIp(ip.clone()));
    let (method, path) = (req.method().clone(), req.uri().path().to_string());
    let start = Instant::now();
    let resp = next.run(req).await;
    let (status, ms) = (resp.status().as_u16(), start.elapsed().as_millis());
    // Static files and health checks at debug level only.
    if path.starts_with("/api/") && path != "/api/health" {
        tracing::info!(%method, %path, status, duration_ms = ms, %ip, "http");
    } else {
        tracing::debug!(%method, %path, status, duration_ms = ms, %ip, "http");
    }
    resp
}

/// X-Forwarded-For only with `trust_proxy`; then the last entry counts (set by the proxy).
fn client_ip(trust_proxy: bool, req: &Request) -> String {
    if trust_proxy {
        let forwarded = req
            .headers()
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.rsplit(',').next())
            .map(str::trim)
            .filter(|v| !v.is_empty());
        if let Some(ip) = forwarded {
            return ip.to_string();
        }
    }
    let ext = req.extensions();
    ext.get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0)
        .or_else(|| ext.get::<MockConnectInfo<SocketAddr>>().map(|c| c.0))
        .map(|a| a.ip().to_string())
        .unwrap_or_default()
}

/// Turns a panic into a 500 response instead of dropping the connection.
pub async fn catch_panic(req: Request, next: Next) -> Response {
    let path = req.uri().path().to_string();
    match AssertUnwindSafe(next.run(req)).catch_unwind().await {
        Ok(resp) => resp,
        Err(_) => {
            tracing::error!(%path, "panic in handler");
            ApiError::internal().into_response()
        }
    }
}

pub async fn no_store(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// Requires the CSRF header on modifying requests and, if present, an
/// Origin that matches the host.
pub async fn csrf_guard(req: Request, next: Next) -> Response {
    if matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS) {
        return next.run(req).await;
    }
    let headers = req.headers();
    if headers.get(CSRF_HEADER).and_then(|v| v.to_str().ok()) != Some(CSRF_VALUE) {
        return ApiError::new(
            StatusCode::FORBIDDEN,
            "csrf",
            "Request rejected (CSRF protection).",
        )
        .into_response();
    }
    if let Some(origin) = headers.get(header::ORIGIN) {
        let host = headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let origin_host = origin
            .to_str()
            .ok()
            .and_then(|o| o.split_once("://"))
            .map(|(_, rest)| rest.split('/').next().unwrap_or(""));
        if !origin_host.is_some_and(|o| !o.is_empty() && o.eq_ignore_ascii_case(host)) {
            return ApiError::new(
                StatusCode::FORBIDDEN,
                "csrf",
                "Request rejected (foreign origin).",
            )
            .into_response();
        }
    }
    next.run(req).await
}

/// Attaches user and session to the request if there is a valid session
/// cookie. Invalid cookies are deleted.
pub async fn load_session(
    State(s): State<Arc<AppState>>,
    mut req: Request,
    next: Next,
) -> Response {
    let token = session::cookie_token(req.headers());
    let secure = session::cookie_secure(&s, req.headers());
    let mut clear = false;
    let authed = match token {
        None => None,
        Some(t) => match session::resolve(&s, &t).await {
            Ok(Some(a)) => Some(a),
            Ok(None) => {
                clear = true;
                None
            }
            Err(e) => return ApiError::from(e).into_response(),
        },
    };
    req.extensions_mut().insert(authed);
    let mut resp = next.run(req).await;
    // If the handler sets a cookie itself (sign-in), that one takes precedence.
    if clear
        && !resp.headers().contains_key(header::SET_COOKIE)
        && let Ok(v) = HeaderValue::from_str(&session::clear_cookie(secure))
    {
        resp.headers_mut().append(header::SET_COOKIE, v);
    }
    resp
}

pub async fn require_auth(req: Request, next: Next) -> Response {
    match req.extensions().get::<Option<Authed>>() {
        Some(Some(_)) => next.run(req).await,
        _ => ApiError::unauthenticated().into_response(),
    }
}

/// Administrators and viewers. The “User” role does not see any CAs.
pub async fn require_staff(req: Request, next: Next) -> Response {
    match req.extensions().get::<Option<Authed>>() {
        Some(Some(a)) if matches!(a.user.role, Role::Admin | Role::Viewer) => next.run(req).await,
        Some(Some(_)) => ApiError::forbidden().into_response(),
        _ => ApiError::unauthenticated().into_response(),
    }
}

pub async fn require_admin(req: Request, next: Next) -> Response {
    match req.extensions().get::<Option<Authed>>() {
        Some(Some(a)) if a.user.role == Role::Admin => next.run(req).await,
        Some(Some(_)) => ApiError::forbidden().into_response(),
        _ => ApiError::unauthenticated().into_response(),
    }
}
