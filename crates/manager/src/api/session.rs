//! Sessions, sign-in, sign-out and password changes.

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::error::JsonBody;
use super::middleware::{ClientIp, CurrentUser, MaybeUser};
use super::{ApiError, AppState, blocking, external};
use crate::audit::{Actor, Event, action};
use crate::auth::{self, MAX_PASSWORD_LENGTH};
use crate::config::CookieSecure;
use crate::store::{Role, Session, Source, StoreError, User, UserUpdate};

const SESSION_COOKIE: &str = "ca_manager_session";
/// How often last activity and expiry are updated at most.
const TOUCH_INTERVAL_MS: i64 = 60_000;

/// Signed-in user including the session.
#[derive(Debug, Clone)]
pub struct Authed {
    pub user: User,
    pub session: Session,
}

impl Authed {
    pub fn actor(&self, ip: &str) -> Actor {
        actor_for(&self.user, ip)
    }
}

pub fn actor_for(u: &User, ip: &str) -> Actor {
    Actor {
        user_id: Some(u.id),
        username: u.username.clone(),
        ip: ip.to_string(),
    }
}

/// User as seen by the UI.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UserDto {
    id: i64,
    username: String,
    role: Role,
    disabled: bool,
    #[serde(with = "crate::clock::ts")]
    created_at: i64,
    #[serde(with = "crate::clock::ts")]
    updated_at: i64,
    #[serde(with = "crate::clock::ts::option")]
    last_login_at: Option<i64>,
    display_name: String,
    email: String,
    /// Identity provider; `null` for local accounts.
    source: Option<Source>,
}

pub fn user_dto(u: &User) -> UserDto {
    UserDto {
        id: u.id,
        username: u.username.clone(),
        role: u.role,
        disabled: u.disabled,
        created_at: u.created_at,
        updated_at: u.updated_at,
        last_login_at: u.last_login_at,
        display_name: u.display_name.clone(),
        email: u.email.clone(),
        source: u.source.clone(),
    }
}

// ---- Cookies ---------------------------------------------------------------

pub fn cookie_token(headers: &HeaderMap) -> Option<String> {
    cookie(headers, SESSION_COOKIE)
}

pub fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, v)| *k == name && !v.is_empty())
        .map(|(_, v)| v.to_string())
}

pub fn cookie_secure(s: &AppState, headers: &HeaderMap) -> bool {
    match s.cfg.cookie_secure {
        CookieSecure::Always => true,
        CookieSecure::Never => false,
        // The header signal can only make the cookie stricter, so following it
        // without trusting the proxy is harmless.
        CookieSecure::Auto => {
            headers
                .get("x-forwarded-proto")
                .and_then(|v| v.to_str().ok())
                == Some("https")
        }
    }
}

/// Browser session cookie without an expiry date; the server enforces expiry.
fn session_cookie(token: &str, secure: bool) -> String {
    let secure = if secure { "; Secure" } else { "" };
    format!("{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict{secure}")
}

pub fn clear_cookie(secure: bool) -> String {
    let secure = if secure { "; Secure" } else { "" };
    format!("{SESSION_COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict{secure}")
}

// ---- Sessions --------------------------------------------------------------

fn ms(d: std::time::Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

/// Sliding idle timeout, capped by the maximum duration.
fn expiry(s: &AppState, created: i64, now: i64) -> i64 {
    now.saturating_add(ms(s.cfg.session_idle))
        .min(created.saturating_add(ms(s.cfg.session_max)))
}

/// Resolves a session token. `None`: no valid session.
pub async fn resolve(s: &Arc<AppState>, token: &str) -> Result<Option<Authed>, StoreError> {
    let id = auth::session_id(token);
    let state = s.clone();
    s.store
        .call(move |db| {
            let Some(mut sess) = db.find_session(&id)? else {
                return Ok(None);
            };
            let now = db.now();
            if now >= sess.expires_at {
                db.delete_session(&sess.id)?;
                return Ok(None);
            }
            let user = match db.get_user(sess.user_id) {
                Ok(u) => u,
                Err(StoreError::NotFound) => return Ok(None),
                Err(e) => return Err(e),
            };
            // Disabling the provider also ends the sessions of its users.
            if user.disabled || user.source.as_ref().is_some_and(|p| !p.enabled) {
                db.delete_session(&sess.id)?;
                return Ok(None);
            }
            if now - sess.last_seen_at >= TOUCH_INTERVAL_MS {
                let exp = expiry(&state, sess.created_at, now);
                db.touch_session(&sess.id, now, exp)?;
                sess.last_seen_at = now;
                sess.expires_at = exp;
            }
            Ok(Some(Authed {
                user,
                session: sess,
            }))
        })
        .await
}

/// Creates a session (replacing `replace`, if given) and returns the Set-Cookie.
/// `claims` are the claims of the ID token, otherwise empty.
pub async fn start(
    s: &Arc<AppState>,
    headers: &HeaderMap,
    ip: &str,
    user: &User,
    claims: String,
    replace: Option<String>,
) -> Result<String, ApiError> {
    let (token, id) = auth::new_session_token().map_err(|e| {
        tracing::error!(err = %e, "random numbers");
        ApiError::internal()
    })?;
    let user_agent: String = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .chars()
        .take(256)
        .collect();
    let (state, ip, user_id) = (s.clone(), ip.to_string(), user.id);
    s.store
        .call(move |db| {
            if let Some(old) = replace {
                db.delete_session(&old)?;
            }
            let now = db.now();
            db.create_session(&Session {
                id,
                user_id,
                created_at: now,
                expires_at: expiry(&state, now, now),
                last_seen_at: now,
                ip,
                user_agent,
                claims,
            })?;
            db.touch_login(user_id)
        })
        .await?;
    Ok(session_cookie(&token, cookie_secure(s, headers)))
}

// ---- Handler ---------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginRequest {
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
}

async fn login_failed(
    s: &AppState,
    ip: &str,
    username: &str,
    log_name: &str,
    reason: &str,
) -> Response {
    s.limiter.fail(ip, username);
    s.audit
        .record(
            &Actor::named(log_name, ip),
            Event::failed(action::LOGIN).details(json!({ "reason": reason })),
        )
        .await;
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        "invalid_credentials",
        "Incorrect username or password.",
    )
    .into_response()
}

/// Response to a sign-in that the directory service did not confirm.
async fn directory_denied(
    s: &AppState,
    ip: &str,
    username: &str,
    log_name: &str,
    d: external::Denied,
) -> Response {
    let error = match d.reason {
        external::NO_ACCESS => {
            s.limiter.success(username);
            ApiError::new(
                StatusCode::FORBIDDEN,
                "no_access",
                "Your account does not have access to CA Manager. Please contact an administrator.",
            )
        }
        external::USERNAME_TAKEN => ApiError::new(
            StatusCode::CONFLICT,
            "username_taken",
            "The username is already taken by another account. Please contact an administrator.",
        ),
        external::IDP_ERROR => ApiError::new(
            StatusCode::BAD_GATEWAY,
            "idp_unavailable",
            "The directory service is not reachable. Please try again later.",
        ),
        reason => return login_failed(s, ip, username, log_name, reason).await,
    };
    s.audit
        .record(
            &Actor::named(log_name, ip),
            Event::failed(action::LOGIN)
                .details(json!({ "reason": d.reason, "provider": d.provider })),
        )
        .await;
    error.into_response()
}

pub async fn login(
    State(s): State<Arc<AppState>>,
    ClientIp(ip): ClientIp,
    MaybeUser(old): MaybeUser,
    headers: HeaderMap,
    JsonBody(req): JsonBody<LoginRequest>,
) -> Result<Response, ApiError> {
    // Directories ignore leading and trailing spaces; that must not be a way
    // around the rate limit.
    let username = req.username.trim();
    // Limit the client-supplied name for the audit log.
    let log_name: String = username.chars().take(64).collect();
    if let Err(wait) = s.limiter.check(&ip, username) {
        s.audit
            .record(
                &Actor::named(&log_name, &ip),
                Event::failed(action::LOGIN).details(json!({ "reason": "rate_limited" })),
            )
            .await;
        let mut resp = ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Too many failed attempts. Please try again later.",
        )
        .into_response();
        resp.headers_mut()
            .insert(header::RETRY_AFTER, (wait.as_secs() + 1).into());
        return Ok(resp);
    }

    let password = req.password.clone();
    if username.is_empty()
        || req.password.is_empty()
        || req.password.len() > 4 * MAX_PASSWORD_LENGTH
    {
        blocking(move || auth::burn_password_check(&password)).await?;
        return Ok(login_failed(&s, &ip, username, &log_name, "empty_or_oversized").await);
    }
    let name = username.to_string();
    let known = s
        .store
        .call(move |db| db.find_user_by_username(&name))
        .await?;
    let mut event = Event::ok(action::LOGIN);
    let user = match known {
        Some(user) if user.source.is_none() => {
            let hash = user.password_hash.clone();
            let ok = blocking(move || auth::verify_password(&hash, &password)).await?;
            let ok = ok.unwrap_or_else(|e| {
                tracing::error!(user = %user.username, err = %e, "invalid password hash");
                false
            });
            if !ok {
                return Ok(login_failed(&s, &ip, username, &log_name, "wrong_password").await);
            }
            if user.disabled {
                return Ok(login_failed(&s, &ip, username, &log_name, "disabled").await);
            }
            user
        }
        // Unknown and external users: sign in at the directory service.
        known => match external::ldap_login(&s, known.as_ref(), username, &password).await? {
            Ok((user, p)) => {
                event = event.details(json!({ "provider": p.name, "method": p.kind }));
                user
            }
            Err(d) => return Ok(directory_denied(&s, &ip, username, &log_name, d).await),
        },
    };

    s.limiter.success(username);
    // Replace an existing session (protection against session fixation).
    let cookie = start(
        &s,
        &headers,
        &ip,
        &user,
        String::new(),
        old.map(|a| a.session.id),
    )
    .await?;
    s.audit.record(&actor_for(&user, &ip), event).await;
    Ok((
        [(header::SET_COOKIE, cookie)],
        Json(json!({ "user": user_dto(&user) })),
    )
        .into_response())
}

pub async fn logout(
    State(s): State<Arc<AppState>>,
    ClientIp(ip): ClientIp,
    CurrentUser(a): CurrentUser,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let id = a.session.id.clone();
    if let Err(e) = s.store.call(move |db| db.delete_session(&id)).await {
        tracing::error!(err = %e, "delete session");
    }
    s.audit
        .record(&a.actor(&ip), Event::ok(action::LOGOUT))
        .await;
    let cookie = clear_cookie(cookie_secure(&s, &headers));
    Ok((StatusCode::NO_CONTENT, [(header::SET_COOKIE, cookie)]).into_response())
}

pub async fn me(CurrentUser(a): CurrentUser) -> Json<serde_json::Value> {
    Json(json!({ "user": user_dto(&a.user) }))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ChangePasswordRequest {
    #[serde(default)]
    current_password: String,
    #[serde(default)]
    new_password: String,
}

pub async fn change_password(
    State(s): State<Arc<AppState>>,
    ClientIp(ip): ClientIp,
    CurrentUser(a): CurrentUser,
    JsonBody(req): JsonBody<ChangePasswordRequest>,
) -> Result<Response, ApiError> {
    let u = &a.user;
    if u.source.is_some() {
        return Err(ApiError::bad_request(
            "external_user",
            "Your password is managed by your identity provider.",
        ));
    }
    if s.limiter.check(&ip, &u.username).is_err() {
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Too many failed attempts. Please try again later.",
        ));
    }
    let (hash, current) = (u.password_hash.clone(), req.current_password);
    let ok = blocking(move || auth::verify_password(&hash, &current))
        .await?
        .unwrap_or(false);
    if !ok {
        s.limiter.fail(&ip, &u.username);
        s.audit
            .record(
                &a.actor(&ip),
                Event::failed(action::PASSWORD_CHANGE)
                    .target("user", u.id)
                    .details(json!({ "reason": "wrong_current_password" })),
            )
            .await;
        return Err(ApiError::bad_request(
            "wrong_password",
            "The current password is incorrect.",
        ));
    }
    auth::validate_password(&req.new_password)
        .map_err(|e| ApiError::bad_request("weak_password", e))?;
    let new_password = req.new_password;
    let new_hash = blocking(move || auth::hash_password(&new_password))
        .await?
        .map_err(|e| {
            tracing::error!(err = %e, "hash password");
            ApiError::internal()
        })?;
    let (user_id, keep) = (u.id, a.session.id.clone());
    s.store
        .call(move |db| {
            db.update_user(
                user_id,
                UserUpdate {
                    password_hash: Some(new_hash),
                    ..Default::default()
                },
            )?;
            // End all other sessions of this user.
            db.delete_user_sessions(user_id, Some(&keep))
        })
        .await?;
    s.audit
        .record(
            &a.actor(&ip),
            Event::ok(action::PASSWORD_CHANGE).target("user", u.id),
        )
        .await;
    Ok(StatusCode::NO_CONTENT.into_response())
}
