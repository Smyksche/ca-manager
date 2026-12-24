//! Sign-in via identity providers: creating and syncing users,
//! LDAP behind the sign-in form, redirects for OIDC and OAuth 2.0.

use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{AppendHeaders, IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::middleware::{ClientIp, MaybeUser};
use super::session::{self, actor_for, cookie, cookie_secure};
use super::{ApiError, AppState, blocking, idps};
use crate::audit::{Actor, Event, action};
use crate::auth;
use crate::idp::Identity;
use crate::idp::config::{Common, Config, Kind};
use crate::idp::ldap::{self, LdapError};
use crate::idp::redirect::{Flow, truncate};
use crate::store::{AuthFlow, ExternalUser, Idp, IdpType, StoreError, User};

// Reasons for rejected sign-ins. They appear in the audit log and, for
// redirects, as `?error=` on the sign-in page.
pub const NO_ACCESS: &str = "no_access";
pub const USERNAME_TAKEN: &str = "username_taken";
pub const IDP_ERROR: &str = "idp_error";
const DISABLED: &str = "disabled";
const EXPIRED: &str = "expired";
const NOT_CONFIGURED: &str = "not_configured";

const FLOW_COOKIE: &str = "ca_manager_flow";
const FLOW_LIFETIME_MS: i64 = 600_000;

/// Rejected sign-in: reason and, if known, name of the provider.
#[derive(Debug)]
pub struct Denied {
    pub reason: &'static str,
    pub provider: Option<String>,
}

fn denied(reason: &'static str, p: &Idp) -> Denied {
    Denied {
        reason,
        provider: Some(p.name.clone()),
    }
}

// ---- Users ---------------------------------------------------------------------

/// Creates or syncs the user for an identity. The role is derived from the
/// groups again at every sign-in.
async fn provision(
    s: &AppState,
    p: &Idp,
    common: &Common,
    id: &Identity,
) -> Result<Result<User, &'static str>, ApiError> {
    let _guard = s.user_lock.lock().await;
    let (idp_id, external_id) = (p.id.clone(), id.external_id.clone());
    let known = s
        .store
        .call(move |db| db.find_external_user(&idp_id, &external_id))
        .await?;
    let Some(role) = common.role(&id.groups) else {
        // Anyone who has lost access also loses their open sessions.
        if let Some(u) = known {
            s.store
                .call(move |db| db.delete_user_sessions(u.id, None))
                .await?;
        }
        return Ok(Err(NO_ACCESS));
    };
    let ext = ExternalUser {
        idp_id: p.id.clone(),
        external_id: id.external_id.clone(),
        username: truncate(id.username.trim(), 128),
        display_name: truncate(&id.name, 256),
        email: truncate(&id.email, 256),
        role,
    };
    if ext.username.is_empty() {
        return Ok(Err(IDP_ERROR));
    }
    let Some(old) = known else {
        let user = match s.store.call(move |db| db.create_external_user(&ext)).await {
            Ok(u) => u,
            Err(StoreError::Conflict) => return Ok(Err(USERNAME_TAKEN)),
            Err(e) => return Err(e.into()),
        };
        s.audit
            .record(
                &Actor::named(&user.username, ""),
                Event::ok(action::USER_CREATE)
                    .target("user", user.id)
                    .details(json!({
                        "username": user.username, "role": user.role, "provider": p.name, "jit": true,
                    })),
            )
            .await;
        return Ok(Ok(user));
    };
    let user = s
        .store
        .call(move |db| db.sync_external_user(old.id, &ext))
        .await?;
    if old.role != user.role {
        s.audit
            .record(
                &Actor::named(&user.username, ""),
                Event::ok(action::USER_UPDATE)
                    .target("user", user.id)
                    .details(json!({
                        "username": user.username,
                        "role": { "from": old.role, "to": user.role },
                        "provider": p.name,
                    })),
            )
            .await;
    }
    Ok(if user.disabled {
        Err(DISABLED)
    } else {
        Ok(user)
    })
}

/// Stored configuration including the secret.
fn load(s: &AppState, p: &Idp) -> Result<(Config, String), String> {
    let raw = serde_json::from_str(&p.config).map_err(|e| e.to_string())?;
    Ok((Config::parse(p.kind, &raw)?, idps::secret(s, p)?))
}

// ---- LDAP ------------------------------------------------------------------------

/// Checks name and password against the LDAP providers. If the user is already
/// known (`existing`), only their own provider counts.
pub async fn ldap_login(
    s: &AppState,
    existing: Option<&User>,
    username: &str,
    password: &str,
) -> Result<Result<(User, Idp), Denied>, ApiError> {
    let own = existing.and_then(|u| u.source.as_ref());
    let candidates: Vec<Idp> = s
        .store
        .call(|db| db.list_idps())
        .await?
        .into_iter()
        .filter(|p| p.kind == IdpType::Ldap && p.enabled)
        .filter(|p| own.is_none_or(|o| o.id == p.id))
        .collect();
    let mut last = Denied {
        reason: if own.is_some() {
            "external_user"
        } else {
            "unknown_user"
        },
        provider: None,
    };
    if candidates.is_empty() {
        let pw = password.to_string();
        blocking(move || auth::burn_password_check(&pw)).await?;
        return Ok(Err(last));
    }
    for p in candidates {
        let (config, secret) = match load(s, &p) {
            Ok(v) => v,
            Err(e) => {
                tracing::error!(provider = %p.name, err = %e, "load LDAP provider");
                last = denied(IDP_ERROR, &p);
                continue;
            }
        };
        let Kind::Ldap(ldap) = &config.kind else {
            continue;
        };
        let id = match ldap::authenticate(ldap, &config.common, &secret, username, password).await {
            Ok(id) => id,
            Err(LdapError::NotFound) => continue,
            Err(LdapError::Credentials) => return Ok(Err(denied("wrong_password", &p))),
            Err(LdapError::Failed(e)) => {
                tracing::warn!(provider = %p.name, err = %e, "LDAP sign-in failed");
                last = denied(IDP_ERROR, &p);
                continue;
            }
        };
        // The name may have been reassigned in the directory.
        if own.is_some_and(|o| o.external_id != id.external_id) {
            return Ok(Err(denied("identity_mismatch", &p)));
        }
        return Ok(match provision(s, &p, &config.common, &id).await? {
            Ok(u) => Ok((u, p)),
            Err(reason) => Err(denied(reason, &p)),
        });
    }
    Ok(Err(last))
}

// ---- Redirects (OIDC, OAuth 2.0) ----------------------------------------------------

/// Providers for the sign-in page (public).
pub async fn providers(State(s): State<Arc<AppState>>) -> Result<Json<Value>, ApiError> {
    let all = s.store.call(|db| db.list_idps()).await?;
    let (ldap, redirect): (Vec<_>, Vec<_>) = all
        .iter()
        .filter(|p| p.enabled)
        .partition(|p| p.kind == IdpType::Ldap);
    let items: Vec<_> = redirect
        .iter()
        .filter(|_| s.cfg.public_url.is_some())
        .map(|p| json!({ "id": p.id, "name": p.name, "type": p.kind }))
        .collect();
    Ok(Json(
        json!({ "providers": items, "ldap": !ldap.is_empty() }),
    ))
}

/// `Lax` because the return from the provider comes from a different site.
fn flow_cookie(s: &AppState, headers: &HeaderMap, value: &str) -> String {
    let max_age = if value.is_empty() {
        0
    } else {
        FLOW_LIFETIME_MS / 1000
    };
    let secure = if cookie_secure(s, headers) {
        "; Secure"
    } else {
        ""
    };
    format!(
        "{FLOW_COOKIE}={value}; Path=/api/auth/idp/; Max-Age={max_age}; HttpOnly; SameSite=Lax{secure}"
    )
}

/// Back to the UI, or to the sign-in page on errors.
fn back(reason: Option<&str>, cookies: Vec<String>) -> Response {
    let target = reason.map_or("/".into(), |r| format!("/login?error={r}"));
    (
        StatusCode::SEE_OTHER,
        [(header::LOCATION, target)],
        AppendHeaders(cookies.into_iter().map(|c| (header::SET_COOKIE, c))),
    )
        .into_response()
}

/// Active provider with redirects, its configuration and the redirect URI.
async fn redirect_idp(
    s: &AppState,
    id: &str,
) -> Result<Option<(Idp, Config, String, String)>, ApiError> {
    let Some(uri) = idps::redirect_uri(s, id) else {
        return Ok(None);
    };
    let key = id.to_string();
    let p = match s.store.call(move |db| db.get_idp(&key)).await {
        Ok(p) if p.enabled && p.kind != IdpType::Ldap => p,
        Ok(_) | Err(StoreError::NotFound) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    match load(s, &p) {
        Ok((config, secret)) => Ok(Some((p, config, secret, uri))),
        Err(e) => {
            tracing::error!(provider = %p.name, err = %e, "load identity provider");
            Ok(None)
        }
    }
}

pub async fn start(
    State(s): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let Some((p, config, _, redirect_uri)) = redirect_idp(&s, &id).await? else {
        return Ok(back(Some(NOT_CONFIGURED), Vec::new()));
    };
    let now = s.clock.now_ms();
    let provider = match s.providers.provider(&p, config, now).await {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(provider = %p.name, err = %e, "prepare sign-in");
            return Ok(back(Some(IDP_ERROR), Vec::new()));
        }
    };
    let token = || {
        auth::random_bytes::<32>()
            .map(|b| ca_pki::base64url(&b))
            .map_err(|e| {
                tracing::error!(err = %e, "random numbers");
                ApiError::internal()
            })
    };
    let (state, nonce, code_verifier) = (token()?, token()?, token()?);
    let location = provider.auth_url(
        &state,
        &Flow {
            redirect_uri: &redirect_uri,
            nonce: &nonce,
            verifier: &code_verifier,
        },
    );
    let flow = AuthFlow {
        id: auth::session_id(&state),
        idp_id: p.id,
        nonce,
        code_verifier,
        expires_at: now + FLOW_LIFETIME_MS,
    };
    s.store.call(move |db| db.create_auth_flow(&flow)).await?;
    Ok((
        StatusCode::FOUND,
        [
            (header::LOCATION, location),
            // Binds the flow to this browser (protection against login CSRF).
            (header::SET_COOKIE, flow_cookie(&s, &headers, &state)),
        ],
    )
        .into_response())
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct CallbackQuery {
    state: String,
    code: String,
    error: String,
    error_description: String,
}

pub async fn callback(
    State(s): State<Arc<AppState>>,
    Path(id): Path<String>,
    ClientIp(ip): ClientIp,
    MaybeUser(old): MaybeUser,
    query: Result<Query<CallbackQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let q = query.map(|q| q.0).unwrap_or_default();
    let clear = flow_cookie(&s, &headers, "");
    let user = match complete(&s, &id, &q, cookie(&headers, FLOW_COOKIE)).await? {
        Ok((user, p, claims)) => {
            let old = old.map(|a| a.session.id);
            let session = session::start(&s, &headers, &ip, &user, claims, old).await?;
            s.audit
                .record(
                    &actor_for(&user, &ip),
                    Event::ok(action::LOGIN)
                        .details(json!({ "provider": p.name, "method": p.kind })),
                )
                .await;
            return Ok(back(None, vec![clear, session]));
        }
        Err(f) => f,
    };
    let Failure {
        reason,
        mut details,
    } = user;
    details.insert("reason".into(), json!(reason));
    s.audit
        .record(
            &Actor::named("", &ip),
            Event::failed(action::LOGIN).details(Value::Object(details)),
        )
        .await;
    Ok(back(Some(reason), vec![clear]))
}

/// Failed sign-in with details for the audit log.
struct Failure {
    reason: &'static str,
    details: Map<String, Value>,
}

fn failure(reason: &'static str, p: Option<&Idp>, details: &[(&str, String)]) -> Failure {
    let mut map: Map<_, _> = details
        .iter()
        .map(|(k, v)| ((*k).to_string(), json!(v)))
        .collect();
    if let Some(p) = p {
        map.insert("provider".into(), json!(p.name));
    }
    Failure {
        reason,
        details: map,
    }
}

async fn complete(
    s: &AppState,
    id: &str,
    q: &CallbackQuery,
    cookie: Option<String>,
) -> Result<Result<(User, Idp, String), Failure>, ApiError> {
    let fail = |reason, p, details: &[_]| Ok(Err(failure(reason, p, details)));
    let same_browser =
        cookie.is_some_and(|c| ca_pki::constant_time_eq(c.as_bytes(), q.state.as_bytes()));
    if q.state.is_empty() || !same_browser {
        let detail = "state does not match the browser".to_string();
        return fail(EXPIRED, None, &[("detail", detail)]);
    }
    let key = auth::session_id(&q.state);
    let flow = s.store.call(move |db| db.take_auth_flow(&key)).await?;
    let Some(flow) = flow.filter(|f| f.idp_id == id) else {
        return fail(EXPIRED, None, &[]);
    };
    let Some((p, config, secret, redirect_uri)) = redirect_idp(s, id).await? else {
        return fail(NOT_CONFIGURED, None, &[]);
    };
    if !q.error.is_empty() {
        let details = [
            ("error", truncate(&q.error, 64)),
            ("description", truncate(&q.error_description, 200)),
        ];
        return fail(IDP_ERROR, Some(&p), &details);
    }
    let common = config.common.clone();
    let now = s.clock.now_ms();
    let identity = match s.providers.provider(&p, config, now).await {
        Ok(provider) => {
            let flow = Flow {
                redirect_uri: &redirect_uri,
                nonce: &flow.nonce,
                verifier: &flow.code_verifier,
            };
            provider.complete(&secret, &q.code, &flow, now).await
        }
        Err(e) => Err(e),
    };
    let identity = match identity {
        Ok(i) => i,
        Err(e) => {
            tracing::warn!(provider = %p.name, err = %e, "sign-in via identity provider failed");
            return fail(IDP_ERROR, Some(&p), &[("detail", truncate(&e, 200))]);
        }
    };
    match provision(s, &p, &common, &identity).await? {
        Ok(user) => Ok(Ok((user, p, identity.claims))),
        Err(reason) => fail(
            reason,
            Some(&p),
            &[("username", truncate(&identity.username, 64))],
        ),
    }
}
