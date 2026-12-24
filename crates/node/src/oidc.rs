//! Connection to identity providers (OIDC): discovery and signing keys.

use std::collections::HashMap;
use std::sync::Arc;

use ca_pki::jose::Jwk;
use serde_json::Value;

use crate::ca::Ca;
use crate::http::Client;
use crate::provisioners::{OidcDetails, Provisioner};
use crate::url::Url;
use crate::{Inner, R, invalid, lock, now};

const WELL_KNOWN: &str = "/.well-known/openid-configuration";
const DEFAULT_CACHE: i64 = 12 * 3600;
/// How long expired keys remain valid if the provider is down.
const STALE: i64 = 24 * 3600;
/// Minimum interval between two fetches triggered by unknown keys.
const RETRY: i64 = 10;

/// Data fetched from a provider.
#[derive(Debug)]
pub struct Keys {
    pub issuer: String,
    keys: Vec<Jwk>,
    expires_at: i64,
}

impl Keys {
    /// Keys with this `kid`; all of them without a `kid`.
    pub fn select(&self, kid: Option<&str>) -> Vec<&Jwk> {
        self.keys
            .iter()
            .filter(|k| kid.is_none_or(|id| k.kid == id))
            .collect()
    }
}

/// Cache of a CA: provisioner ID → (keys, last fetch).
pub type Cache = HashMap<String, (Option<Arc<Keys>>, i64)>;

fn provider_url(s: &str) -> Option<Url> {
    Url::parse(s).filter(|u| {
        matches!(u.scheme.as_str(), "https" | "http") && !u.host.is_empty() && !u.userinfo
    })
}

fn fetch_json(inner: &Inner, client: &Client, url: &Url) -> R<(Value, Option<i64>)> {
    let fail = |why: String| {
        invalid(format!(
            "The identity provider ({}) is not usable: {why}.",
            url.origin()
        ))
    };
    let res = inner
        .rt
        .block_on(client.get(url))
        .map_err(|e| fail(e.message))?;
    if res.status != 200 {
        return Err(fail(format!(
            "{} returns status {}",
            url.path(),
            res.status
        )));
    }
    let max_age = res
        .headers
        .get("cache-control")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            v.split(',')
                .find_map(|p| p.trim().strip_prefix("max-age=")?.parse().ok())
        });
    let json = serde_json::from_slice(&res.body)
        .map_err(|_| fail(format!("{} does not return valid JSON", url.path())))?;
    Ok((json, max_age))
}

fn load(inner: &Inner, client: &Client, o: &OidcDetails) -> R<Keys> {
    let mut url = provider_url(&o.configuration_endpoint)
        .ok_or_else(|| invalid("The discovery URL is invalid."))?;
    if !url.path().contains(WELL_KNOWN) {
        url.target = format!("{}{WELL_KNOWN}", url.path().trim_end_matches('/'));
    }
    let (doc, _) = fetch_json(inner, client, &url)?;
    let text = |k: &str| doc[k].as_str().unwrap_or_default().to_string();
    let mut issuer = text("issuer");
    if issuer.contains("{tenantid}") {
        if o.tenant_id.is_empty() {
            return Err(invalid(
                "This identity provider requires a tenant ID (or a discovery URL with a tenant ID).",
            ));
        }
        issuer = issuer.replace("{tenantid}", &o.tenant_id);
    }
    let jwks = provider_url(&text("jwks_uri"));
    let (Some(jwks), false) = (jwks, issuer.is_empty()) else {
        return Err(invalid(
            "The discovery URL does not return a valid OIDC configuration (issuer, jwks_uri).",
        ));
    };
    if url.scheme == "https" && jwks.scheme != "https" {
        return Err(invalid(
            "The identity provider only serves its keys unencrypted.",
        ));
    }
    let (set, max_age) = fetch_json(inner, client, &jwks)?;
    let keys: Vec<Jwk> = set["keys"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|k| k["use"].as_str().is_none_or(|u| u == "sig"))
        .filter_map(|k| Jwk::parse(k).ok())
        .collect();
    if keys.is_empty() {
        return Err(invalid(
            "The identity provider returns no usable signing keys.",
        ));
    }
    Ok(Keys {
        issuer,
        keys,
        expires_at: now() + max_age.unwrap_or(DEFAULT_CACHE).clamp(60, 24 * 3600),
    })
}

/// Checks the details when saving.
pub fn check(inner: &Inner, ca: &Ca, o: &OidcDetails) -> R<()> {
    if provider_url(&o.configuration_endpoint).is_some_and(|u| u.scheme == "http") {
        ca.log.warn(
            "OIDC provider without TLS: tokens can be forged on the network",
            &[("url", &o.configuration_endpoint)],
        );
    }
    load(inner, ca.http()?, o).map(|_| ())
}

/// Keys of the provider, fetched again if necessary: when they have expired
/// or `kid` is unknown (key rotation).
pub fn keys(inner: &Inner, ca: &Ca, p: &Provisioner, kid: Option<&str>) -> R<Arc<Keys>> {
    let cached = || lock(&ca.oidc).get(&p.id).cloned().unwrap_or((None, 0));
    let fresh = |k: &Option<Arc<Keys>>| {
        k.clone()
            .filter(|k| now() < k.expires_at && !k.select(kid).is_empty())
    };
    if let Some(k) = fresh(&cached().0) {
        return Ok(k);
    }
    // Only one fetch at a time; other requests wait for its result.
    let _fetch = lock(&ca.oidc_fetch);
    let (old, last) = cached();
    if let Some(k) = fresh(&old) {
        return Ok(k);
    }
    let usable = old.filter(|k| now() < k.expires_at + STALE);
    let unavailable = || invalid("The identity provider is currently not reachable.");
    if now() - last < RETRY {
        return usable.ok_or_else(unavailable);
    }
    let o = p.details.oidc.clone().unwrap_or_default();
    let res = load(inner, ca.http()?, &o);
    let entry = match res {
        Ok(k) => Some(Arc::new(k)),
        Err(e) => {
            ca.log.warn(
                "Could not fetch the identity provider's keys",
                &[("provisioner", &p.name), ("err", &e.message)],
            );
            usable
        }
    };
    lock(&ca.oidc).insert(p.id.clone(), (entry.clone(), now()));
    entry.ok_or_else(unavailable)
}
