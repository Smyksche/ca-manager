//! Sign-in by redirect: authorization code with PKCE, for OIDC
//! (verified ID token) and generic OAuth 2.0 (userinfo endpoint).

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use axum::http::Method;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ca_node::http::Client;
use ca_node::url::Url;
use ca_pki::jose::{Jwk, Jws};
use serde_json::{Map, Value};

use super::config::{self, Config, Kind, Oauth2, Oidc};
use super::{Identity, TestResult, claims};
use crate::store::Idp;

const WELL_KNOWN: &str = "/.well-known/openid-configuration";
/// How long a provider's metadata is valid without fetching it again.
const CACHE_MS: i64 = 3_600_000;
/// Minimum interval between two fetches of the signing keys.
const KEYS_RETRY_MS: i64 = 10_000;
/// Allowed clock skew.
const LEEWAY_S: i64 = 60;
const ALGORITHMS: [&str; 4] = ["RS256", "PS256", "ES256", "EdDSA"];

type Claims = Map<String, Value>;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Encodes name-value pairs for queries and forms.
fn encode(pairs: &[(&str, &str)]) -> String {
    let esc = |s: &str| {
        s.bytes().fold(String::new(), |mut out, b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                out.push(char::from(b));
            } else {
                out.push_str(&format!("%{b:02X}"));
            }
            out
        })
    };
    let parts: Vec<_> = pairs
        .iter()
        .map(|(k, v)| format!("{}={}", esc(k), esc(v)))
        .collect();
    parts.join("&")
}

/// Shortens texts from the provider for messages and the audit log.
pub fn truncate(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect()
}

/// Metadata of an OIDC provider from its discovery.
#[derive(Debug)]
struct Discovery {
    issuer: String,
    jwks: Url,
    /// Keys and time of the fetch.
    keys: Mutex<(Vec<Jwk>, i64)>,
}

/// A provider that is ready to start a sign-in.
#[derive(Debug)]
pub struct Provider {
    config: Config,
    client: Client,
    auth: Url,
    token: Url,
    userinfo: Option<Url>,
    /// How the manager authenticates at the token endpoint, in this order.
    basic_auth: &'static [bool],
    /// OIDC only.
    oidc: Option<Discovery>,
}

/// Ongoing sign-in from the protocol's point of view.
#[derive(Debug)]
pub struct Flow<'a> {
    pub redirect_uri: &'a str,
    pub nonce: &'a str,
    pub verifier: &'a str,
}

/// Fetched provider: configuration, time and result.
type Cached = (String, i64, Arc<Provider>);

/// Providers already fetched, by ID.
#[derive(Debug, Default)]
pub struct Cache(Mutex<HashMap<String, Cached>>);

impl Cache {
    /// Provider with discovery; reloaded after a change or after an hour.
    pub async fn provider(
        &self,
        idp: &Idp,
        config: Config,
        now: i64,
    ) -> Result<Arc<Provider>, String> {
        if let Some((c, at, p)) = lock(&self.0).get(&idp.id)
            && *c == idp.config
            && (0..CACHE_MS).contains(&(now - at))
        {
            return Ok(p.clone());
        }
        let p = Arc::new(Provider::load(config, now).await?);
        lock(&self.0).insert(idp.id.clone(), (idp.config.clone(), now, p.clone()));
        Ok(p)
    }

    pub fn forget(&self, id: &str) {
        lock(&self.0).remove(id);
    }
}

async fn get_json(client: &Client, url: &Url, token: Option<&str>) -> Result<Value, String> {
    let mut headers = vec![("accept", "application/json".to_string())];
    headers.extend(token.map(|t| ("authorization", format!("Bearer {t}"))));
    let fail = |why: String| format!("{}{}: {why}", url.origin(), url.path());
    let res = client
        .send(Method::GET, url, &headers, Vec::new())
        .await
        .map_err(|e| fail(e.message))?;
    match res.status {
        200 => serde_json::from_slice(&res.body).map_err(|_| fail("not valid JSON".into())),
        s @ 300..400 => Err(fail(format!(
            "HTTP {s} (redirect). Enter the final address"
        ))),
        s => Err(fail(format!("HTTP {s}"))),
    }
}

fn object(v: Value) -> Option<Claims> {
    match v {
        Value::Object(m) => Some(m),
        _ => None,
    }
}

async fn load_keys(client: &Client, jwks: &Url) -> Result<Vec<Jwk>, String> {
    let set = get_json(client, jwks, None).await?;
    let keys: Vec<Jwk> = set["keys"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|k| k["use"].as_str().is_none_or(|u| u == "sig"))
        .filter_map(|k| Jwk::parse(k).ok())
        .collect();
    if keys.is_empty() {
        return Err("The provider does not return any usable signing keys".into());
    }
    Ok(keys)
}

impl Provider {
    pub async fn load(config: Config, now: i64) -> Result<Self, String> {
        let client = Client::new(config.common.tls()?);
        match &config.kind {
            Kind::Oidc(c) => {
                let failed = |e: String| format!("OIDC discovery for {} failed: {e}", c.issuer);
                let issuer = config::http_url(&c.issuer).ok_or("Issuer is invalid")?;
                let mut url = issuer.clone();
                url.target.push_str(WELL_KNOWN);
                let doc = get_json(&client, &url, None).await.map_err(failed)?;
                let text = |k: &str| doc[k].as_str().unwrap_or_default();
                if text("issuer").trim_end_matches('/') != c.issuer {
                    return Err(failed(format!(
                        "the provider calls itself “{}”",
                        truncate(text("issuer"), 200)
                    )));
                }
                let endpoint = |k: &str| {
                    let u = config::http_url(text(k))
                        .ok_or_else(|| failed(format!("{k} is missing or invalid")))?;
                    if issuer.scheme == "https" && u.scheme != "https" {
                        return Err(failed(format!("{k} is unencrypted")));
                    }
                    Ok(u)
                };
                let jwks = endpoint("jwks_uri")?;
                let keys = load_keys(&client, &jwks).await.map_err(failed)?;
                let methods = &doc["token_endpoint_auth_methods_supported"];
                let offers = |m: &str| methods.as_array().is_some_and(|l| l.iter().any(|v| v == m));
                Ok(Self {
                    auth: endpoint("authorization_endpoint")?,
                    token: endpoint("token_endpoint")?,
                    userinfo: match text("userinfo_endpoint") {
                        "" => None,
                        _ => Some(endpoint("userinfo_endpoint")?),
                    },
                    basic_auth: match (offers("client_secret_basic"), offers("client_secret_post"))
                    {
                        (true, _) => &[true],
                        (false, true) => &[false],
                        (false, false) => &[true, false],
                    },
                    oidc: Some(Discovery {
                        issuer: text("issuer").to_string(),
                        jwks,
                        keys: Mutex::new((keys, now)),
                    }),
                    client,
                    config,
                })
            }
            Kind::Oauth2(c) => {
                let url = |s: &str| config::http_url(s).ok_or("An address is invalid");
                Ok(Self {
                    auth: url(&c.auth_url)?,
                    token: url(&c.token_url)?,
                    userinfo: Some(url(&c.userinfo_url)?),
                    basic_auth: &[true, false],
                    oidc: None,
                    client,
                    config,
                })
            }
            Kind::Ldap(_) => Err("The provider does not support sign-in by redirect".into()),
        }
    }

    fn client_id(&self) -> &str {
        match &self.config.kind {
            Kind::Oidc(c) => &c.client_id,
            Kind::Oauth2(c) => &c.client_id,
            Kind::Ldap(_) => "",
        }
    }

    /// Address the browser is redirected to.
    pub fn auth_url(&self, state: &str, flow: &Flow<'_>) -> String {
        let scopes = match &self.config.kind {
            Kind::Oidc(c) => c.scopes.join(" "),
            Kind::Oauth2(c) => c.scopes.join(" "),
            Kind::Ldap(_) => String::new(),
        };
        let challenge = ca_pki::base64url(&ca_pki::sha256(flow.verifier.as_bytes()));
        let mut query = vec![
            ("response_type", "code"),
            ("client_id", self.client_id()),
            ("redirect_uri", flow.redirect_uri),
            ("state", state),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ];
        if !scopes.is_empty() {
            query.push(("scope", &scopes));
        }
        if self.oidc.is_some() {
            query.push(("nonce", flow.nonce));
        }
        let sep = if self.auth.target.contains('?') {
            '&'
        } else {
            '?'
        };
        format!(
            "{}{}{sep}{}",
            self.auth.origin(),
            self.auth.target,
            encode(&query)
        )
    }

    /// Exchanges the code and determines the identity. `now` in milliseconds.
    pub async fn complete(
        &self,
        secret: &str,
        code: &str,
        flow: &Flow<'_>,
        now: i64,
    ) -> Result<Identity, String> {
        if code.is_empty() {
            return Err("The provider did not return a code".into());
        }
        let tokens = self
            .exchange(secret, code, flow)
            .await
            .map_err(|e| format!("Code exchange failed: {e}"))?;
        let access = tokens["access_token"].as_str().unwrap_or_default();
        match (&self.config.kind, &self.oidc) {
            (Kind::Oidc(c), Some(d)) => {
                let raw = tokens["id_token"]
                    .as_str()
                    .ok_or("The response contains no ID token")?;
                self.oidc_identity(c, d, raw, access, flow.nonce, now).await
            }
            (Kind::Oauth2(c), _) => self.oauth2_identity(c, access).await,
            _ => Err("The provider does not support sign-in by redirect".into()),
        }
    }

    async fn exchange(&self, secret: &str, code: &str, flow: &Flow<'_>) -> Result<Value, String> {
        // Without a secret (public client), only PKCE authenticates the manager.
        let methods = if secret.is_empty() {
            &[false]
        } else {
            self.basic_auth
        };
        let mut last = String::new();
        for basic in methods {
            let mut form = vec![
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", flow.redirect_uri),
                ("code_verifier", flow.verifier),
            ];
            let mut headers = vec![
                (
                    "content-type",
                    "application/x-www-form-urlencoded".to_string(),
                ),
                ("accept", "application/json".to_string()),
            ];
            if *basic {
                // RFC 6749, 2.3.1: encode both parts first.
                let pair = encode(&[(self.client_id(), secret)]).replacen('=', ":", 1);
                headers.push(("authorization", format!("Basic {}", STANDARD.encode(pair))));
            } else {
                form.push(("client_id", self.client_id()));
                if !secret.is_empty() {
                    form.push(("client_secret", secret));
                }
            }
            let res = self
                .client
                .send(
                    Method::POST,
                    &self.token,
                    &headers,
                    encode(&form).into_bytes(),
                )
                .await
                .map_err(|e| e.message)?;
            let body: Value = serde_json::from_slice(&res.body).unwrap_or(Value::Null);
            // Some providers report errors with status 200.
            if res.status == 200 && body["access_token"].is_string() {
                return Ok(body);
            }
            let part = |k: &str| truncate(body[k].as_str().unwrap_or_default(), 200);
            last = format!(
                "HTTP {} {} {}",
                res.status,
                part("error"),
                part("error_description")
            )
            .trim_end()
            .to_string();
        }
        Err(last)
    }

    async fn oidc_identity(
        &self,
        c: &Oidc,
        d: &Discovery,
        raw: &str,
        access: &str,
        nonce: &str,
        now: i64,
    ) -> Result<Identity, String> {
        let bad = |e: String| format!("Invalid ID token: {e}");
        let token = Jws::parse(raw).map_err(|e| bad(e.to_string()))?;
        self.check_signature(d, &token, now).await.map_err(bad)?;
        let mut claims = object(token.payload).unwrap_or_default();
        check_claims(&claims, &d.issuer, &c.client_id, nonce, now / 1000).map_err(bad)?;
        let sub = claims::text(&claims, "sub");
        if c.use_userinfo {
            let url = self
                .userinfo
                .as_ref()
                .ok_or("The provider has no userinfo endpoint")?;
            let extra = get_json(&self.client, url, Some(access))
                .await
                .map_err(|e| format!("Fetch userinfo: {e}"))?;
            let extra = object(extra).ok_or("Userinfo is not a JSON object")?;
            if claims::text(&extra, "sub") != sub {
                return Err("Userinfo belongs to another user".into());
            }
            // The signed ID token takes precedence.
            for (k, v) in extra {
                claims.entry(k).or_insert(v);
            }
        }
        Identity {
            external_id: sub,
            username: claims::text(&claims, &c.username_claim),
            name: claims::text(&claims, &c.name_claim),
            email: claims::text(&claims, &c.email_claim),
            groups: claims::list(&claims, &c.groups_claim),
            claims: Value::Object(claims).to_string(),
        }
        .finish()
    }

    async fn check_signature(&self, d: &Discovery, token: &Jws, now: i64) -> Result<(), String> {
        let alg = token.header_str("alg").unwrap_or_default();
        if !ALGORITHMS.contains(&alg) {
            return Err(format!(
                "signature algorithm “{}” is not allowed",
                truncate(alg, 20)
            ));
        }
        let verify = |keys: &[Jwk]| {
            let kid = token.header_str("kid");
            let mut last = "the token's key is unknown".to_string();
            for k in keys.iter().filter(|k| kid.is_none_or(|id| k.kid == id)) {
                match token.verify(&k.spki) {
                    Ok(()) => return Ok(()),
                    Err(e) => last = e.to_string(),
                }
            }
            Err(last)
        };
        let (first, loaded_at) = {
            let known = lock(&d.keys);
            (verify(&known.0), known.1)
        };
        if first.is_ok() || (0..KEYS_RETRY_MS).contains(&(now - loaded_at)) {
            return first;
        }
        // The provider may have rotated its keys.
        let keys = load_keys(&self.client, &d.jwks).await?;
        let res = verify(&keys);
        *lock(&d.keys) = (keys, now);
        res
    }

    async fn oauth2_identity(&self, c: &Oauth2, access: &str) -> Result<Identity, String> {
        let url = self.userinfo.as_ref().ok_or("Userinfo URL is missing")?;
        let data = get_json(&self.client, url, Some(access))
            .await
            .map_err(|e| format!("Fetch userinfo: {e}"))?;
        let data = object(data).ok_or("Userinfo is not a JSON object")?;
        Identity {
            external_id: claims::text(&data, &c.id_field),
            username: claims::text(&data, &c.username_field),
            name: claims::text(&data, &c.name_field),
            email: claims::text(&data, &c.email_field),
            groups: claims::list(&data, &c.groups_field),
            ..Identity::default()
        }
        .finish()
    }
}

/// Checks issuer, audience, expiry and nonce. `now` in seconds.
fn check_claims(
    claims: &Claims,
    issuer: &str,
    client_id: &str,
    nonce: &str,
    now: i64,
) -> Result<(), String> {
    let is = |k: &str, want: &str| claims.get(k).and_then(Value::as_str) == Some(want);
    // Times may have decimal places.
    #[allow(clippy::cast_possible_truncation)]
    let time = |k: &str| claims.get(k).and_then(Value::as_f64).map(|f| f as i64);
    if !is("iss", issuer) {
        return Err("wrong issuer".into());
    }
    let for_us = match claims.get("aud") {
        // With several audiences, `azp` names the actual client.
        Some(Value::Array(list)) => {
            list.iter().any(|v| v == client_id) && (list.len() == 1 || is("azp", client_id))
        }
        _ => is("aud", client_id),
    };
    if !for_us {
        return Err("issued for another client".into());
    }
    if time("exp").is_none_or(|t| now >= t.saturating_add(LEEWAY_S)) {
        return Err("expired".into());
    }
    if time("nbf").is_some_and(|t| now < t.saturating_sub(LEEWAY_S)) {
        return Err("not valid yet".into());
    }
    if nonce.is_empty() || !is("nonce", nonce) {
        return Err("nonce does not match".into());
    }
    Ok(())
}

/// Checks an OIDC provider through its discovery. With OAuth 2.0, only the
/// configuration can be checked without a sign-in.
pub async fn test(config: Config, now: i64) -> TestResult {
    if !matches!(config.kind, Kind::Oidc(_)) {
        return TestResult::ok(
            "The configuration is valid. Only a real sign-in shows whether sign-in and userinfo work.",
        );
    }
    let p = match Provider::load(config, now).await {
        Ok(p) => p,
        Err(e) => return TestResult::failed(e),
    };
    let full = |u: &Url| format!("{}{}", u.origin(), u.target);
    TestResult {
        details: BTreeMap::from([
            (
                "Issuer",
                p.oidc
                    .as_ref()
                    .map(|d| d.issuer.clone())
                    .unwrap_or_default(),
            ),
            ("Authorization", full(&p.auth)),
            ("Token", full(&p.token)),
            (
                "Userinfo",
                p.userinfo.as_ref().map(full).unwrap_or_default(),
            ),
        ]),
        ..TestResult::ok("Discovery succeeded.")
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn id_token_claims() {
        let good = json!({"iss": "https://id", "aud": "ca", "exp": 1000, "nonce": "n"});
        let check = |patch: Value| {
            let mut c = object(good.clone()).expect("object");
            c.extend(object(patch).expect("object"));
            check_claims(&c, "https://id", "ca", "n", 900)
        };
        for ok in [
            json!({}),
            json!({"aud": ["ca"]}),
            json!({"aud": ["x", "ca"], "azp": "ca"}),
            json!({"exp": 850}),
            json!({"nbf": 950.5}),
        ] {
            assert_eq!(check(ok.clone()), Ok(()), "{ok}");
        }
        for (bad, want) in [
            (json!({"iss": "https://evil"}), "issuer"),
            (json!({"iss": null}), "issuer"),
            (json!({"aud": "x"}), "client"),
            (json!({"aud": ["x", "ca"]}), "client"),
            (json!({"aud": ["x", "ca"], "azp": "x"}), "client"),
            (json!({"aud": []}), "client"),
            (json!({"exp": 800}), "expired"),
            (json!({"exp": null}), "expired"),
            (json!({"exp": "1000"}), "expired"),
            (json!({"nbf": 1000}), "not valid yet"),
            (json!({"nonce": "x"}), "nonce"),
            (json!({"nonce": null}), "nonce"),
        ] {
            let e = check(bad.clone()).expect_err("rejected");
            assert!(e.contains(want), "{bad}: {e}");
        }
        let c = object(good).expect("object");
        assert!(check_claims(&c, "https://id", "ca", "", 900).is_err());
    }

    #[test]
    fn encodes_forms() {
        assert_eq!(
            encode(&[("a", "b c&d=ä"), ("x", "~-._1")]),
            "a=b%20c%26d%3D%C3%A4&x=~-._1"
        );
    }
}
