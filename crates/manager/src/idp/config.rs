//! Configuration of the identity providers: validation, defaults and the
//! mapping of groups to roles.

use std::sync::Arc;

use ca_node::http;
use ca_node::url::Url;
use ca_pki::ParsedCert;
use rustls::ClientConfig;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::ldap::filter;
use crate::store::{IdpType, Role};

/// Settings that every provider has.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Common {
    /// Added to the system's certificates, e.g. for an internal CA.
    pub ca_cert_pem: String,
    /// Turns off certificate verification (for tests only).
    pub insecure_skip_verify: bool,
    pub admin_groups: Vec<String>,
    pub viewer_groups: Vec<String>,
    /// OIDC only.
    pub user_groups: Vec<String>,
    /// Applies if no group matches: `""` = no access, `viewer`, with OIDC
    /// also `user`.
    pub default_role: String,
}

/// Fields of [`Common`] in the shared JSON object.
const COMMON: [&str; 6] = [
    "caCertPem",
    "insecureSkipVerify",
    "adminGroups",
    "viewerGroups",
    "userGroups",
    "defaultRole",
];

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Oidc {
    pub issuer: String,
    pub client_id: String,
    pub scopes: Vec<String>,
    pub username_claim: String,
    pub name_claim: String,
    pub email_claim: String,
    pub groups_claim: String,
    /// Also loads the claims of the userinfo endpoint.
    pub use_userinfo: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Oauth2 {
    pub auth_url: String,
    pub token_url: String,
    pub userinfo_url: String,
    pub client_id: String,
    pub scopes: Vec<String>,
    pub id_field: String,
    pub username_field: String,
    pub name_field: String,
    pub email_field: String,
    pub groups_field: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Ldap {
    /// `ldaps://host[:636]` or `ldap://host[:389]`.
    pub url: String,
    pub start_tls: bool,
    /// Allows `ldap://` without StartTLS (passwords in plain text).
    pub allow_insecure: bool,
    /// Empty = anonymous search.
    pub bind_dn: String,
    pub user_base_dn: String,
    /// With `{username}`.
    pub user_filter: String,
    pub username_attr: String,
    /// Empty = DN.
    pub id_attr: String,
    pub name_attr: String,
    pub email_attr: String,
    pub group_mode: GroupMode,
    /// Resolves nested groups in Active Directory.
    pub nested_groups: bool,
    pub group_base_dn: String,
    /// With `{dn}` and/or `{username}`.
    pub group_filter: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum GroupMode {
    #[default]
    MemberOf,
    Search,
}

impl<'de> Deserialize<'de> for GroupMode {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match String::deserialize(d)?.as_str() {
            "" | "memberof" => Ok(Self::MemberOf),
            "search" => Ok(Self::Search),
            _ => Err(serde::de::Error::custom(
                "Group lookup: allowed values are memberof and search",
            )),
        }
    }
}

#[derive(Debug, Clone)]
pub enum Kind {
    Oidc(Oidc),
    Oauth2(Oauth2),
    Ldap(Ldap),
}

/// A validated provider configuration.
#[derive(Debug, Clone)]
pub struct Config {
    pub kind: Kind,
    pub common: Common,
}

impl Config {
    /// Validates the JSON configuration and sets defaults.
    pub fn parse(kind: IdpType, raw: &Value) -> Result<Self, String> {
        let mut own = match raw {
            Value::Null => Map::new(),
            Value::Object(m) => m.clone(),
            _ => return Err("Invalid configuration: not a JSON object".into()),
        };
        own.retain(|_, v| !v.is_null());
        let mut shared = Map::new();
        for k in COMMON {
            if let Some(v) = own.remove(k) {
                shared.insert(k.into(), v);
            }
        }
        let kind = match kind {
            IdpType::Oidc => Kind::Oidc(from_map::<Oidc>(own)?.normalize()?),
            IdpType::Oauth2 => Kind::Oauth2(from_map::<Oauth2>(own)?.normalize()?),
            IdpType::Ldap => Kind::Ldap(from_map::<Ldap>(own)?.normalize()?),
        };
        let common = from_map::<Common>(shared)?.normalize()?;
        let user_role = !common.user_groups.is_empty() || common.default_role == "user";
        if user_role && !matches!(kind, Kind::Oidc(_)) {
            return Err("The “User” role is only available with OpenID Connect".into());
        }
        Ok(Self { kind, common })
    }

    /// The JSON object for the database and UI.
    pub fn to_json(&self) -> Result<Value, serde_json::Error> {
        let mut out = match &self.kind {
            Kind::Oidc(c) => serde_json::to_value(c),
            Kind::Oauth2(c) => serde_json::to_value(c),
            Kind::Ldap(c) => serde_json::to_value(c),
        }?;
        if let (Value::Object(out), Value::Object(shared)) =
            (&mut out, serde_json::to_value(&self.common)?)
        {
            out.extend(shared);
        }
        Ok(out)
    }

    /// Is the connection to the provider open to attack? Returns the reason for the log.
    pub fn insecure(&self) -> Option<&'static str> {
        let plain = match &self.kind {
            Kind::Oidc(c) => c.issuer.starts_with("http:"),
            Kind::Oauth2(c) => [&c.auth_url, &c.token_url, &c.userinfo_url]
                .iter()
                .any(|u| u.starts_with("http:")),
            Kind::Ldap(c) => !c.tls(),
        };
        match (plain, self.common.insecure_skip_verify) {
            (true, _) => Some("connection without TLS"),
            (_, true) => Some("certificate is not verified"),
            _ => None,
        }
    }
}

fn from_map<T: DeserializeOwned>(m: Map<String, Value>) -> Result<T, String> {
    serde_json::from_value(Value::Object(m)).map_err(|e| format!("Invalid configuration: {e}"))
}

fn clean(list: &[String]) -> Vec<String> {
    list.iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn trim(s: &mut String) {
    *s = s.trim().to_string();
}

fn or_default(s: &mut String, default: &str) {
    trim(s);
    if s.is_empty() {
        *s = default.into();
    }
}

/// Reads the address of a provider (`http` or `https`, without credentials).
pub fn http_url(s: &str) -> Option<Url> {
    Url::parse(s).filter(|u| {
        matches!(u.scheme.as_str(), "https" | "http") && !u.host.is_empty() && !u.userinfo
    })
}

fn check_url(label: &str, s: &mut String) -> Result<(), String> {
    trim(s);
    if s.is_empty() {
        return Err(format!("{label} is missing"));
    }
    http_url(s)
        .map(|_| ())
        .ok_or_else(|| format!("{label}: “{s}” is not a valid http(s) URL"))
}

fn check_client_id(s: &mut String) -> Result<(), String> {
    trim(s);
    if s.is_empty() {
        return Err("Client ID is missing".into());
    }
    Ok(())
}

impl Common {
    fn normalize(mut self) -> Result<Self, String> {
        trim(&mut self.ca_cert_pem);
        self.extra_roots()?;
        self.admin_groups = clean(&self.admin_groups);
        self.viewer_groups = clean(&self.viewer_groups);
        self.user_groups = clean(&self.user_groups);
        match self.default_role.as_str() {
            "" | "viewer" | "user" => Ok(self),
            _ => Err("Default role: allowed values are “No access”, “Viewer” and “User”".into()),
        }
    }

    fn extra_roots(&self) -> Result<Vec<ParsedCert>, String> {
        if self.ca_cert_pem.is_empty() {
            return Ok(Vec::new());
        }
        ParsedCert::all_from_pem(&self.ca_cert_pem)
            .ok()
            .filter(|c| !c.is_empty())
            .ok_or_else(|| "CA certificate: no valid PEM certificate found".into())
    }

    /// TLS settings for connections to the provider.
    pub fn tls(&self) -> Result<Arc<ClientConfig>, String> {
        if self.insecure_skip_verify {
            http::tls_config_any(&[])
        } else {
            http::tls_config(&self.extra_roots()?)
        }
        .map_err(|e| e.message)
    }

    /// Role for the groups; `None` = no access. Case does not
    /// matter. For a DN, the first name is enough, e.g. `CA-Admins`
    /// for `CN=CA-Admins,OU=Groups,DC=example,DC=com`.
    pub fn role(&self, groups: &[String]) -> Option<Role> {
        let any = |want: &[String]| {
            want.iter().any(|w| {
                let w = w.to_lowercase();
                groups.iter().any(|g| {
                    let g = g.to_lowercase();
                    let first = g.split(',').next().and_then(|rdn| rdn.split_once('='));
                    g == w || first.is_some_and(|(_, name)| name.trim() == w)
                })
            })
        };
        if any(&self.admin_groups) {
            Some(Role::Admin)
        } else if any(&self.viewer_groups) || self.default_role == "viewer" {
            Some(Role::Viewer)
        } else if any(&self.user_groups) || self.default_role == "user" {
            Some(Role::User)
        } else {
            None
        }
    }
}

impl Oidc {
    fn normalize(mut self) -> Result<Self, String> {
        check_url("Issuer", &mut self.issuer)?;
        self.issuer
            .truncate(self.issuer.trim_end_matches('/').len());
        check_client_id(&mut self.client_id)?;
        self.scopes = clean(&self.scopes);
        if self.scopes.is_empty() {
            self.scopes = ["profile", "email"].map(String::from).into();
        }
        if !self.scopes.iter().any(|s| s == "openid") {
            self.scopes.insert(0, "openid".into());
        }
        or_default(&mut self.username_claim, "preferred_username");
        or_default(&mut self.name_claim, "name");
        or_default(&mut self.email_claim, "email");
        or_default(&mut self.groups_claim, "groups");
        Ok(self)
    }
}

impl Oauth2 {
    fn normalize(mut self) -> Result<Self, String> {
        check_url("Authorization URL", &mut self.auth_url)?;
        check_url("Token URL", &mut self.token_url)?;
        check_url("Userinfo URL", &mut self.userinfo_url)?;
        check_client_id(&mut self.client_id)?;
        self.scopes = clean(&self.scopes);
        or_default(&mut self.id_field, "sub");
        or_default(&mut self.username_field, "preferred_username");
        or_default(&mut self.name_field, "name");
        or_default(&mut self.email_field, "email");
        trim(&mut self.groups_field);
        Ok(self)
    }
}

impl Ldap {
    pub fn server(&self) -> Option<Url> {
        Url::parse(&self.url).filter(|u| !u.host.is_empty() && !u.userinfo)
    }

    /// Is the connection encrypted?
    pub fn tls(&self) -> bool {
        self.start_tls || self.server().is_some_and(|u| u.scheme == "ldaps")
    }

    fn normalize(mut self) -> Result<Self, String> {
        trim(&mut self.url);
        let server = self.server().ok_or_else(|| {
            format!(
                "Server URL: “{}” is invalid (e.g. ldaps://dc.example.com)",
                self.url
            )
        })?;
        match server.scheme.as_str() {
            "ldaps" => self.start_tls = false,
            "ldap" if self.start_tls || self.allow_insecure => {}
            "ldap" => {
                return Err("ldap:// without StartTLS sends passwords in plain text. Use ldaps:// or StartTLS, or explicitly allow the unencrypted connection".into());
            }
            _ => return Err("Server URL must start with ldaps:// or ldap://".into()),
        }
        trim(&mut self.bind_dn);
        trim(&mut self.user_base_dn);
        if self.user_base_dn.is_empty() {
            return Err("Base DN for users is missing".into());
        }
        or_default(&mut self.user_filter, "(uid={username})");
        if !self.user_filter.contains("{username}") {
            return Err("User filter must contain {username}".into());
        }
        filter::template(&self.user_filter, "x", "x").map_err(|e| format!("User filter: {e}"))?;
        or_default(&mut self.username_attr, "uid");
        trim(&mut self.id_attr);
        or_default(&mut self.name_attr, "cn");
        or_default(&mut self.email_attr, "mail");
        trim(&mut self.group_base_dn);
        trim(&mut self.group_filter);
        if self.group_mode == GroupMode::Search {
            if self.group_base_dn.is_empty() {
                return Err("Base DN for groups is missing".into());
            }
            or_default(&mut self.group_filter, "(member={dn})");
            if !self.group_filter.contains("{dn}") && !self.group_filter.contains("{username}") {
                return Err("Group filter must contain {dn} or {username}".into());
            }
            filter::template(&self.group_filter, "x", "x")
                .map_err(|e| format!("Group filter: {e}"))?;
        }
        Ok(self)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn groups(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn roles_from_groups() {
        let mut c = Common {
            admin_groups: groups(&["CA-Admins"]),
            viewer_groups: groups(&["cn=auditors,ou=groups,dc=example,dc=com"]),
            ..Common::default()
        };
        for (have, want) in [
            // DN: compared by its first name, otherwise by the whole DN.
            (
                "CN=CA-Admins,OU=Groups,DC=example,DC=com",
                Some(Role::Admin),
            ),
            ("ca-admins", Some(Role::Admin)),
            (
                "CN=Auditors,OU=Groups,DC=example,DC=com",
                Some(Role::Viewer),
            ),
            ("OU=x,CN=CA-Admins", None),
            ("staff", None),
        ] {
            assert_eq!(c.role(&groups(&[have])), want, "{have}");
        }
        assert_eq!(c.role(&[]), None);
        c.user_groups = groups(&["staff"]);
        assert_eq!(c.role(&groups(&["staff"])), Some(Role::User));
        // The role with the most permissions counts.
        assert_eq!(c.role(&groups(&["staff", "ca-admins"])), Some(Role::Admin));
        assert_eq!(c.role(&groups(&["guest"])), None);
        c.default_role = "user".into();
        assert_eq!(c.role(&groups(&["guest"])), Some(Role::User));
        c.default_role = "viewer".into();
        assert_eq!(c.role(&groups(&["staff"])), Some(Role::Viewer));
    }

    #[test]
    fn defaults_and_round_trip() {
        let c = Config::parse(
            IdpType::Oidc,
            &json!({"issuer": " https://id.example.com/ ", "clientId": "x", "scopes": ["groups"],
                    "nameClaim": null, "adminGroups": [" a ", ""]}),
        )
        .expect("oidc");
        let v = c.to_json().expect("json");
        assert_eq!(v["issuer"], "https://id.example.com");
        assert_eq!(v["scopes"], json!(["openid", "groups"]));
        assert_eq!(v["nameClaim"], "name");
        assert_eq!(v["adminGroups"], json!(["a"]));
        assert_eq!(v["insecureSkipVerify"], false);
        let again = Config::parse(IdpType::Oidc, &v).expect("again");
        assert_eq!(again.to_json().expect("json"), v);

        let c = Config::parse(
            IdpType::Ldap,
            &json!({"url": "ldaps://dc", "userBaseDn": "dc=x", "startTls": true}),
        )
        .expect("ldap");
        let v = c.to_json().expect("json");
        assert_eq!(v["groupMode"], "memberof");
        assert_eq!(v["startTls"], false);
        assert_eq!(c.insecure(), None);
    }

    #[test]
    fn rejects_bad_configs() {
        let oidc = json!({"issuer": "https://a", "clientId": "a"});
        let ldap = json!({"url": "ldaps://dc", "userBaseDn": "dc=x"});
        let oauth = json!({"authUrl": "https://a", "tokenUrl": "https://a", "userinfoUrl": "https://a", "clientId": "a"});
        for (kind, base, key, value, want) in [
            (
                IdpType::Oidc,
                &oidc,
                "issuer",
                json!(""),
                "Issuer is missing",
            ),
            (
                IdpType::Oidc,
                &oidc,
                "issuer",
                json!("ftp://a"),
                "not a valid",
            ),
            (
                IdpType::Oidc,
                &oidc,
                "issuer",
                json!("https://u:p@a"),
                "not a valid",
            ),
            (
                IdpType::Oidc,
                &oidc,
                "clientId",
                json!(" "),
                "Client ID is missing",
            ),
            (IdpType::Oidc, &oidc, "extra", json!(1), "extra"),
            (
                IdpType::Oidc,
                &oidc,
                "defaultRole",
                json!("admin"),
                "Default role",
            ),
            (
                IdpType::Oidc,
                &oidc,
                "caCertPem",
                json!("xyz"),
                "CA certificate",
            ),
            (
                IdpType::Oauth2,
                &oauth,
                "userinfoUrl",
                json!(null),
                "Userinfo URL is missing",
            ),
            (
                IdpType::Ldap,
                &ldap,
                "url",
                json!("ldap://dc"),
                "plain text",
            ),
            (IdpType::Ldap, &ldap, "url", json!("https://dc"), "ldaps://"),
            (IdpType::Ldap, &ldap, "userBaseDn", json!(""), "Base DN"),
            (
                IdpType::Ldap,
                &ldap,
                "userFilter",
                json!("(uid=x)"),
                "{username}",
            ),
            (
                IdpType::Ldap,
                &ldap,
                "userFilter",
                json!("(uid={username}"),
                "User filter",
            ),
            (
                IdpType::Ldap,
                &ldap,
                "groupMode",
                json!("x"),
                "Group lookup",
            ),
            (
                IdpType::Ldap,
                &ldap,
                "groupMode",
                json!("search"),
                "Base DN for groups",
            ),
        ] {
            assert!(Config::parse(kind, base).is_ok());
            let mut c = base.clone();
            c[key] = value;
            let e = Config::parse(kind, &c).expect_err(key);
            assert!(e.contains(want), "{key}: {e}");
        }
    }
}
