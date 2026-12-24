//! Sign-in through identity providers: OIDC, OAuth 2.0 and LDAP/LDAPS. The
//! modules return confirmed identities with their groups; users and sessions
//! are managed by [`crate::api`].

mod claims;
pub mod config;
pub mod ldap;
pub mod redirect;

use std::collections::BTreeMap;

use serde::Serialize;

use crate::store::Role;

/// An identity confirmed by the provider.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Identity {
    pub external_id: String,
    pub username: String,
    pub name: String,
    pub email: String,
    pub groups: Vec<String>,
    /// All claims of the ID token (JSON); OIDC only.
    #[serde(skip)]
    pub claims: String,
}

impl Identity {
    /// Checks the required fields. Without a username, the email address is used.
    fn finish(mut self) -> Result<Self, String> {
        if self.external_id.is_empty() {
            return Err("The provider does not return a unique user ID".into());
        }
        if self.username.is_empty() {
            self.username.clone_from(&self.email);
        }
        if self.username.is_empty() {
            return Err("The provider does not return a username (check the claim)".into());
        }
        Ok(self)
    }
}

/// Result of a connection test in the UI.
#[derive(Debug, Default, Serialize)]
pub struct TestResult {
    pub ok: bool,
    pub message: String,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub details: BTreeMap<&'static str, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity: Option<Identity>,
    /// `""` = no access.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<&'static str>,
}

impl TestResult {
    pub fn failed(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            ..Self::default()
        }
    }

    fn ok(message: &str) -> Self {
        Self {
            ok: true,
            ..Self::failed(message)
        }
    }

    fn user(identity: Identity, role: Option<Role>, dn: String) -> Self {
        Self {
            details: BTreeMap::from([("DN", dn)]),
            identity: Some(identity),
            role: Some(role.map_or("", Role::as_str)),
            ..Self::ok("User found.")
        }
    }
}
