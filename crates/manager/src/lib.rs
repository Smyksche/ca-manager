//! CA Manager: web UI, users, audit log and control of the CA servers.

pub mod api;
pub mod audit;
pub mod auth;
pub mod clock;
pub mod config;
pub mod idp;
pub mod nodes;
pub mod secrets;
pub mod store;
pub mod web;

/// Program version. Set via `CA_MANAGER_VERSION` in release builds.
pub const VERSION: &str = match option_env!("CA_MANAGER_VERSION") {
    Some(v) if !v.is_empty() => v,
    _ => env!("CARGO_PKG_VERSION"),
};

pub use ca_cli::BoxError;
