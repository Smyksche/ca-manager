//! Configuration of a CA (JSON, editable in the web UI).

use std::time::Duration;

use ca_protocol::{Settings, format_duration, parse_duration};
use serde::{Deserialize, Serialize};

use crate::{R, invalid};

pub const DEFAULT_MIN: Duration = Duration::from_secs(5 * 60);
pub const DEFAULT_DEFAULT: Duration = Duration::from_secs(24 * 3600);
pub const DEFAULT_MAX: Duration = Duration::from_secs(24 * 3600);
pub const DEFAULT_BACKDATE: Duration = Duration::from_secs(60);
pub const DEFAULT_CRL_CACHE: Duration = Duration::from_secs(24 * 3600);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CaConfig {
    pub dns_names: Vec<String>,
    pub port: u16,
    #[serde(default = "text")]
    pub log_format: String,
    #[serde(default)]
    pub tls: TlsConfig,
    #[serde(default)]
    pub certificates: CertConfig,
    #[serde(default)]
    pub crl: CrlConfig,
}

fn text() -> String {
    "text".into()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TlsConfig {
    pub min_version: String,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            min_version: "1.2".into(),
        }
    }
}

/// Lifetimes as Go durations; empty = default value.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct CertConfig {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub min_duration: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub default_duration: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub max_duration: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub backdate: String,
    pub disable_renewal: bool,
    pub allow_renewal_after_expiry: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct CrlConfig {
    pub enabled: bool,
    pub generate_on_revoke: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub cache_duration: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub renew_period: String,
}

/// Resolved lifetimes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Durations {
    pub min: Duration,
    pub default: Duration,
    pub max: Duration,
    pub backdate: Duration,
    pub crl_cache: Duration,
    pub crl_renew: Duration,
}

/// Version of a configuration text (for optimistic locking).
pub fn version(raw: &str) -> String {
    ca_pki::hex(&ca_pki::sha256(raw.as_bytes())[..8])
}

fn dur(field: &str, v: &str, default: Duration) -> R<Duration> {
    let v = v.trim();
    if v.is_empty() {
        return Ok(default);
    }
    parse_duration(v).ok_or_else(|| {
        invalid(format!(
            "{field}: “{v}” is not a valid duration (examples: 90m, 24h, 2160h)."
        ))
    })
}

impl CaConfig {
    /// Reads and validates the configuration text.
    pub fn parse(raw: &str) -> R<Self> {
        let cfg: Self = serde_json::from_str(raw).map_err(|e| {
            let msg = e.to_string();
            let msg = msg.split(" at line ").next().unwrap_or(&msg).to_string();
            match e.classify() {
                serde_json::error::Category::Syntax | serde_json::error::Category::Eof => {
                    invalid(format!(
                        "JSON syntax error in line {}, column {}: {msg}",
                        e.line(),
                        e.column()
                    ))
                }
                _ => match msg.strip_prefix("unknown field ") {
                    Some(rest) => invalid(format!(
                        "Unknown field {}.",
                        rest.split(',').next().unwrap_or(rest)
                    )),
                    None => invalid(format!("Invalid configuration (line {}): {msg}", e.line())),
                },
            }
        })?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> R<()> {
        if self.dns_names.is_empty() {
            return Err(invalid("At least one DNS name or IP address is required."));
        }
        for d in &self.dns_names {
            if ca_pki::San::parse(d).map(|s| matches!(s, ca_pki::San::Dns(_) | ca_pki::San::Ip(_)))
                != Ok(true)
            {
                return Err(invalid(format!("Invalid DNS name “{d}”.")));
            }
        }
        if self.port == 0 {
            return Err(invalid("Invalid port 0."));
        }
        if !matches!(self.log_format.as_str(), "text" | "json") {
            return Err(invalid(format!(
                "Unknown log format “{}”.",
                self.log_format
            )));
        }
        if !matches!(self.tls.min_version.as_str(), "1.2" | "1.3") {
            return Err(invalid(format!(
                "Unknown TLS version “{}”.",
                self.tls.min_version
            )));
        }
        let d = self.durations()?;
        if d.min.is_zero() {
            return Err(invalid("The minimum lifetime must be greater than 0."));
        }
        if d.default < d.min || d.default > d.max {
            return Err(invalid(
                "The default lifetime must be between the minimum and maximum lifetime.",
            ));
        }
        if d.crl_cache < Duration::from_secs(60) {
            return Err(invalid("The CRL validity must be at least one minute."));
        }
        if d.crl_renew.is_zero() || d.crl_renew >= d.crl_cache {
            return Err(invalid(
                "The CRL renewal period must be shorter than the CRL validity.",
            ));
        }
        Ok(())
    }

    pub fn durations(&self) -> R<Durations> {
        let c = &self.certificates;
        let crl_cache = dur("CRL validity", &self.crl.cache_duration, DEFAULT_CRL_CACHE)?;
        Ok(Durations {
            min: dur("Minimum lifetime", &c.min_duration, DEFAULT_MIN)?,
            default: dur("Default lifetime", &c.default_duration, DEFAULT_DEFAULT)?,
            max: dur("Maximum lifetime", &c.max_duration, DEFAULT_MAX)?,
            backdate: dur("Backdating", &c.backdate, DEFAULT_BACKDATE)?,
            crl_cache,
            crl_renew: dur(
                "CRL renewal period",
                &self.crl.renew_period,
                crl_cache * 2 / 3,
            )?,
        })
    }

    /// Canonical text (for new configurations).
    pub fn to_raw(&self) -> String {
        let mut s = serde_json::to_string_pretty(self).unwrap_or_default();
        s.push('\n');
        s
    }

    /// Form values.
    pub fn settings(&self) -> Settings {
        Settings {
            dns_names: self.dns_names.clone(),
            port: u32::from(self.port),
            log_format: self.log_format.clone(),
            tls_min_version: self.tls.min_version.clone(),
            min_cert_duration: self.certificates.min_duration.clone(),
            default_cert_duration: self.certificates.default_duration.clone(),
            max_cert_duration: self.certificates.max_duration.clone(),
            backdate: self.certificates.backdate.clone(),
            disable_renewal: self.certificates.disable_renewal,
            allow_renewal_after_expiry: self.certificates.allow_renewal_after_expiry,
            crl_enabled: self.crl.enabled,
            crl_generate_on_revoke: self.crl.generate_on_revoke,
            crl_cache_duration: self.crl.cache_duration.clone(),
            crl_renew_period: self.crl.renew_period.clone(),
        }
    }

    /// Applies form values and returns the new, validated configuration.
    pub fn with_settings(&self, s: &Settings) -> R<Self> {
        let norm = |field: &str, v: &str| -> R<String> {
            let v = v.trim();
            if v.is_empty() {
                return Ok(String::new());
            }
            dur(field, v, Duration::ZERO).map(format_duration)
        };
        let mut dns: Vec<String> = Vec::new();
        for d in &s.dns_names {
            let d = d.trim().to_ascii_lowercase();
            if !d.is_empty() && !dns.contains(&d) {
                dns.push(d);
            }
        }
        let port = u16::try_from(s.port)
            .ok()
            .filter(|p| *p > 0)
            .ok_or_else(|| invalid(format!("Invalid port {}.", s.port)))?;
        let next = Self {
            dns_names: dns,
            port,
            log_format: s.log_format.clone(),
            tls: TlsConfig {
                min_version: s.tls_min_version.clone(),
            },
            certificates: CertConfig {
                min_duration: norm("Minimum lifetime", &s.min_cert_duration)?,
                default_duration: norm("Default lifetime", &s.default_cert_duration)?,
                max_duration: norm("Maximum lifetime", &s.max_cert_duration)?,
                backdate: norm("Backdating", &s.backdate)?,
                disable_renewal: s.disable_renewal,
                allow_renewal_after_expiry: s.allow_renewal_after_expiry,
            },
            crl: CrlConfig {
                enabled: s.crl_enabled,
                generate_on_revoke: s.crl_generate_on_revoke,
                cache_duration: norm("CRL validity", &s.crl_cache_duration)?,
                renew_period: norm("CRL renewal period", &s.crl_renew_period)?,
            },
        };
        next.validate()?;
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> CaConfig {
        CaConfig {
            dns_names: vec!["localhost".into(), "127.0.0.1".into()],
            port: 9000,
            log_format: "text".into(),
            tls: TlsConfig::default(),
            certificates: CertConfig {
                default_duration: "24h".into(),
                max_duration: "2160h".into(),
                min_duration: "5m".into(),
                backdate: "1m".into(),
                ..Default::default()
            },
            crl: CrlConfig::default(),
        }
    }

    #[test]
    fn parse_roundtrip_and_errors() {
        let c = base();
        assert_eq!(CaConfig::parse(&c.to_raw()).expect("parse"), c);
        let e = CaConfig::parse("{\n  \"port\": 1,\n").expect_err("syntax");
        assert!(e.message.contains("line 3"), "{}", e.message);
        let e = CaConfig::parse(r#"{"dnsNames":["a"],"port":1,"foo":1}"#).expect_err("unknown");
        assert!(e.message.contains("foo"), "{}", e.message);
        assert!(CaConfig::parse(r#"{"dnsNames":["bad name"],"port":1}"#).is_err());
        assert!(
            CaConfig::parse(
                r#"{"dnsNames":["a"],"port":1,"certificates":{"defaultDuration":"1x"}}"#
            )
            .is_err()
        );
    }

    #[test]
    fn settings_roundtrip_and_validation() {
        let c = base();
        let mut s = c.settings();
        assert_eq!(c.with_settings(&s).expect("same"), c);
        s.crl_enabled = true;
        s.crl_cache_duration = "1440m".into();
        let n = c.with_settings(&s).expect("crl");
        assert_eq!(n.crl.cache_duration, "24h");
        let d = n.durations().expect("d");
        assert_eq!(d.crl_renew, Duration::from_secs(16 * 3600));
        s.default_cert_duration = "1m".into();
        assert!(c.with_settings(&s).is_err());
        assert_eq!(version("a"), version("a"));
        assert_ne!(version("a"), version("b"));
    }
}
