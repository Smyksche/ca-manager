//! Configuration from options and environment variables. Options take precedence
//! over environment variables; secrets can only be set via the environment.

use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

use ca_cli::{LogFormat, Opt, help_text, parse_level, parse_opts, parse_port_range, resolve};

/// Secure flag of the session cookie.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CookieSecure {
    /// Secure if the request came in over HTTPS (including behind a proxy).
    Auto,
    Always,
    Never,
}

/// Runtime settings of `ca-manager serve`.
#[derive(Clone)]
pub struct Config {
    pub addr: String,
    pub data_dir: PathBuf,
    /// Master key (base64) from `CA_MANAGER_MASTER_KEY`.
    pub master_key: Option<String>,
    pub master_key_file: Option<PathBuf>,
    pub cookie_secure: CookieSecure,
    pub session_idle: Duration,
    pub session_max: Duration,
    pub log_level: tracing::Level,
    pub log_format: LogFormat,
    /// Read the client IP from `X-Forwarded-For` (only behind a trusted proxy).
    pub trust_proxy: bool,
    /// Address used by browsers, e.g. `https://ca.example.com` (without a trailing `/`).
    pub public_url: Option<String>,
    /// First administrator (username, password) for automated installations.
    pub bootstrap_admin: Option<(String, String)>,
    /// Port range for the HTTPS endpoints of the CAs.
    pub ca_ports: (u16, u16),
    /// Address the CAs bind to; empty = all interfaces.
    pub ca_bind_host: String,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("addr", &self.addr)
            .field("data_dir", &self.data_dir)
            .field("master_key", &self.master_key.as_ref().map(|_| "***"))
            .field("master_key_file", &self.master_key_file)
            .field("cookie_secure", &self.cookie_secure)
            .field("session_idle", &self.session_idle)
            .field("session_max", &self.session_max)
            .field("log_level", &self.log_level)
            .field("log_format", &self.log_format)
            .field("trust_proxy", &self.trust_proxy)
            .field("public_url", &self.public_url)
            .field(
                "bootstrap_admin",
                &self.bootstrap_admin.as_ref().map(|(u, _)| u),
            )
            .field("ca_ports", &self.ca_ports)
            .field("ca_bind_host", &self.ca_bind_host)
            .finish()
    }
}

impl Config {
    /// Path of the SQLite database.
    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("ca-manager.db")
    }

    /// Location of an automatically generated master key.
    pub fn default_master_key_path(&self) -> PathBuf {
        self.data_dir.join("master.key")
    }

    /// Defaults with a given data directory (for tests).
    pub fn with_data_dir(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            addr: "127.0.0.1:0".into(),
            data_dir: data_dir.into(),
            master_key: None,
            master_key_file: None,
            cookie_secure: CookieSecure::Auto,
            session_idle: Duration::from_secs(8 * 3600),
            session_max: Duration::from_secs(7 * 24 * 3600),
            log_level: tracing::Level::INFO,
            log_format: LogFormat::Text,
            trust_proxy: false,
            public_url: None,
            bootstrap_admin: None,
            ca_ports: (9000, 9099),
            ca_bind_host: String::new(),
        }
    }
}

/// Result of [`load`].
#[derive(Debug)]
pub enum Loaded {
    Run(Box<Config>),
    /// `-h`/`--help`: print the help text and exit.
    Help(String),
}

const SERVE_OPTS: &[Opt] = &[
    Opt::value(
        "addr",
        Some("CA_MANAGER_ADDR"),
        ":8080",
        "Listen address of the web UI",
    ),
    Opt::value(
        "data-dir",
        Some("CA_MANAGER_DATA_DIR"),
        "./data",
        "Data directory",
    ),
    Opt::value(
        "master-key-file",
        Some("CA_MANAGER_MASTER_KEY_FILE"),
        "",
        "File with the base64-encoded master key",
    ),
    Opt::value(
        "cookie-secure",
        Some("CA_MANAGER_COOKIE_SECURE"),
        "auto",
        "Secure flag for cookies: auto|true|false",
    ),
    Opt::value(
        "session-idle",
        Some("CA_MANAGER_SESSION_IDLE"),
        "8h",
        "Session timeout on inactivity",
    ),
    Opt::value(
        "session-max",
        Some("CA_MANAGER_SESSION_MAX"),
        "168h",
        "Maximum session duration",
    ),
    Opt::value(
        "log-level",
        Some("CA_MANAGER_LOG_LEVEL"),
        "info",
        "Log level: debug|info|warn|error",
    ),
    Opt::value(
        "log-format",
        Some("CA_MANAGER_LOG_FORMAT"),
        "text",
        "Log format: text|json",
    ),
    Opt::flag(
        "trust-proxy",
        Some("CA_MANAGER_TRUST_PROXY"),
        "Take the client IP from X-Forwarded-For",
    ),
    Opt::value(
        "public-url",
        Some("CA_MANAGER_PUBLIC_URL"),
        "",
        "Public URL of the web UI (for OIDC/OAuth 2.0)",
    ),
    Opt::value(
        "ca-ports",
        Some("CA_MANAGER_CA_PORTS"),
        "9000-9099",
        "Port range for the CAs",
    ),
    Opt::value(
        "ca-bind-host",
        Some("CA_MANAGER_CA_BIND_HOST"),
        "",
        "Address the CAs bind to (empty = all)",
    ),
];

/// Loads the configuration of `serve`. `getenv` returns environment variables
/// (replaceable in tests).
pub fn load(args: &[String], getenv: &dyn Fn(&str) -> Option<String>) -> Result<Loaded, String> {
    let Some(flags) = parse_opts(SERVE_OPTS, args)? else {
        return Ok(Loaded::Help(help_text(
            "ca-manager serve – start the server",
            SERVE_OPTS,
        )));
    };
    let env = |key: &str| {
        getenv(key)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };
    let get = |name: &str| resolve(SERVE_OPTS, &flags, name, getenv);
    let non_empty = |s: String| if s.is_empty() { None } else { Some(s) };

    let cookie_secure = match get("cookie-secure").to_ascii_lowercase().as_str() {
        "auto" => CookieSecure::Auto,
        "true" => CookieSecure::Always,
        "false" => CookieSecure::Never,
        other => {
            return Err(format!(
                "cookie-secure: invalid value {other:?} (allowed: auto, true, false)"
            ));
        }
    };
    let log_format = LogFormat::parse(&get("log-format"))?;
    let log_level = parse_level(&get("log-level"));
    let session_idle =
        parse_duration(&get("session-idle")).map_err(|e| format!("session-idle: {e}"))?;
    let session_max =
        parse_duration(&get("session-max")).map_err(|e| format!("session-max: {e}"))?;
    let trust_proxy = match get("trust-proxy").as_str() {
        "true" | "1" => true,
        "false" | "0" | "" => false,
        other => return Err(format!("trust-proxy: invalid value {other:?}")),
    };

    let ca_ports = parse_port_range(&get("ca-ports"))?;
    let master_key = env("CA_MANAGER_MASTER_KEY");
    let master_key_file = non_empty(get("master-key-file")).map(PathBuf::from);
    let bootstrap_user = env("CA_MANAGER_BOOTSTRAP_ADMIN_USER");
    let bootstrap_password =
        getenv("CA_MANAGER_BOOTSTRAP_ADMIN_PASSWORD").filter(|v| !v.is_empty());

    let cfg = Config {
        addr: get("addr"),
        data_dir: PathBuf::from(get("data-dir")),
        master_key,
        master_key_file,
        cookie_secure,
        session_idle,
        session_max,
        log_level,
        log_format,
        trust_proxy,
        public_url: non_empty(get("public-url"))
            .map(|u| normalize_public_url(&u))
            .transpose()?,
        bootstrap_admin: match (bootstrap_user, bootstrap_password) {
            (Some(u), Some(p)) => Some((u, p)),
            (None, None) => None,
            _ => {
                return Err("CA_MANAGER_BOOTSTRAP_ADMIN_USER and CA_MANAGER_BOOTSTRAP_ADMIN_PASSWORD must be set together".into());
            }
        },
        ca_ports,
        ca_bind_host: get("ca-bind-host"),
    };
    validate(&cfg)?;
    Ok(Loaded::Run(Box::new(cfg)))
}

fn validate(c: &Config) -> Result<(), String> {
    if c.session_idle.is_zero() || c.session_max.is_zero() {
        return Err("session durations must be positive".into());
    }
    if c.session_idle > c.session_max {
        return Err("session-idle must not be greater than session-max".into());
    }
    if c.master_key.is_some() && c.master_key_file.is_some() {
        return Err(
            "CA_MANAGER_MASTER_KEY and CA_MANAGER_MASTER_KEY_FILE must not both be set".into(),
        );
    }
    if c.data_dir.as_os_str().is_empty() {
        return Err("data-dir must not be empty".into());
    }
    Ok(())
}

/// Checks an http(s) URL without query and fragment and removes a trailing `/`.
fn normalize_public_url(raw: &str) -> Result<String, String> {
    let invalid = || format!("public-url: {raw:?} is not a valid http(s) URL");
    let rest = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"))
        .ok_or_else(invalid)?;
    let host = rest.split('/').next().unwrap_or("");
    if host.is_empty() || raw.contains(['?', '#', ' ']) {
        return Err(invalid());
    }
    Ok(raw.trim_end_matches('/').to_string())
}

/// Parses durations like `90s`, `30m`, `8h` or `1h30m` (units ms, s, m, h).
pub fn parse_duration(s: &str) -> Result<Duration, String> {
    let s = s.trim();
    if s == "0" {
        return Ok(Duration::ZERO);
    }
    let invalid = || format!("invalid duration {s:?} (examples: 30m, 8h, 1h30m)");
    let mut total = Duration::ZERO;
    let mut rest = s;
    if rest.is_empty() {
        return Err(invalid());
    }
    while !rest.is_empty() {
        let num_len = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        if num_len == 0 {
            return Err(invalid());
        }
        let n: u64 = rest[..num_len].parse().map_err(|_| invalid())?;
        rest = &rest[num_len..];
        let unit_len = rest
            .find(|c: char| c.is_ascii_digit())
            .unwrap_or(rest.len());
        let unit = match &rest[..unit_len] {
            "ms" => Duration::from_millis(n),
            "s" => Duration::from_secs(n),
            "m" => Duration::from_secs(n.saturating_mul(60)),
            "h" => Duration::from_secs(n.saturating_mul(3600)),
            _ => return Err(invalid()),
        };
        total = total.saturating_add(unit);
        rest = &rest[unit_len..];
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn run(args: &[&str], env: &[(&str, &str)]) -> Result<Config, String> {
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let env: HashMap<String, String> = env
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        match load(&args, &|k| env.get(k).cloned())? {
            Loaded::Run(c) => Ok(*c),
            Loaded::Help(_) => Err("help".into()),
        }
    }

    #[test]
    fn defaults() {
        let c = run(&[], &[]).expect("defaults");
        assert_eq!(c.addr, ":8080");
        assert_eq!(c.session_idle, Duration::from_secs(8 * 3600));
        assert_eq!(c.cookie_secure, CookieSecure::Auto);
        assert!(c.bootstrap_admin.is_none());
    }

    #[test]
    fn flags_override_env() {
        let c = run(
            &["--addr", "127.0.0.1:9", "-data-dir=/tmp/x", "--trust-proxy"],
            &[("CA_MANAGER_ADDR", ":1"), ("CA_MANAGER_LOG_FORMAT", "json")],
        )
        .expect("valid");
        assert_eq!(c.addr, "127.0.0.1:9");
        assert_eq!(c.data_dir, PathBuf::from("/tmp/x"));
        assert!(c.trust_proxy);
        assert_eq!(c.log_format, LogFormat::Json);
    }

    #[test]
    fn rejects_invalid() {
        assert!(run(&["--nope"], &[]).is_err());
        assert!(run(&["--addr"], &[]).is_err());
        assert!(run(&["serve"], &[]).is_err());
        assert!(run(&["--cookie-secure", "maybe"], &[]).is_err());
        assert!(run(&["--session-idle", "9h", "--session-max", "8h"], &[]).is_err());
        assert!(run(&[], &[("CA_MANAGER_BOOTSTRAP_ADMIN_USER", "admin")]).is_err());
        assert!(run(&["--public-url", "ftp://x"], &[]).is_err());
        assert!(matches!(run(&["--help"], &[]), Err(e) if e == "help"));
    }

    #[test]
    fn public_url_trailing_slash() {
        let c = run(&["--public-url", "https://ca.example.com/"], &[]).expect("valid");
        assert_eq!(c.public_url.as_deref(), Some("https://ca.example.com"));
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("1h30m"), Ok(Duration::from_secs(5400)));
        assert_eq!(parse_duration("250ms"), Ok(Duration::from_millis(250)));
        assert_eq!(parse_duration("0"), Ok(Duration::ZERO));
        assert!(parse_duration("").is_err());
        assert!(parse_duration("5d").is_err());
        assert!(parse_duration("h").is_err());
    }
}
