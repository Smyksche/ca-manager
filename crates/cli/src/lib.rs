//! Shared code of `ca-manager` and `ca-node`: options, logging, startup and shutdown.

use std::collections::HashMap;
use std::io::{BufRead, IsTerminal};

/// Error type for startup and the command line.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Format of the log output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    Text,
    Json,
}

impl LogFormat {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            other => Err(format!(
                "log-format: invalid value {other:?} (allowed: text, json)"
            )),
        }
    }
}

/// Log level; anything unknown means `info`.
pub fn parse_level(s: &str) -> tracing::Level {
    match s.to_ascii_lowercase().as_str() {
        "debug" => tracing::Level::DEBUG,
        "warn" | "warning" => tracing::Level::WARN,
        "error" => tracing::Level::ERROR,
        _ => tracing::Level::INFO,
    }
}

/// Sets up the process log (stderr).
pub fn init_logging(level: tracing::Level, format: LogFormat) {
    let builder = tracing_subscriber::fmt()
        .with_max_level(level)
        .with_target(false)
        .with_ansi(std::io::stderr().is_terminal())
        .with_writer(std::io::stderr);
    match format {
        LogFormat::Json => builder.json().init(),
        LogFormat::Text => builder.init(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Value,
    Bool,
}

/// Description of an option.
#[derive(Debug)]
pub struct Opt {
    pub name: &'static str,
    pub env: Option<&'static str>,
    pub default: &'static str,
    pub help: &'static str,
    kind: Kind,
}

impl Opt {
    /// Option with a value.
    pub const fn value(
        name: &'static str,
        env: Option<&'static str>,
        default: &'static str,
        help: &'static str,
    ) -> Self {
        Self {
            name,
            env,
            default,
            help,
            kind: Kind::Value,
        }
    }

    /// Switch (`--name` means `true`).
    pub const fn flag(name: &'static str, env: Option<&'static str>, help: &'static str) -> Self {
        Self {
            name,
            env,
            default: "false",
            help,
            kind: Kind::Bool,
        }
    }
}

/// Value of an option: the given option, else the environment variable, else the default.
pub fn resolve(
    opts: &[Opt],
    flags: &HashMap<&'static str, String>,
    name: &str,
    getenv: &dyn Fn(&str) -> Option<String>,
) -> String {
    let Some(opt) = opts.iter().find(|o| o.name == name) else {
        return String::new();
    };
    flags
        .get(name)
        .cloned()
        .or_else(|| {
            opt.env
                .and_then(getenv)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        })
        .unwrap_or_else(|| opt.default.to_string())
}

/// Reads options written as `--name value`, `--name=value` or `-name value`.
/// Boolean options without a value mean `true`. Returns `None` for `--help`.
pub fn parse_opts(
    opts: &[Opt],
    args: &[String],
) -> Result<Option<HashMap<&'static str, String>>, String> {
    let mut out = HashMap::new();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        if matches!(arg.as_str(), "-h" | "-help" | "--help") {
            return Ok(None);
        }
        let Some(flag) = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-')) else {
            return Err(format!("unexpected argument {arg:?}"));
        };
        let (name, inline) = match flag.split_once('=') {
            Some((n, v)) => (n, Some(v.to_string())),
            None => (flag, None),
        };
        let opt = opts
            .iter()
            .find(|o| o.name == name)
            .ok_or_else(|| format!("unknown option --{name}"))?;
        let v = match (opt.kind, inline) {
            (_, Some(v)) => v,
            (Kind::Bool, None) => "true".into(),
            (Kind::Value, None) => it
                .next()
                .cloned()
                .ok_or_else(|| format!("--{name} needs a value"))?,
        };
        out.insert(opt.name, v);
    }
    Ok(Some(out))
}

/// Help text for a list of options.
pub fn help_text(title: &str, opts: &[Opt]) -> String {
    let mut s = format!("{title}\n\nOptions:\n");
    for o in opts {
        s.push_str(&format!("  --{:<18} {}", o.name, o.help));
        if let Some(env) = o.env {
            s.push_str(&format!(" ({env})"));
        }
        if !o.default.is_empty() {
            s.push_str(&format!(" [default: {}]", o.default));
        }
        s.push('\n');
    }
    s
}

/// Reads a port range such as `9000-9099`.
pub fn parse_port_range(s: &str) -> Result<(u16, u16), String> {
    let invalid = || format!("ca-ports: invalid range {s:?} (example: 9000-9099)");
    let (a, b) = s.split_once('-').ok_or_else(invalid)?;
    let a: u16 = a.trim().parse().map_err(|_| invalid())?;
    let b: u16 = b.trim().parse().map_err(|_| invalid())?;
    if a < 1024 || b < a {
        return Err(invalid());
    }
    Ok((a, b))
}

/// Host name for the default DNS names of new CAs.
pub fn hostname() -> String {
    std::fs::read_to_string("/etc/hostname")
        .ok()
        .or_else(|| std::env::var("HOSTNAME").ok())
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .map(|h| h.trim().to_string())
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "localhost".into())
}

/// Binds the listen address. `:8080` means all interfaces.
pub async fn bind(addr: &str) -> Result<tokio::net::TcpListener, BoxError> {
    if let Some(port) = addr.strip_prefix(':') {
        // IPv4 and IPv6; IPv4 only if the kernel has no IPv6.
        if let Ok(l) = tokio::net::TcpListener::bind(format!("[::]:{port}")).await {
            return Ok(l);
        }
        return Ok(tokio::net::TcpListener::bind(format!("0.0.0.0:{port}")).await?);
    }
    tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| format!("bind {addr}: {e}").into())
}

/// Waits for Ctrl+C or SIGTERM.
pub async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending().await,
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {}
        () = term => {}
    }
    tracing::info!("Shutting down …");
}

/// Password from the environment variable `env`, from the terminal (twice) or
/// from the first line of stdin.
pub fn read_password(label: &str, env: &str) -> Result<String, BoxError> {
    if let Ok(pw) = std::env::var(env)
        && !pw.is_empty()
    {
        return Ok(pw);
    }
    if std::io::stdin().is_terminal() {
        let pw = rpassword::prompt_password(format!("{label}: "))?;
        let again = rpassword::prompt_password(format!("{label} (again): "))?;
        if pw != again {
            return Err("the passwords do not match".into());
        }
        return Ok(pw);
    }
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}
