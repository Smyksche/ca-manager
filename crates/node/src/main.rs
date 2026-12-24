//! Command line of `ca-node`: a CA server without a web UI, controlled
//! by a CA Manager.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use ca_cli::{BoxError, LogFormat, Opt, bind, hostname, parse_level, parse_port_range};
use ca_node::control::{self, Control};
use ca_node::{Node, NodeOptions, VERSION};

const USAGE: &str = "ca-node – CA server controlled by a CA Manager

Commands:
  serve            Start the server (default)
  pair             Generate a one-time code for pairing with CA Manager
  unpair           Remove the pairing (the CAs keep running)
  secrets          Export the private keys of a CA
  version          Show the version

Show options: ca-node <command> --help
";

const DATA_DIR: Opt = Opt::value(
    "data-dir",
    Some("CA_NODE_DATA_DIR"),
    "./data",
    "Data directory",
);

const SERVE_OPTS: &[Opt] = &[
    Opt::value(
        "addr",
        Some("CA_NODE_ADDR"),
        ":9443",
        "Listen address of the control port for CA Manager",
    ),
    DATA_DIR,
    Opt::value(
        "ca-ports",
        Some("CA_NODE_CA_PORTS"),
        "9000-9099",
        "Port range for the CAs",
    ),
    Opt::value(
        "ca-bind-host",
        Some("CA_NODE_CA_BIND_HOST"),
        "",
        "Address the CAs bind to (empty = all)",
    ),
    Opt::value(
        "hostname",
        Some("CA_NODE_HOSTNAME"),
        "",
        "Hostname suggested as DNS name for new CAs (empty = automatic)",
    ),
    Opt::value(
        "log-level",
        Some("CA_NODE_LOG_LEVEL"),
        "info",
        "Log level: debug|info|warn|error",
    ),
    Opt::value(
        "log-format",
        Some("CA_NODE_LOG_FORMAT"),
        "text",
        "Log format: text|json",
    ),
];

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(mut args: Vec<String>) -> Result<(), BoxError> {
    let cmd = match args.first() {
        Some(a) if !a.starts_with('-') => args.remove(0),
        _ => "serve".into(),
    };
    match cmd.as_str() {
        "serve" => serve(&args),
        "pair" => {
            let Some(dir) = data_dir("ca-node pair – generate a pairing code", &args)? else {
                return Ok(());
            };
            let code = control::create_pairing_code(&dir)?;
            eprintln!(
                "Enter this code in CA Manager under “CA servers”. It is valid for {} minutes and can be used only once:\n",
                control::PAIRING_TTL / 60
            );
            println!("{code}");
            Ok(())
        }
        "unpair" => {
            let Some(dir) = data_dir("ca-node unpair – remove the pairing", &args)? else {
                return Ok(());
            };
            println!(
                "{}",
                if control::unpair(&dir)? {
                    "Pairing removed. The CAs keep running."
                } else {
                    "The CA server was not paired."
                }
            );
            Ok(())
        }
        "secrets" => ca_node::secrets_command("ca-node", DATA_DIR, |d| d, &args),
        "version" => {
            println!("{VERSION}");
            Ok(())
        }
        "help" => {
            print!("{USAGE}");
            Ok(())
        }
        other => {
            eprint!("{USAGE}");
            Err(format!("unknown command {other:?}").into())
        }
    }
}

/// Reads `--data-dir`; `None` after printing the help.
fn data_dir(title: &str, args: &[String]) -> Result<Option<PathBuf>, BoxError> {
    let opts = [DATA_DIR];
    let Some(flags) = ca_cli::parse_opts(&opts, args)? else {
        print!("{}", ca_cli::help_text(title, &opts));
        return Ok(None);
    };
    let dir = ca_cli::resolve(&opts, &flags, "data-dir", &|k| std::env::var(k).ok());
    Ok(Some(PathBuf::from(dir)))
}

fn serve(args: &[String]) -> Result<(), BoxError> {
    let Some(flags) = ca_cli::parse_opts(SERVE_OPTS, args)? else {
        print!(
            "{}",
            ca_cli::help_text("ca-node serve – start the server", SERVE_OPTS)
        );
        return Ok(());
    };
    let get = |name: &str| ca_cli::resolve(SERVE_OPTS, &flags, name, &|k| std::env::var(k).ok());
    let (port_min, port_max) = parse_port_range(&get("ca-ports"))?;
    let host = Some(get("hostname")).filter(|h| !h.is_empty());
    let opts = NodeOptions {
        dir: PathBuf::from(get("data-dir")),
        port_min,
        port_max,
        bind_host: get("ca-bind-host"),
        hostname: host.unwrap_or_else(hostname),
        version: VERSION.into(),
    };
    ca_cli::init_logging(
        parse_level(&get("log-level")),
        LogFormat::parse(&get("log-format"))?,
    );
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(run_server(&get("addr"), opts))
}

async fn run_server(addr: &str, opts: NodeOptions) -> Result<(), BoxError> {
    if Path::new(&opts.dir).join("ca-manager.db").exists() {
        return Err("The data directory belongs to a CA Manager. ca-node needs its own.".into());
    }
    let listener = bind(addr).await?;
    let addr = listener.local_addr()?;
    let dir = opts.dir.clone();
    let node = Node::open(opts).map_err(|e| format!("Opening the CA server: {e}"))?;
    tracing::info!(%addr, data_dir = %dir.display(), version = VERSION, "ca-node started");
    if !control::is_paired(&dir) {
        tracing::warn!(
            "Not paired with a CA Manager yet. `ca-node pair` generates the pairing code."
        );
    }
    let control = Arc::new(Control::new(node.clone()));
    tokio::select! {
        () = control.serve(listener) => {}
        () = ca_cli::shutdown_signal() => {}
    }
    node.shutdown();
    tracing::info!("ca-node stopped");
    Ok(())
}
