//! Command line of `ca-manager`.

use std::net::SocketAddr;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use ca_cli::{Opt, bind, hostname, init_logging, read_password, shutdown_signal};
use ca_manager::audit::{Actor, Event, Recorder, action};
use ca_manager::clock::Clock;
use ca_manager::config::{self, Config, Loaded};
use ca_manager::nodes::Nodes;
use ca_manager::store::{Role, Store, UserUpdate};
use ca_manager::{BoxError, VERSION, api, auth, secrets, web};
use serde_json::json;

const USAGE: &str = "ca-manager – management of certificate authorities

Commands:
  serve            Start the server (default)
  user add         Create a user
  user passwd      Set a user's password (e.g. for recovery)
  node reset       Discard all pairings with CA servers (after losing the master key)
  secrets          Export the private keys of a CA on this server
  version          Show the version

Show the options of \"serve\": ca-manager serve --help
";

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
        "user" => user_cmd(args),
        "node" => node_cmd(args),
        "secrets" => ca_node::secrets_command("ca-manager", DATA_DIR, |d| d.join("node"), &args),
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

fn open_store(data_dir: &Path, clock: Clock) -> Result<Store, BoxError> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(data_dir)
        .map_err(|e| format!("create data directory {}: {e}", data_dir.display()))?;
    Ok(Store::open(&data_dir.join("ca-manager.db"), clock)?)
}

fn serve(args: &[String]) -> Result<(), BoxError> {
    let cfg = match config::load(args, &|k| std::env::var(k).ok())? {
        Loaded::Help(text) => {
            print!("{text}");
            return Ok(());
        }
        Loaded::Run(cfg) => *cfg,
    };
    init_logging(cfg.log_level, cfg.log_format);
    let clock = Clock::system();
    let store = open_store(&cfg.data_dir, clock.clone())?;

    // The master key protects secrets in the database (identity providers,
    // control CA). Load it now, so that it exists from the start and can be
    // backed up.
    let key = secrets::load_master_key(
        cfg.master_key.as_deref(),
        cfg.master_key_file.as_deref(),
        &cfg.default_master_key_path(),
    )?;
    let sbox = Arc::new(secrets::SecretBox::new(&key)?);

    bootstrap_admin(&cfg, &store)?;

    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(serve_http(cfg, store, clock, sbox))
}

async fn serve_http(
    cfg: Config,
    store: Store,
    clock: Clock,
    sbox: Arc<secrets::SecretBox>,
) -> Result<(), BoxError> {
    let listener = bind(&cfg.addr).await?;
    let addr = listener.local_addr()?;
    let node = ca_node::Node::open(ca_node::NodeOptions {
        dir: cfg.data_dir.join("node"),
        port_min: cfg.ca_ports.0,
        port_max: cfg.ca_ports.1,
        bind_host: cfg.ca_bind_host.clone(),
        hostname: hostname(),
        version: VERSION.to_string(),
    })
    .map_err(|e| format!("open CA node: {e}"))?;
    let nodes = Nodes::open(store.clone(), Arc::new(node.clone()), sbox.clone())?;
    let state = api::AppState::new(cfg, store, clock, web::ASSETS, nodes, sbox);
    if web::find(web::ASSETS, "index.html").is_none() {
        tracing::warn!("The web UI is not embedded (web/dist was missing at build time).");
    }
    tokio::spawn(housekeeping(state.clone()));
    let poll = state.clone();
    tokio::spawn(async move { poll.nodes.run().await });
    tracing::info!(%addr, data_dir = %state.cfg.data_dir.display(), version = VERSION, "ca-manager started");

    let app = api::router(state).into_make_service_with_connect_info::<SocketAddr>();
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    node.shutdown();
    tracing::info!("ca-manager stopped");
    Ok(())
}

/// Cleans up expired sessions and sign-in locks every 10 minutes.
async fn housekeeping(state: std::sync::Arc<api::AppState>) {
    let mut tick = tokio::time::interval(Duration::from_secs(600));
    tick.tick().await;
    loop {
        tick.tick().await;
        match state.store.call(|db| db.delete_expired_sessions()).await {
            Ok(n) if n > 0 => tracing::debug!(count = n, "expired sessions deleted"),
            Ok(_) => {}
            Err(e) => tracing::error!(err = %e, "delete expired sessions"),
        }
        state.limiter.cleanup();
    }
}

/// Creates the first administrator from environment variables as long as
/// there are no users.
fn bootstrap_admin(cfg: &Config, store: &Store) -> Result<(), BoxError> {
    let Some((username, password)) = &cfg.bootstrap_admin else {
        return Ok(());
    };
    if store.with(|db| db.count_users())? > 0 {
        tracing::debug!("bootstrap admin skipped: users already exist");
        return Ok(());
    }
    auth::validate_username(username)
        .map_err(|e| format!("CA_MANAGER_BOOTSTRAP_ADMIN_USER: {e}"))?;
    auth::validate_password(password)
        .map_err(|e| format!("CA_MANAGER_BOOTSTRAP_ADMIN_PASSWORD: {e}"))?;
    let hash = auth::hash_password(password)?;
    let user = store.with(|db| db.create_user(username, &hash, Role::Admin))?;
    Recorder::new(store.clone()).record_blocking(
        &Actor::named("system", ""),
        Event::ok(action::BOOTSTRAP_ADMIN)
            .target("user", user.id)
            .details(json!({ "username": user.username })),
    );
    tracing::info!(username = %user.username, "first administrator created from environment variables");
    Ok(())
}

const DATA_DIR: Opt = Opt::value(
    "data-dir",
    Some("CA_MANAGER_DATA_DIR"),
    "./data",
    "Data directory",
);

const USER_OPTS: &[Opt] = &[
    Opt::value("username", None, "", "Username"),
    Opt::value("role", None, "admin", "Role: admin|viewer (add only)"),
    DATA_DIR,
];

/// Discards the control CA and pairings. The CA servers keep their CAs and
/// can be paired again after `ca-node unpair`.
fn node_cmd(mut args: Vec<String>) -> Result<(), BoxError> {
    if args.first().map(String::as_str) != Some("reset") {
        eprint!("{USAGE}");
        return Err("missing subcommand (reset)".into());
    }
    args.remove(0);
    let opts = [DATA_DIR];
    let Some(flags) = ca_cli::parse_opts(&opts, &args)? else {
        print!("{}", ca_cli::help_text("ca-manager node reset", &opts));
        return Ok(());
    };
    let dir = ca_cli::resolve(&opts, &flags, "data-dir", &|k| std::env::var(k).ok());
    let store = open_store(Path::new(&dir), Clock::system())?;
    let n = store.with(|db| db.reset_nodes())?;
    Recorder::new(store).record_blocking(
        &Actor::named("cli", ""),
        Event::ok(action::NODE_REMOVE)
            .target("node", "")
            .details(json!({ "reset": true, "count": n, "via": "cli" })),
    );
    println!(
        "{n} pairing(s) discarded. Restart ca-manager, then run `ca-node unpair` and `ca-node pair` on each CA server."
    );
    Ok(())
}

fn user_cmd(mut args: Vec<String>) -> Result<(), BoxError> {
    if args.is_empty() {
        eprint!("{USAGE}");
        return Err("missing subcommand (add or passwd)".into());
    }
    let sub = args.remove(0);
    let Some(flags) = ca_cli::parse_opts(USER_OPTS, &args)? else {
        print!(
            "{}",
            ca_cli::help_text(&format!("ca-manager user {sub}"), USER_OPTS)
        );
        return Ok(());
    };
    let get = |name: &str| ca_cli::resolve(USER_OPTS, &flags, name, &|k| std::env::var(k).ok());
    let username = get("username");
    if username.is_empty() {
        return Err("--username is required".into());
    }
    if sub != "add" && sub != "passwd" {
        return Err(format!("unknown subcommand {sub:?}").into());
    }
    let password = read_password("Password", "CA_MANAGER_NEW_PASSWORD")?;
    auth::validate_password(&password)?;
    let hash = auth::hash_password(&password)?;

    let store = open_store(Path::new(&get("data-dir")), Clock::system())?;
    let audit = Recorder::new(store.clone());
    let actor = Actor::named("cli", "");
    if sub == "add" {
        auth::validate_username(&username)?;
        let role = Role::parse_local(&get("role"))
            .ok_or_else(|| format!("unknown role {:?}", get("role")))?;
        let u = store.with(|db| db.create_user(&username, &hash, role))?;
        audit.record_blocking(
            &actor,
            Event::ok(action::USER_CREATE)
                .target("user", u.id)
                .details(json!({ "username": u.username, "role": u.role, "via": "cli" })),
        );
        println!("User {:?} ({}) created.", u.username, u.role.as_str());
    } else {
        let u = store
            .with(|db| db.find_user_by_username(&username))?
            .ok_or_else(|| format!("user {username:?} not found"))?;
        if let Some(p) = &u.source {
            return Err(format!(
                "the password of {:?} is managed by the identity provider {:?}",
                u.username, p.name
            )
            .into());
        }
        store.with(|db| {
            db.update_user(
                u.id,
                UserUpdate {
                    password_hash: Some(hash),
                    ..Default::default()
                },
            )?;
            db.delete_user_sessions(u.id, None)
        })?;
        audit.record_blocking(
            &actor,
            Event::ok(action::USER_UPDATE)
                .target("user", u.id)
                .details(json!({ "username": u.username, "passwordReset": true, "via": "cli" })),
        );
        println!("Password for {:?} set, all sessions ended.", u.username);
    }
    Ok(())
}
