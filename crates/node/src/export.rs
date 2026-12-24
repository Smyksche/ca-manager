//! Local access to the private keys (`ca-node secrets`). Requires
//! access to the data directory including the node key, not to the
//! running node.

use std::path::{Path, PathBuf};

use ca_cli::{Opt, read_password};
use ca_pki::{KeyPair, SecretBox};
use ca_protocol::valid_ca_id;
use rusqlite::Connection;

use crate::ca::key_aad;
use crate::control::private_file;
use crate::ssh::{HOST_KEY, USER_KEY};
use crate::{R, db, internal, invalid};

/// Private keys of a CA as (purpose, PEM), encrypted with a password:
/// the X.509 keys as PKCS#8, the SSH keys in OpenSSH format.
pub(crate) fn key_pems(
    conn: &Connection,
    sbox: &SecretBox,
    id: &str,
    password: Option<&str>,
) -> R<Vec<(&'static str, String)>> {
    let mut keys = Vec::new();
    for purpose in ["root", "intermediate", USER_KEY, HOST_KEY] {
        let Some(sealed) = db::get_key(conn, purpose)? else {
            continue;
        };
        let der = sbox
            .open(&sealed, &key_aad(id, purpose))
            .map_err(|e| internal(format!("Decrypting the key: {e}")))?;
        let key = KeyPair::from_pkcs8(&der).map_err(|e| internal(e.to_string()))?;
        let pem = if [USER_KEY, HOST_KEY].contains(&purpose) {
            ca_pki::ssh::private_key(&key, &format!("{id} {purpose}_ca"), password)
        } else {
            ca_pki::private_key_pem(&key, password)
        }
        .map_err(|e| internal(e.to_string()))?;
        keys.push((purpose, pem));
    }
    Ok(keys)
}

/// All CAs in the data directory as (ID, name).
fn list(dir: &Path) -> R<Vec<(String, String)>> {
    let mut out = Vec::new();
    let entries = std::fs::read_dir(dir.join("cas"))
        .map_err(|e| invalid(format!("Not the data directory of a CA server: {e}")))?;
    for entry in entries.flatten() {
        let file = entry.path().join("ca.db");
        if file.is_file() {
            let meta = db::load_meta(&db::open(&file)?)?;
            out.push((meta.id, meta.name));
        }
    }
    out.sort_by_key(|(_, name)| name.to_lowercase());
    Ok(out)
}

/// Exports the keys of a CA.
pub fn export_keys(dir: &Path, id: &str, password: Option<&str>) -> R<Vec<(&'static str, String)>> {
    let file = dir.join("cas").join(id).join("ca.db");
    if !valid_ca_id(id) || !file.is_file() {
        return Err(invalid(format!("There is no CA with the ID {id:?}.")));
    }
    let key = ca_pki::read_key_file(&dir.join("node.key"))
        .map_err(|e| internal(e.to_string()))?
        .ok_or_else(|| invalid("The node key node.key is missing."))?;
    let sbox = SecretBox::new(&key).map_err(|e| internal(e.to_string()))?;
    key_pems(&db::open(&file)?, &sbox, id, password)
}

const MIN_PASSWORD: usize = 12;

/// The `secrets` command of `ca-node` and `ca-manager`. `node_dir` maps the
/// data directory of the program to that of the node.
pub fn secrets_command(
    program: &str,
    data_dir: Opt,
    node_dir: impl FnOnce(PathBuf) -> PathBuf,
    args: &[String],
) -> Result<(), ca_cli::BoxError> {
    let opts = [
        Opt::value("ca", None, "", "ID of the CA; lists the CAs if omitted"),
        Opt::value(
            "out",
            None,
            "",
            "Target directory; prints to stdout if omitted",
        ),
        Opt::flag("plain", None, "Output the keys unencrypted"),
        data_dir,
    ];
    let Some(flags) = ca_cli::parse_opts(&opts, args)? else {
        print!(
            "{}",
            ca_cli::help_text(
                &format!(
                    "{program} secrets – export the private keys of a CA\n\n\
                     The password (at least {MIN_PASSWORD} characters) is prompted for or read from CA_KEY_PASSWORD."
                ),
                &opts
            )
        );
        return Ok(());
    };
    let get = |name: &str| ca_cli::resolve(&opts, &flags, name, &|k| std::env::var(k).ok());
    let dir = node_dir(PathBuf::from(get("data-dir")));
    let id = get("ca");
    if id.is_empty() {
        for (id, name) in list(&dir)? {
            println!("{id}  {name}");
        }
        return Ok(());
    }
    let password = if get("plain") == "true" {
        None
    } else {
        let pw = read_password("Password for the keys", "CA_KEY_PASSWORD")?;
        if pw.chars().count() < MIN_PASSWORD {
            return Err(
                format!("The password must be at least {MIN_PASSWORD} characters long.").into(),
            );
        }
        Some(pw)
    };
    let keys = export_keys(&dir, &id, password.as_deref())?;
    let out = get("out");
    for (purpose, pem) in keys {
        if out.is_empty() {
            print!("{pem}");
            continue;
        }
        let path = Path::new(&out).join(format!("{id}_{purpose}_ca_key.pem"));
        private_file(&path)
            .and_then(|mut f| std::io::Write::write_all(&mut f, pem.as_bytes()))
            .map_err(|e| format!("{}: {e}", path.display()))?;
        println!("{}", path.display());
    }
    Ok(())
}
