//! Embeds the built web UI into the binary.
//!
//! The source is `web/dist` (or `CA_MANAGER_WEB_DIST`). Without a build,
//! the list is empty; the server then reports that on request.

use std::path::{Path, PathBuf};
use std::{env, fs};

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let dist = env::var_os("CA_MANAGER_WEB_DIST")
        .map(PathBuf::from)
        .unwrap_or_else(|| manifest.join("../../web/dist"));
    println!("cargo::rerun-if-env-changed=CA_MANAGER_WEB_DIST");
    println!("cargo::rerun-if-env-changed=CA_MANAGER_VERSION");
    println!("cargo::rerun-if-changed={}", dist.display());

    let mut files = Vec::new();
    if dist.join("index.html").is_file() {
        collect(&dist, &dist, &mut files);
    }
    files.sort();

    let mut out =
        String::from("/// Built web UI as (path, content).\npub static ASSETS: Assets = &[\n");
    for (rel, abs) in &files {
        out.push_str(&format!("    ({rel:?}, include_bytes!({abs:?})),\n"));
    }
    out.push_str("];\n");
    let target = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR")).join("web_assets.rs");
    fs::write(target, out).expect("write web_assets.rs");
}

fn collect(root: &Path, dir: &Path, out: &mut Vec<(String, String)>) {
    let entries = fs::read_dir(dir).expect("read web UI directory");
    for entry in entries {
        let path = entry.expect("read directory entry").path();
        if path.is_dir() {
            collect(root, &path, out);
            continue;
        }
        let rel = path.strip_prefix(root).expect("relative path");
        let rel = rel.to_string_lossy().replace('\\', "/");
        if rel == ".gitkeep" {
            continue;
        }
        let abs = fs::canonicalize(&path).expect("absolute path");
        out.push((rel, abs.to_string_lossy().into_owned()));
    }
}
