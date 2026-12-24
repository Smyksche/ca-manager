//! The embedded web UI (see `build.rs`).

/// List of files as (path relative to `dist`, content).
pub type Assets = &'static [(&'static str, &'static [u8])];

include!(concat!(env!("OUT_DIR"), "/web_assets.rs"));

/// Looks up a file.
pub fn find(assets: Assets, path: &str) -> Option<&'static [u8]> {
    assets
        .iter()
        .find(|(p, _)| *p == path)
        .map(|(_, data)| *data)
}

/// Content type based on the file extension.
pub fn content_type(path: &str) -> &'static str {
    let ext = path.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    match ext.to_ascii_lowercase().as_str() {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" | "webmanifest" => "application/json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}
