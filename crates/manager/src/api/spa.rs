//! Delivers the web UI. Unknown paths without a file extension get
//! `index.html` so that routing works in the browser.

use std::sync::Arc;

use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};

use super::AppState;
use crate::web;

fn text(status: StatusCode, msg: &'static str) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        msg,
    )
        .into_response()
}

/// Normalizes the path like `path.Clean` (without the leading `/`).
fn clean(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    parts.join("/")
}

pub async fn serve(State(s): State<Arc<AppState>>, method: Method, uri: Uri) -> Response {
    if method != Method::GET && method != Method::HEAD {
        return text(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed\n");
    }
    let Some(index) = web::find(s.assets, "index.html") else {
        return text(
            StatusCode::SERVICE_UNAVAILABLE,
            "The web UI was not included in this build. See the README (npm run build in web).\n",
        );
    };
    let path = clean(uri.path());
    let (name, data, cache) = match web::find(s.assets, &path) {
        // Vite assets have hashes in their names and never change.
        Some(d) if path.starts_with("assets/") => {
            (path.as_str(), d, "public, max-age=31536000, immutable")
        }
        Some(d) if !path.is_empty() => (path.as_str(), d, "no-cache"),
        _ if path.rsplit('/').next().is_some_and(|f| f.contains('.')) => {
            return text(StatusCode::NOT_FOUND, "404 page not found\n");
        }
        _ => ("index.html", index, "no-cache"),
    };
    let body = if method == Method::HEAD {
        Body::empty()
    } else {
        Body::from(data)
    };
    let mut resp = Response::new(body);
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(web::content_type(name)),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(data.len()));
    resp
}

#[cfg(test)]
mod tests {
    use super::clean;

    #[test]
    fn cleans_paths() {
        assert_eq!(clean("/"), "");
        assert_eq!(clean("/assets/app.js"), "assets/app.js");
        assert_eq!(clean("/../../etc/passwd"), "etc/passwd");
        assert_eq!(clean("/a/./b//c/../d"), "a/b/d");
    }
}
