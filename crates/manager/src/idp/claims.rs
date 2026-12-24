//! Reads user details from JSON data (ID token, userinfo).

use serde_json::{Map, Value};

/// Reads a value by dotted path (`realm_access.roles`). An exactly matching
/// key takes precedence, even with dots (`https://example.com/groups`).
fn lookup<'a>(data: &'a Map<String, Value>, path: &str) -> Option<&'a Value> {
    if let Some(v) = data.get(path) {
        return Some(v);
    }
    let mut parts = path.split('.');
    let first = data.get(parts.next()?)?;
    parts.try_fold(first, |v, part| v.as_object()?.get(part))
}

/// Strings, numbers and booleans as text.
fn scalar(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.trim().to_string()),
        // `4711.0` and `4711` are the same number in JSON.
        Value::Number(n) if n.is_f64() => n.as_f64().map(|f| f.to_string()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
    .filter(|s| !s.is_empty())
}

pub fn text(data: &Map<String, Value>, path: &str) -> String {
    lookup(data, path).and_then(scalar).unwrap_or_default()
}

/// Groups from a list of strings or objects, or from a single string.
pub fn list(data: &Map<String, Value>, path: &str) -> Vec<String> {
    let mut out: Vec<String> = match lookup(data, path) {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|v| match v {
                Value::Object(o) => ["name", "path", "slug", "id"]
                    .iter()
                    .find_map(|k| o.get(*k).filter(|v| v.is_string()))
                    .and_then(scalar),
                Value::Bool(_) => None,
                v => scalar(v),
            })
            .collect(),
        Some(v @ Value::String(_)) => scalar(v).into_iter().collect(),
        _ => Vec::new(),
    };
    // Keycloak returns paths (“/CA-Admins”); for top-level groups the
    // name without the slash also counts for the mapping.
    let names: Vec<String> = out
        .iter()
        .filter_map(|g| g.strip_prefix('/'))
        .filter(|g| !g.is_empty() && !g.contains('/'))
        .map(str::to_string)
        .collect();
    out.extend(names);
    out
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn reads_claims() {
        let Value::Object(data) = json!({
            "id": 4711, "float": 4711.0, "empty": null, "name": " Alice ",
            "realm_access": {"roles": ["ca-admin", "offline"]},
            "https://example.com/groups": ["a"],
            "groups": ["/ca-admins", "/parent/child", "/", ""],
            "teams": [{"name": "ops"}, {"slug": "dev"}, 7, true],
        }) else {
            unreachable!()
        };
        assert_eq!(text(&data, "id"), "4711");
        assert_eq!(text(&data, "float"), "4711");
        assert_eq!(text(&data, "name"), "Alice");
        for missing in ["empty", "", "x.y", "id.x", "realm_access"] {
            assert_eq!(text(&data, missing), "", "{missing}");
        }
        assert_eq!(list(&data, "realm_access.roles"), ["ca-admin", "offline"]);
        assert_eq!(list(&data, "https://example.com/groups"), ["a"]);
        assert_eq!(
            list(&data, "groups"),
            ["/ca-admins", "/parent/child", "/", "ca-admins"]
        );
        assert_eq!(list(&data, "teams"), ["ops", "dev", "7"]);
        assert_eq!(list(&data, "name"), ["Alice"]);
        assert!(list(&data, "missing").is_empty());
    }
}
