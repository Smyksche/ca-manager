//! Reads the audit log (administrators only).

use std::collections::HashMap;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Query, State};
use serde::Serialize;
use serde_json::{Value, json};

use super::{ApiError, AppState};
use crate::store::{AuditEntry, AuditFilter};

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct AuditDto {
    id: i64,
    #[serde(with = "crate::clock::ts")]
    time: i64,
    user_id: Option<i64>,
    username: String,
    action: String,
    target_type: String,
    target_id: String,
    success: bool,
    ip: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    details: Option<Value>,
}

fn dto(e: AuditEntry) -> AuditDto {
    AuditDto {
        id: e.id,
        time: e.ts,
        user_id: e.user_id,
        username: e.username,
        action: e.action,
        target_type: e.target_type,
        target_id: e.target_id,
        success: e.success,
        ip: e.ip,
        details: e.details.and_then(|d| serde_json::from_str(&d).ok()),
    }
}

pub async fn list(
    State(s): State<Arc<AppState>>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Json<Value>, ApiError> {
    let num = |k: &str| q.get(k).and_then(|v| v.parse().ok()).unwrap_or(0);
    let filter = AuditFilter {
        action: q.get("action").cloned().unwrap_or_default(),
        username: q.get("user").cloned().unwrap_or_default(),
        limit: num("limit"),
        offset: num("offset"),
    };
    let (items, total) = s.store.call(move |db| db.list_audit(&filter)).await?;
    let items: Vec<_> = items.into_iter().map(dto).collect();
    Ok(Json(json!({ "items": items, "total": total })))
}
