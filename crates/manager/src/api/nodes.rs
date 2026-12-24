//! Manages CA servers (administrators only).

use std::collections::HashMap;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use ca_protocol::NodeError;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::cas::{audit_text, node_err};
use super::error::JsonBody;
use super::middleware::{ClientIp, CurrentUser};
use super::{ApiError, AppState};
use crate::audit::{Event, action};

type St = State<Arc<AppState>>;

pub async fn list(State(s): St) -> Result<Json<Value>, ApiError> {
    let items = s.nodes.list().await.map_err(node_err)?;
    Ok(Json(json!({ "items": items })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairRequest {
    #[serde(default)]
    name: String,
    #[serde(default)]
    address: String,
    #[serde(default)]
    code: String,
}

pub async fn pair(
    State(s): St,
    ClientIp(ip): ClientIp,
    CurrentUser(me): CurrentUser,
    JsonBody(req): JsonBody<PairRequest>,
) -> Result<Response, ApiError> {
    let res = s.nodes.pair(&req.name, &req.address, &req.code).await;
    let (name, address) = (req.name.trim(), req.address.trim());
    let mut details = json!({ "name": name, "address": address });
    let ev = match &res {
        Ok(id) => Event::ok(action::NODE_PAIR).target("node", id),
        Err(e) => {
            details["error"] = json!(audit_text(e));
            Event::failed(action::NODE_PAIR).target("node", "")
        }
    };
    s.audit.record(&me.actor(&ip), ev.details(details)).await;
    let id = res.map_err(node_err)?;
    let node = s.nodes.get(&id).await.map_err(node_err)?;
    Ok((StatusCode::CREATED, Json(json!({ "node": node }))).into_response())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateRequest {
    name: Option<String>,
    address: Option<String>,
}

pub async fn update(
    State(s): St,
    ClientIp(ip): ClientIp,
    CurrentUser(me): CurrentUser,
    Path(id): Path<String>,
    JsonBody(req): JsonBody<UpdateRequest>,
) -> Result<Json<Value>, ApiError> {
    s.nodes
        .update(&id, req.name.as_deref(), req.address.as_deref())
        .await
        .map_err(node_err)?;
    let mut details = Map::new();
    if let Some(n) = req.name {
        details.insert("name".into(), json!(n.trim()));
    }
    if let Some(a) = req.address {
        details.insert("address".into(), json!(a.trim()));
    }
    let ev = Event::ok(action::NODE_UPDATE)
        .target("node", &id)
        .details(Value::Object(details));
    s.audit.record(&me.actor(&ip), ev).await;
    let node = s.nodes.get(&id).await.map_err(node_err)?;
    Ok(Json(json!({ "node": node })))
}

/// Removes a CA server; `?confirm=` must contain its name.
pub async fn remove(
    State(s): St,
    ClientIp(ip): ClientIp,
    CurrentUser(me): CurrentUser,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Json<Value>, ApiError> {
    let node = s.nodes.row(&id).await.map_err(node_err)?;
    if q.get("confirm") != Some(&node.name) {
        return Err(ApiError::bad_request(
            "confirm_mismatch",
            "To confirm, enter the exact name of the CA server.",
        ));
    }
    let res: Result<bool, NodeError> = s.nodes.remove(&id).await;
    let mut details = json!({ "name": node.name, "address": node.address });
    let ev = match &res {
        Ok(unpaired) => {
            details["unpaired"] = json!(unpaired);
            Event::ok(action::NODE_REMOVE)
        }
        Err(e) => {
            details["error"] = json!(audit_text(e));
            Event::failed(action::NODE_REMOVE)
        }
    };
    s.audit
        .record(&me.actor(&ip), ev.target("node", &id).details(details))
        .await;
    Ok(Json(json!({ "unpaired": res.map_err(node_err)? })))
}
