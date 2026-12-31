use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use serde_json::{Value, json};

use crate::api::AppState;
use crate::api::auth::{authenticate, require_min_role};
use crate::api::error::ApiError;
use crate::core::security::Role;

pub async fn healthz(State(state): State<AppState>) -> Json<Value> {
    // Edition comes from the extension hooks, so Enterprise reports
    // "enterprise" here instead of a hard-coded Community label.
    Json(json!({
        "status": "ok",
        "service": if state.extensions.edition() == "enterprise" {
            "sampati-ee"
        } else {
            "sampati-ce"
        },
        "edition": state.extensions.edition(),
    }))
}

pub async fn readyz(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    state
        .db
        .ping()
        .map_err(|e| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, e))?;
    Ok(Json(json!({
        "status": "ready",
        "database": "ok",
    })))
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub async fn metrics(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let token_ok = std::env::var("SAMPATI_METRICS_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .is_some_and(|expected| {
            headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer "))
                .is_some_and(|provided| ct_eq(provided.trim().as_bytes(), expected.as_bytes()))
        });

    if !token_ok {
        let user = authenticate(&state, &headers)?;
        require_min_role(&user, Role::Admin)?;
    }

    let body = state.metrics.render_prometheus();
    Ok((
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    ))
}
