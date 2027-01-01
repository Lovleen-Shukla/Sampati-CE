use axum::Json;
use axum::extract::{Multipart, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::IntoResponse;
use chrono::{DateTime, Duration, Utc};
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::api::AppState;
use crate::api::auth::{authenticate, require_min_role};
use crate::api::error::ApiError;
use crate::api::pagination::{
    MAX_EVIDENCE_LIMIT, clean, page_headers, resolve_page, search_clause,
};
use crate::core::audit::append_audit_event;
use crate::core::demo::DEMO_UPLOAD_QUOTA_BYTES;
use crate::core::pipeline::evaluate_controls_for_tenant;
use crate::core::security::Role;
use crate::core::storage::sanitize_filename;
use crate::db::{EvidenceRow, ManualEvidenceRow, now_iso, parse_dt, parse_opt_dt};

/// File extensions manual evidence upload accepts. Served to the
/// dashboard so its client-side validation and the server rule can
/// never drift apart.
pub const ALLOWED_UPLOAD_EXTENSIONS: [&str; 9] = [
    "pdf", "md", "docx", "txt", "csv", "json", "png", "jpg", "jpeg",
];

/// Upload limits for the evidence form: shown before upload and used
/// for client-side validation, so a too-large or wrong-type file is
/// rejected in the browser instead of after a long upload.
pub async fn upload_limits(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let _user = authenticate(&state, &headers)?;
    Ok(Json(json!({
        "max_upload_bytes": state.settings.max_upload_bytes,
        "allowed_extensions": ALLOWED_UPLOAD_EXTENSIONS,
    })))
}

#[derive(Debug, Deserialize)]
pub struct EvidenceQuery {
    pub evidence_type: Option<String>,
    pub resource_id: Option<String>,
    pub collection_status: Option<String>,
    pub search: Option<String>,
    /// Page size (default 50, max 500). `per_page` is an alias.
    pub limit: Option<i64>,
    pub per_page: Option<i64>,
    /// Rows to skip, so older evidence stays reachable past any page;
    /// or use 1-based `page` with `per_page`/`limit`.
    pub offset: Option<i64>,
    pub page: Option<i64>,
    /// collected_at (default, newest first) | evidence_type | resource_id
    pub sort: Option<String>,
    pub order: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ManualEvidenceQuery {
    pub control_id: Option<String>,
    pub common_control_id: Option<String>,
    pub search: Option<String>,
    pub limit: Option<i64>,
    pub per_page: Option<i64>,
    pub offset: Option<i64>,
    pub page: Option<i64>,
    /// created_at (default, newest first) | title | control_id
    pub sort: Option<String>,
    pub order: Option<String>,
}

fn evidence_order_by(sort: Option<&str>, order: Option<&str>) -> Result<String, ApiError> {
    let sort = sort
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or("collected_at");
    let desc = match order.map(str::trim).filter(|v| !v.is_empty()) {
        None => sort == "collected_at",
        Some("desc") => true,
        Some("asc") => false,
        Some(other) => {
            return Err(ApiError::bad_request(format!(
                "order must be 'asc' or 'desc', got '{other}'"
            )));
        }
    };
    let dir = if desc { "DESC" } else { "ASC" };
    let primary = match sort {
        "collected_at" => format!("collected_at {dir}"),
        "evidence_type" => format!("evidence_type {dir}"),
        "resource_id" => format!("resource_id {dir}"),
        other => {
            return Err(ApiError::bad_request(format!(
                "sort must be one of collected_at, evidence_type, resource_id; got '{other}'"
            )));
        }
    };
    Ok(format!("{primary}, collected_at DESC, id DESC"))
}

fn manual_order_by(sort: Option<&str>, order: Option<&str>) -> Result<String, ApiError> {
    let sort = sort
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or("created_at");
    let desc = match order.map(str::trim).filter(|v| !v.is_empty()) {
        None => sort == "created_at",
        Some("desc") => true,
        Some("asc") => false,
        Some(other) => {
            return Err(ApiError::bad_request(format!(
                "order must be 'asc' or 'desc', got '{other}'"
            )));
        }
    };
    let dir = if desc { "DESC" } else { "ASC" };
    let primary = match sort {
        "created_at" => format!("created_at {dir}"),
        "title" => format!("title {dir}"),
        "control_id" => format!("control_id {dir}"),
        other => {
            return Err(ApiError::bad_request(format!(
                "sort must be one of created_at, title, control_id; got '{other}'"
            )));
        }
    };
    Ok(format!("{primary}, created_at DESC, id DESC"))
}

#[derive(Debug, Deserialize)]
pub struct CreateManualEvidenceRequest {
    /// Framework requirement id. May be empty when `common_control_id` is
    /// set: one upload against a common control is reused for every mapped
    /// framework requirement.
    #[serde(default)]
    pub control_id: String,
    #[serde(default)]
    pub common_control_id: Option<String>,
    pub title: String,
    pub document_ref: String,
    #[serde(default = "default_file_type")]
    pub file_type: String,
    #[serde(default)]
    pub summary: String,
    /// Framework the control belongs to. When given it must match the
    /// control's framework; the control itself must exist either way.
    #[serde(default)]
    pub framework: Option<String>,
    /// Uploader's attestation statement (required, stored with the row).
    #[serde(default)]
    pub attestation: String,
    /// Required: a manual pass must expire. At most one year out, or the
    /// control's review interval when that is shorter.
    pub expires_at: Option<DateTime<Utc>>,
}

/// Longest a manual-evidence pass may last without re-attestation.
pub const MAX_MANUAL_EVIDENCE_DAYS: i64 = 366;
/// Warn this many days before manual evidence expires.
pub const MANUAL_EXPIRY_WARNING_DAYS: i64 = 30;

/// Validate a manual-evidence submission before it can pass anything:
/// attestation present, expiry present/future/bounded, and the control
/// exists (in the stated framework, when one is stated) and actually
/// accepts manual evidence. Returns the cleaned attestation + expiry.
#[allow(clippy::too_many_arguments)]
fn validate_manual_evidence(
    conn: &rusqlite::Connection,
    control_id: &str,
    common_control_id: Option<&str>,
    framework: Option<&str>,
    attestation: &str,
    expires_at: Option<DateTime<Utc>>,
) -> Result<(String, DateTime<Utc>), ApiError> {
    let attestation = attestation.trim().to_string();
    if attestation.chars().count() < 10 {
        return Err(ApiError::bad_request(
            "An attestation statement is required: state in your own words that this document is current and covers this control (at least 10 characters)",
        ));
    }
    if attestation.chars().count() > 1000 {
        return Err(ApiError::bad_request(
            "Attestation statement is too long (maximum 1000 characters)",
        ));
    }
    let expires_at = expires_at.ok_or_else(|| {
        ApiError::bad_request(
            "An expiry date is required for manual evidence: a manual pass cannot last forever",
        )
    })?;
    let now = Utc::now();
    if expires_at <= now {
        return Err(ApiError::bad_request(
            "Manual evidence expiry must be in the future",
        ));
    }

    // Resolve the target and its review interval, which caps the expiry.
    let mut max_days = MAX_MANUAL_EVIDENCE_DAYS;
    if let Some(cc_id) = common_control_id {
        let row: Option<Option<i64>> = conn
            .query_row(
                "SELECT review_interval_days FROM common_controls WHERE id = ?1",
                params![cc_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| ApiError::internal(format!("Failed checking common control: {e}")))?;
        let Some(review_days) = row else {
            return Err(ApiError::bad_request(format!(
                "Common control '{cc_id}' does not exist"
            )));
        };
        if let Some(days) = review_days.filter(|d| *d > 0) {
            max_days = max_days.min(days);
        }
    }
    // A plain framework control (or one named alongside a common control)
    // must exist, belong to the stated framework, and accept manual
    // evidence. When only a common control is named, control_id mirrors
    // it and there is no framework row to check.
    let plain_control = common_control_id.is_none_or(|cc| cc != control_id);
    if plain_control {
        let framework = framework.map(str::trim).filter(|f| !f.is_empty());
        let mut stmt = conn
            .prepare("SELECT framework, rule, manual_evidence FROM controls WHERE control_id = ?1")
            .map_err(|e| ApiError::internal(format!("Failed checking control: {e}")))?;
        let rows: Vec<(String, String, Option<String>)> = stmt
            .query_map(params![control_id], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .map_err(|e| ApiError::internal(format!("Failed checking control: {e}")))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| ApiError::internal(format!("Failed reading control: {e}")))?;
        drop(stmt);
        if rows.is_empty() {
            return Err(ApiError::bad_request(format!(
                "Control '{control_id}' does not exist"
            )));
        }
        let matching: Vec<&(String, String, Option<String>)> = match framework {
            Some(fw) => rows.iter().filter(|(f, _, _)| f == fw).collect(),
            None => rows.iter().collect(),
        };
        if matching.is_empty() {
            return Err(ApiError::bad_request(format!(
                "Control '{control_id}' does not belong to framework '{}'",
                framework.unwrap_or_default()
            )));
        }
        let accepts_manual = matching.iter().any(|(_, rule, manual)| {
            manual.is_some()
                || serde_json::from_str::<serde_json::Value>(rule)
                    .ok()
                    .and_then(|v| {
                        v.get("engine")
                            .and_then(|e| e.as_str())
                            .map(|e| e == "manual")
                    })
                    .unwrap_or(false)
        });
        if !accepts_manual {
            return Err(ApiError::bad_request(format!(
                "Control '{control_id}' is evaluated from collected evidence and does not accept manual uploads"
            )));
        }
        for (_, _, manual) in &matching {
            if let Some(days) = manual
                .as_deref()
                .and_then(|m| serde_json::from_str::<serde_json::Value>(m).ok())
                .and_then(|v| v.get("review_interval_days").and_then(|d| d.as_i64()))
                .filter(|d| *d > 0)
            {
                max_days = max_days.min(days);
            }
        }
    }
    if expires_at > now + Duration::days(max_days) {
        return Err(ApiError::bad_request(format!(
            "Manual evidence expiry is too far out: at most {max_days} days from today for this control, then it must be re-attested"
        )));
    }
    Ok((attestation, expires_at))
}

fn default_file_type() -> String {
    "pdf".to_string()
}

fn decode_evidence_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<EvidenceRow> {
    let raw_str: String = r.get(11)?;
    let norm_str: String = r.get(12)?;
    Ok(EvidenceRow {
        id: r.get(0)?,
        org_id: r.get(1)?,
        entity_id: r.get(2)?,
        plugin_instance_id: r.get(3)?,
        schema_version: r.get(4)?,
        source_plugin_id: r.get(5)?,
        evidence_type: r.get(6)?,
        resource_id: r.get(7)?,
        resource_name: r.get(8)?,
        collection_status: r.get(9)?,
        collection_error: r.get(10)?,
        raw: serde_json::from_str(&raw_str).unwrap_or_else(|_| json!({})),
        normalized: serde_json::from_str(&norm_str).unwrap_or_else(|_| json!({})),
        content_hash: r.get(13)?,
        supersedes_id: r.get(14)?,
        collected_at: parse_dt(&r.get::<_, String>(15)?),
    })
}

pub async fn list_evidence(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<EvidenceQuery>,
) -> Result<(HeaderMap, Json<Vec<EvidenceRow>>), ApiError> {
    let user = authenticate(&state, &headers)?;
    let scope = user.scope();
    let page = resolve_page(q.limit, q.offset, q.page, q.per_page, MAX_EVIDENCE_LIMIT)?;
    let order_by = evidence_order_by(q.sort.as_deref(), q.order.as_deref())?;
    let conn = state.db.lock();

    // Filters run in SQL before LIMIT: previously the newest `limit` rows
    // were fetched first and filtered in memory, so matching older
    // evidence was unreachable.
    let mut where_sql = String::from("org_id = ? AND entity_id = ?");
    let mut args: Vec<rusqlite::types::Value> =
        vec![scope.org_id.clone().into(), scope.entity_id.clone().into()];
    for (column, value) in [
        ("evidence_type", clean(&q.evidence_type)),
        ("resource_id", clean(&q.resource_id)),
        ("collection_status", clean(&q.collection_status)),
    ] {
        if let Some(v) = value {
            where_sql.push_str(&format!(" AND {column} = ?"));
            args.push(v.into());
        }
    }
    if let Some(search) = clean(&q.search) {
        let (clause, clause_args) = search_clause(
            "evidence_fts",
            "evidence.rowid",
            &search.to_ascii_lowercase(),
            &[
                "LOWER(evidence_type)",
                "LOWER(resource_id)",
                "LOWER(resource_name)",
                "LOWER(source_plugin_id)",
            ],
        );
        where_sql.push_str(&clause);
        args.extend(clause_args);
    }

    let total: i64 = conn
        .query_row(
            &format!("SELECT COUNT(*) FROM evidence WHERE {where_sql}"),
            rusqlite::params_from_iter(args.iter()),
            |r| r.get(0),
        )
        .map_err(|e| ApiError::internal(format!("Failed counting evidence: {e}")))?;

    let mut stmt = conn
        .prepare(&format!(
            "SELECT id, org_id, entity_id, plugin_instance_id, schema_version, source_plugin_id, evidence_type, resource_id, resource_name, collection_status, collection_error, raw, normalized, content_hash, supersedes_id, collected_at
             FROM evidence WHERE {where_sql} ORDER BY {order_by} LIMIT ? OFFSET ?"
        ))
        .map_err(|e| ApiError::internal(format!("Failed querying evidence: {e}")))?;
    args.push(page.limit.into());
    args.push(page.offset.into());
    let rows = stmt
        .query_map(rusqlite::params_from_iter(args.iter()), decode_evidence_row)
        .map_err(|e| ApiError::internal(format!("Failed iterating evidence: {e}")))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| ApiError::internal(format!("Evidence decode error: {e}")))?;
    Ok((page_headers(total, page), Json(rows)))
}

pub async fn get_evidence(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<EvidenceRow>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let scope = user.scope();
    let conn = state.db.lock();
    let row = conn
        .query_row(
            "SELECT id, org_id, entity_id, plugin_instance_id, schema_version, source_plugin_id, evidence_type, resource_id, resource_name, collection_status, collection_error, raw, normalized, content_hash, supersedes_id, collected_at
             FROM evidence WHERE id = ?1 AND org_id = ?2 AND entity_id = ?3",
            params![&id, &scope.org_id, &scope.entity_id],
            decode_evidence_row,
        )
        .optional()
        .map_err(|e| ApiError::internal(format!("Failed fetching evidence: {e}")))?
        .ok_or_else(|| ApiError::not_found("Evidence record not found"))?;
    Ok(Json(row))
}

fn decode_manual_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ManualEvidenceRow> {
    Ok(ManualEvidenceRow {
        id: r.get(0)?,
        control_id: r.get(1)?,
        title: r.get(2)?,
        document_ref: r.get(3)?,
        file_type: r.get(4)?,
        summary: r.get(5)?,
        content_hash: r.get(6)?,
        submitted_by: r.get(7)?,
        expires_at: parse_opt_dt(r.get(8)?),
        storage_key: r.get(9)?,
        original_filename: r.get(10)?,
        mime_type: r.get(11)?,
        size_bytes: r.get(12)?,
        created_at: parse_dt(&r.get::<_, String>(13)?),
        common_control_id: r.get(14)?,
        attestation: r.get(15)?,
    })
}

pub async fn list_manual_evidence(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ManualEvidenceQuery>,
) -> Result<(HeaderMap, Json<Vec<ManualEvidenceRow>>), ApiError> {
    let user = authenticate(&state, &headers)?;
    let scope = user.scope();
    let page = resolve_page(q.limit, q.offset, q.page, q.per_page, MAX_EVIDENCE_LIMIT)?;
    let order_by = manual_order_by(q.sort.as_deref(), q.order.as_deref())?;
    let conn = state.db.lock();

    let mut where_sql = String::from("org_id = ? AND entity_id = ?");
    let mut args: Vec<rusqlite::types::Value> =
        vec![scope.org_id.clone().into(), scope.entity_id.clone().into()];
    for (column, value) in [
        ("control_id", clean(&q.control_id)),
        ("common_control_id", clean(&q.common_control_id)),
    ] {
        if let Some(v) = value {
            where_sql.push_str(&format!(" AND {column} = ?"));
            args.push(v.into());
        }
    }
    if let Some(search) = clean(&q.search) {
        let (clause, clause_args) = search_clause(
            "manual_evidence_fts",
            "manual_evidence_uploads.rowid",
            &search.to_ascii_lowercase(),
            &[
                "LOWER(title)",
                "LOWER(control_id)",
                "LOWER(document_ref)",
                "LOWER(summary)",
            ],
        );
        where_sql.push_str(&clause);
        args.extend(clause_args);
    }

    let total: i64 = conn
        .query_row(
            &format!("SELECT COUNT(*) FROM manual_evidence_uploads WHERE {where_sql}"),
            rusqlite::params_from_iter(args.iter()),
            |r| r.get(0),
        )
        .map_err(|e| ApiError::internal(format!("Failed counting manual evidence: {e}")))?;

    let mut stmt = conn
        .prepare(&format!(
            "SELECT id, control_id, title, document_ref, file_type, summary, content_hash, submitted_by, expires_at, storage_key, original_filename, mime_type, size_bytes, created_at, common_control_id, attestation
             FROM manual_evidence_uploads WHERE {where_sql} ORDER BY {order_by} LIMIT ? OFFSET ?"
        ))
        .map_err(|e| ApiError::internal(format!("Failed querying manual evidence: {e}")))?;
    args.push(page.limit.into());
    args.push(page.offset.into());
    let rows = stmt
        .query_map(rusqlite::params_from_iter(args.iter()), decode_manual_row)
        .map_err(|e| ApiError::internal(format!("Failed iterating manual evidence: {e}")))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| ApiError::internal(format!("Manual evidence decode error: {e}")))?;
    Ok((page_headers(total, page), Json(rows)))
}

pub async fn create_manual_evidence(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateManualEvidenceRequest>,
) -> Result<(StatusCode, Json<ManualEvidenceRow>), ApiError> {
    let user = authenticate(&state, &headers)?;
    require_min_role(&user, Role::Editor)?;
    let scope = user.scope();

    if req.title.trim().is_empty() || req.document_ref.trim().is_empty() {
        return Err(ApiError::bad_request(
            "Fields 'title' and 'document_ref' are required",
        ));
    }
    let id = Uuid::new_v4().to_string();
    let now = now_iso();
    let mut hasher = Sha256::new();
    hasher.update(
        format!(
            "{}|{}|{}|{}",
            req.control_id, req.title, req.document_ref, req.summary
        )
        .as_bytes(),
    );
    let content_hash = hex::encode(hasher.finalize());

    let cc_clean = req
        .common_control_id
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string);
    // control_id stays populated for older readers: a common-control upload
    // stores the common control id there as well as in its own column.
    let ctrl_clean = if req.control_id.trim().is_empty() {
        cc_clean.clone().unwrap_or_default()
    } else {
        req.control_id.trim().to_string()
    };
    if ctrl_clean.is_empty() {
        return Err(ApiError::bad_request(
            "Either 'control_id' or 'common_control_id' is required",
        ));
    }
    let (attestation, expires_at) = {
        let conn = state.db.lock();
        validate_manual_evidence(
            &conn,
            &ctrl_clean,
            cc_clean.as_deref(),
            req.framework.as_deref(),
            &req.attestation,
            req.expires_at,
        )?
    };
    let exp_iso = expires_at.to_rfc3339();
    {
        let conn = state.db.lock();
        conn.execute(
            "INSERT INTO manual_evidence_uploads (id, org_id, entity_id, control_id, common_control_id, title, document_ref, file_type, summary, attestation, content_hash, submitted_by, expires_at, storage_key, original_filename, mime_type, size_bytes, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, NULL, NULL, NULL, NULL, ?14)",
            params![
                &id,
                &scope.org_id,
                &scope.entity_id,
                &ctrl_clean,
                &cc_clean,
                req.title.trim(),
                req.document_ref.trim(),
                req.file_type.trim(),
                req.summary.trim(),
                &attestation,
                &content_hash,
                &user.email,
                &exp_iso,
                &now
            ],
        )
        .map_err(|e| ApiError::internal(format!("Failed saving manual evidence: {e}")))?;

        append_audit_event(
            &conn,
            &scope.org_id,
            Some(&scope.entity_id),
            &user.email,
            "evidence.manual.create",
            &id,
            json!({"control_id": &ctrl_clean, "common_control_id": &cc_clean, "document_ref": req.document_ref, "expires_at": exp_iso}),
        ).map_err(ApiError::internal)?;
    }

    let reg = crate::sync_util::read_recovering(&state.registry).clone();
    let mut control_ids = vec![ctrl_clean.clone()];
    if let Some(cc) = &cc_clean
        && !control_ids.contains(cc)
    {
        control_ids.push(cc.clone());
    }
    let _ = evaluate_controls_for_tenant(
        &state.db,
        &scope,
        &reg,
        state.executor.as_ref(),
        state.extensions.as_ref(),
        &user.email,
        None,
        Some(&control_ids),
    )
    .await;

    let out = ManualEvidenceRow {
        id,
        control_id: ctrl_clean,
        common_control_id: cc_clean,
        title: req.title.trim().to_string(),
        document_ref: req.document_ref.trim().to_string(),
        file_type: req.file_type.trim().to_string(),
        summary: req.summary.trim().to_string(),
        attestation,
        content_hash,
        submitted_by: user.email,
        expires_at: Some(expires_at),
        storage_key: None,
        original_filename: None,
        mime_type: None,
        size_bytes: None,
        created_at: parse_dt(&now),
    };
    Ok((StatusCode::CREATED, Json(out)))
}

pub async fn upload_manual_evidence(
    State(state): State<AppState>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> Result<(StatusCode, Json<ManualEvidenceRow>), ApiError> {
    let user = authenticate(&state, &headers)?;
    require_min_role(&user, Role::Editor)?;
    let scope = user.scope();

    let mut control_id = String::new();
    let mut common_control_id = String::new();
    let mut title = String::new();
    let mut summary = String::new();
    let mut framework = String::new();
    let mut attestation = String::new();
    let mut expires_raw = String::new();
    let mut expires_at: Option<DateTime<Utc>> = None;
    let mut file_bytes: Option<Vec<u8>> = None;
    let mut original_filename = String::new();
    let mut mime_type = String::from("application/octet-stream");

    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| ApiError::new(e.status(), format!("Invalid multipart payload: {e}")))?
    {
        let name = field.name().unwrap_or("").to_string();
        if name == "file" {
            if let Some(fname) = field.file_name() {
                original_filename = sanitize_filename(fname);
            }
            if let Some(ct) = field.content_type() {
                mime_type = ct.to_string();
            }
            let data = field.bytes().await.map_err(|e| {
                ApiError::new(e.status(), format!("Failed reading uploaded file: {e}"))
            })?;
            if data.len() > state.settings.max_upload_bytes {
                return Err(ApiError::payload_too_large(format!(
                    "Uploaded file exceeds maximum allowed size of {} bytes",
                    state.settings.max_upload_bytes
                )));
            }
            file_bytes = Some(data.to_vec());
        } else {
            let txt = field.text().await.map_err(|e| {
                ApiError::new(e.status(), format!("Invalid form field '{name}': {e}"))
            })?;
            match name.as_str() {
                "control_id" => control_id = txt.trim().to_string(),
                "common_control_id" => common_control_id = txt.trim().to_string(),
                "title" => title = txt.trim().to_string(),
                "summary" => summary = txt.trim().to_string(),
                "framework" => framework = txt.trim().to_string(),
                "attestation" => attestation = txt.trim().to_string(),
                "expires_at" => expires_raw = txt.trim().to_string(),
                _ => {}
            }
        }
    }

    if !expires_raw.is_empty() {
        expires_at = Some(
            DateTime::parse_from_rfc3339(&expires_raw)
                .map(|d| d.with_timezone(&Utc))
                .map_err(|_| {
                    ApiError::bad_request("Field 'expires_at' must be an RFC 3339 date-time")
                })?,
        );
    }
    let bytes = file_bytes.ok_or_else(|| ApiError::bad_request("Missing uploaded file"))?;
    if bytes.is_empty() {
        return Err(ApiError::bad_request(
            "Uploaded file is empty: an empty document cannot pass a control",
        ));
    }
    if control_id.is_empty() {
        control_id = common_control_id.clone();
    }
    if control_id.is_empty() || title.is_empty() {
        return Err(ApiError::bad_request(
            "Fields 'control_id' (or 'common_control_id') and 'title' are required",
        ));
    }
    let common_control_id = (!common_control_id.is_empty()).then_some(common_control_id);
    if original_filename.is_empty() {
        original_filename = "evidence.pdf".to_string();
    }

    let ext = original_filename
        .rsplit('.')
        .next()
        .unwrap_or("bin")
        .to_ascii_lowercase();
    if !ALLOWED_UPLOAD_EXTENSIONS.contains(&ext.as_str()) {
        return Err(ApiError::bad_request(format!(
            "Unsupported manual evidence file extension '.{ext}'"
        )));
    }

    let (attestation, expires_at) = {
        let conn = state.db.lock();
        validate_manual_evidence(
            &conn,
            &control_id,
            common_control_id.as_deref(),
            (!framework.is_empty()).then_some(framework.as_str()),
            &attestation,
            expires_at,
        )?
    };

    if state.settings.demo_workspace {
        // The demo shares a disk with the real workspace, so uploads into it are capped in total.
        // Seeded sample documents do not count against the visitor allowance.
        let used: i64 = {
            let conn = state.db.lock();
            conn.query_row(
                "SELECT COALESCE(SUM(size_bytes), 0) FROM manual_evidence_uploads WHERE submitted_by <> 'demo-seed'",
                [],
                |r| r.get(0),
            )
            .map_err(|e| ApiError::internal(format!("Failed checking demo upload usage: {e}")))?
        };
        let used = u64::try_from(used).unwrap_or(0);
        if used + bytes.len() as u64 > DEMO_UPLOAD_QUOTA_BYTES {
            return Err(ApiError::payload_too_large(
                "The demo workspace has reached its upload limit. Reset the demo data to free it up.",
            ));
        }
    }

    let id = Uuid::new_v4().to_string();
    let storage_key = format!(
        "orgs/{}/entities/{}/manual/{}_{}",
        scope.org_id, scope.entity_id, id, original_filename
    );
    let content_hash = state
        .storage
        .put(&storage_key, &bytes)
        .map_err(ApiError::internal)?;
    let size_bytes = i64::try_from(bytes.len()).unwrap_or(0);
    let now = now_iso();
    let exp_iso = expires_at.to_rfc3339();
    let doc_ref = format!("upload://{original_filename}");

    {
        let conn = state.db.lock();
        conn.execute(
            "INSERT INTO manual_evidence_uploads (id, org_id, entity_id, control_id, common_control_id, title, document_ref, file_type, summary, attestation, content_hash, submitted_by, expires_at, storage_key, original_filename, mime_type, size_bytes, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
            params![
                &id,
                &scope.org_id,
                &scope.entity_id,
                &control_id,
                &common_control_id,
                &title,
                &doc_ref,
                &ext,
                &summary,
                &attestation,
                &content_hash,
                &user.email,
                &exp_iso,
                &storage_key,
                &original_filename,
                &mime_type,
                size_bytes,
                &now
            ],
        )
        .map_err(|e| ApiError::internal(format!("Failed storing manual evidence upload: {e}")))?;

        append_audit_event(
            &conn,
            &scope.org_id,
            Some(&scope.entity_id),
            &user.email,
            "evidence.manual.upload",
            &id,
            json!({"control_id": control_id, "common_control_id": common_control_id, "filename": original_filename, "sha256": content_hash, "expires_at": exp_iso}),
        ).map_err(ApiError::internal)?;
    }

    let reg = crate::sync_util::read_recovering(&state.registry).clone();
    let mut control_ids = vec![control_id.clone()];
    if let Some(cc) = &common_control_id
        && !control_ids.contains(cc)
    {
        control_ids.push(cc.clone());
    }
    let _ = evaluate_controls_for_tenant(
        &state.db,
        &scope,
        &reg,
        state.executor.as_ref(),
        state.extensions.as_ref(),
        &user.email,
        None,
        Some(&control_ids),
    )
    .await;

    Ok((
        StatusCode::CREATED,
        Json(ManualEvidenceRow {
            id,
            control_id,
            common_control_id,
            title,
            document_ref: doc_ref,
            file_type: ext,
            summary,
            attestation,
            content_hash,
            submitted_by: user.email,
            expires_at: Some(expires_at),
            storage_key: Some(storage_key),
            original_filename: Some(original_filename),
            mime_type: Some(mime_type),
            size_bytes: Some(size_bytes),
            created_at: parse_dt(&now),
        }),
    ))
}

pub async fn download_manual_evidence(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let user = authenticate(&state, &headers)?;
    let scope = user.scope();

    let row = {
        let conn = state.db.lock();
        conn.query_row(
            "SELECT id, control_id, title, document_ref, file_type, summary, content_hash, submitted_by, expires_at, storage_key, original_filename, mime_type, size_bytes, created_at, common_control_id, attestation
             FROM manual_evidence_uploads WHERE id = ?1 AND org_id = ?2 AND entity_id = ?3",
            params![&id, &scope.org_id, &scope.entity_id],
            decode_manual_row,
        )
        .optional()
        .map_err(|e| ApiError::internal(format!("Failed reading manual upload: {e}")))?
        .ok_or_else(|| ApiError::not_found("Manual evidence item not found"))?
    };

    let storage_key = row.storage_key.as_deref().ok_or_else(|| {
        ApiError::bad_request("This attestation record has no uploaded file blob")
    })?;
    let bytes = state
        .storage
        .get(storage_key)
        .map_err(|_| ApiError::not_found("Stored evidence blob missing on disk"))?;

    // Downloads are audited before the bytes leave, fail-closed like
    // export downloads (issue #151): the log must answer who
    // downloaded what.
    {
        let conn = state.db.lock();
        append_audit_event(
            &conn,
            &scope.org_id,
            Some(&scope.entity_id),
            &user.email,
            "evidence.manual.download",
            &id,
            json!({
                "control_id": row.control_id,
                "common_control_id": row.common_control_id,
                "filename": row.original_filename,
                "sha256": row.content_hash,
            }),
        )
        .map_err(ApiError::internal)?;
    }

    let safe_name = sanitize_filename(row.original_filename.as_deref().unwrap_or("evidence.bin"));
    let content_type = row
        .mime_type
        .unwrap_or_else(|| "application/octet-stream".to_string());

    let mut resp_headers = HeaderMap::new();
    if let Ok(ct) = HeaderValue::from_str(&content_type) {
        resp_headers.insert(header::CONTENT_TYPE, ct);
    }
    if let Ok(disp) = HeaderValue::from_str(&format!("attachment; filename=\"{safe_name}\"")) {
        resp_headers.insert(header::CONTENT_DISPOSITION, disp);
    }
    resp_headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if let Ok(chk) = HeaderValue::from_str(&row.content_hash) {
        resp_headers.insert("x-sampati-checksum-sha256", chk);
    }

    Ok((StatusCode::OK, resp_headers, bytes))
}
