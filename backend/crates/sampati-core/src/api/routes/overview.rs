use std::collections::BTreeMap;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use chrono::{Duration, NaiveDate, Utc};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::api::AppState;
use crate::api::auth::{authenticate, require_min_role};
use crate::api::error::ApiError;
use crate::api::pagination::{MAX_LIMIT, clean, like_pattern, page_headers, resolve_page};
use crate::api::routes::common_controls::{CommonControlOverview, overview_summary};
use crate::core::audit::append_audit_event;
use crate::core::first_evidence::{
    ControlEvidenceGuidance, guidance_map, load_control_definitions, tenant_evidence_state,
};
use crate::core::posture::{
    FrameworkSummary, PostureHistory, compute_frameworks_summary_filtered, load_posture_history,
    posture_score,
};
use crate::core::security::Role;
use crate::db::{AuditEventRow, ControlRow, parse_dt};

#[derive(Debug, Clone, Serialize)]
pub struct ControlOut {
    #[serde(flatten)]
    pub control: ControlRow,
    /// Which evidence is missing for this control and what provides it
    /// (issue #123). Unevaluated controls are unknown, never failing.
    pub evidence_guidance: Option<ControlEvidenceGuidance>,
    /// Current state of this control for the tenant: pass | fail |
    /// partial | unknown, or accepted_risk | false_positive when every
    /// finding carries that decision. Shown before the raw rule so the
    /// controls page answers "where do we stand" first (issue #143).
    pub status: String,
    pub findings_count: usize,
    /// Manual uploads for this control plus distinct collected
    /// evidence linked from its findings.
    pub evidence_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct OverviewOut {
    pub organization_name: String,
    pub entity_name: String,
    pub edition: String,
    pub overall_posture_score: f64,
    /// Framework chosen during setup to headline the dashboard (#128);
    /// null when none was chosen yet.
    pub focus_framework: Option<String>,
    /// Framework the headline posture is computed over: the focus
    /// framework when set and present, otherwise null (all frameworks).
    pub headline_framework: Option<String>,
    pub headline_posture_score: f64,
    pub headline_pass_count: usize,
    pub headline_total_controls: usize,
    /// Controls with a real verdict (pass/fail/partial). Zero means
    /// nothing has been evaluated yet — a neutral state, not failure.
    pub headline_evaluated_controls: usize,
    /// "not_evaluated" until at least one headline control has a real
    /// verdict, then "evaluated".
    pub headline_state: String,
    /// Any collected or manual evidence exists for this workspace.
    pub has_evidence: bool,
    pub total_controls: usize,
    pub total_findings: usize,
    pub status_counts: BTreeMap<String, usize>,
    pub severity_counts: BTreeMap<String, usize>,
    pub plugin_counts: BTreeMap<String, usize>,
    pub frameworks: Vec<FrameworkSummary>,
    /// Headline posture over common controls, kept separate from the
    /// per-framework posture above.
    pub common_control_posture: CommonControlOverview,
    pub recent_audit_events: Vec<AuditEventRow>,
    /// Things the admin should do next, soonest first: manual evidence
    /// expiring within 30 days (warned before it lapses) or already
    /// expired (control back to unknown until renewed).
    pub next_actions: Vec<NextAction>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NextAction {
    pub kind: String,
    pub title: String,
    pub detail: String,
    pub control_id: String,
    pub expires_at: Option<String>,
    pub days_until_expiry: Option<i64>,
}

/// Manual-evidence expiry reminders for the next-actions view. Only the
/// newest upload per control counts: a renewed document silences the
/// reminder for the one it replaced.
fn manual_expiry_next_actions(
    conn: &rusqlite::Connection,
    org_id: &str,
    entity_id: &str,
) -> Result<Vec<NextAction>, ApiError> {
    let now = Utc::now();
    let mut stmt = conn
        .prepare(
            "SELECT control_id, title, expires_at, attestation FROM manual_evidence_uploads
             WHERE org_id = ?1 AND entity_id = ?2 ORDER BY created_at DESC",
        )
        .map_err(|e| ApiError::internal(format!("Failed querying manual evidence expiry: {e}")))?;
    let rows: Vec<(String, String, Option<String>, String)> = stmt
        .query_map(params![org_id, entity_id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })
        .map_err(|e| ApiError::internal(format!("Failed reading manual evidence expiry: {e}")))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| ApiError::internal(format!("Failed decoding manual evidence expiry: {e}")))?;
    drop(stmt);
    let mut seen = std::collections::HashSet::new();
    let mut actions = Vec::new();
    for (control_id, title, expires_at, attestation) in rows {
        if !seen.insert(control_id.clone()) {
            continue;
        }
        let expires = expires_at
            .as_deref()
            .and_then(|v| chrono::DateTime::parse_from_rfc3339(v).ok())
            .map(|d| d.with_timezone(&Utc));
        match expires {
            None => actions.push(NextAction {
                kind: "manual_evidence_missing_expiry".to_string(),
                title: format!("Re-submit manual evidence for {control_id}"),
                detail: format!(
                    "'{title}' has no expiry date{} and cannot pass the control. Upload it again with an attestation and expiry date.",
                    if attestation.trim().is_empty() {
                        " or attestation"
                    } else {
                        ""
                    }
                ),
                control_id,
                expires_at: None,
                days_until_expiry: None,
            }),
            Some(exp) if exp <= now => actions.push(NextAction {
                kind: "manual_evidence_expired".to_string(),
                title: format!("Renew expired manual evidence for {control_id}"),
                detail: format!(
                    "'{title}' expired on {}. The control is unknown until fresh evidence is attested.",
                    exp.format("%Y-%m-%d")
                ),
                control_id,
                expires_at: Some(exp.to_rfc3339()),
                days_until_expiry: Some((exp - now).num_days()),
            }),
            Some(exp) if exp <= now + Duration::days(30) => actions.push(NextAction {
                kind: "manual_evidence_expiring".to_string(),
                title: format!("Manual evidence for {control_id} expires soon"),
                detail: format!(
                    "'{title}' expires on {} ({} day(s) left). Renew it before then or the control returns to unknown.",
                    exp.format("%Y-%m-%d"),
                    (exp - now).num_days()
                ),
                control_id,
                expires_at: Some(exp.to_rfc3339()),
                days_until_expiry: Some((exp - now).num_days()),
            }),
            _ => {}
        }
    }
    actions.sort_by_key(|a| a.days_until_expiry.unwrap_or(i64::MIN));
    Ok(actions)
}

#[derive(Debug, Deserialize)]
pub struct ControlsQuery {
    pub framework: Option<String>,
    pub control_id: Option<String>,
    pub severity: Option<String>,
    pub category: Option<String>,
    /// Evidence requirement (one entry of a control's `requires` list).
    /// An empty value selects controls declaring no requirement.
    pub requirement: Option<String>,
    /// Search control id, title, description, category, framework and
    /// evidence requirement across the whole catalogue.
    pub search: Option<String>,
    pub limit: Option<i64>,
    pub per_page: Option<i64>,
    pub offset: Option<i64>,
    pub page: Option<i64>,
    /// framework (default) | control_id | title | severity | category
    pub sort: Option<String>,
    pub order: Option<String>,
}

fn controls_order_by(sort: Option<&str>, order: Option<&str>) -> Result<String, ApiError> {
    let sort = sort
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or("framework");
    let desc = match order.map(str::trim).filter(|v| !v.is_empty()) {
        None | Some("asc") => false,
        Some("desc") => true,
        Some(other) => {
            return Err(ApiError::bad_request(format!(
                "order must be 'asc' or 'desc', got '{other}'"
            )));
        }
    };
    let dir = if desc { "DESC" } else { "ASC" };
    let primary = match sort {
        "framework" => format!("framework {dir}, control_id {dir}"),
        "control_id" => format!("control_id {dir}"),
        "title" => format!("title {dir}"),
        "severity" => format!(
            "CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END {dir}"
        ),
        "category" => format!("category {dir}"),
        other => {
            return Err(ApiError::bad_request(format!(
                "sort must be one of framework, control_id, title, severity, category; got '{other}'"
            )));
        }
    };
    Ok(format!("{primary}, framework ASC, control_id ASC, id ASC"))
}

/// SQL filter shared by the controls list and its summary so the page,
/// the total and the summary always describe the same dataset.
fn controls_filter(
    q: &ControlsQuery,
    assigned: Option<&[String]>,
) -> (String, Vec<rusqlite::types::Value>) {
    let mut where_sql = String::from("1 = 1");
    let mut args: Vec<rusqlite::types::Value> = Vec::new();
    for (column, value) in [
        ("framework", clean(&q.framework)),
        ("control_id", clean(&q.control_id)),
        ("severity", clean(&q.severity)),
        ("category", clean(&q.category)),
    ] {
        if let Some(v) = value {
            where_sql.push_str(&format!(" AND {column} = ?"));
            args.push(v.into());
        }
    }
    if let Some(allowed) = assigned {
        if allowed.is_empty() {
            where_sql.push_str(" AND 1 = 0");
        } else {
            let marks = vec!["?"; allowed.len()].join(", ");
            where_sql.push_str(&format!(" AND framework IN ({marks})"));
            args.extend(allowed.iter().cloned().map(rusqlite::types::Value::from));
        }
    }
    if let Some(requirement) = q.requirement.as_deref().map(str::trim) {
        if requirement.is_empty() {
            where_sql.push_str(
                " AND NOT EXISTS (SELECT 1 FROM json_each(controls.requires) \
                  WHERE TRIM(json_each.value) <> '')",
            );
        } else {
            where_sql.push_str(
                " AND EXISTS (SELECT 1 FROM json_each(controls.requires) \
                  WHERE TRIM(json_each.value) = ?)",
            );
            args.push(requirement.to_string().into());
        }
    }
    if let Some(search) = clean(&q.search) {
        // Every term must match somewhere, mirroring the old client search.
        for term in search.split_whitespace() {
            let normalized = term.replace(['_', '-'], " ").to_ascii_lowercase();
            let pattern = like_pattern(&normalized);
            where_sql.push_str(
                " AND (LOWER(REPLACE(REPLACE(control_id, '_', ' '), '-', ' ')) LIKE ? ESCAPE '\\' \
                  OR LOWER(REPLACE(REPLACE(title, '_', ' '), '-', ' ')) LIKE ? ESCAPE '\\' \
                  OR LOWER(REPLACE(REPLACE(description, '_', ' '), '-', ' ')) LIKE ? ESCAPE '\\' \
                  OR LOWER(REPLACE(REPLACE(category, '_', ' '), '-', ' ')) LIKE ? ESCAPE '\\' \
                  OR LOWER(REPLACE(REPLACE(framework, '_', ' '), '-', ' ')) LIKE ? ESCAPE '\\' \
                  OR LOWER(REPLACE(REPLACE(requires, '_', ' '), '-', ' ')) LIKE ? ESCAPE '\\' \
                  OR LOWER(REPLACE(REPLACE(citations, '_', ' '), '-', ' ')) LIKE ? ESCAPE '\\')",
            );
            for _ in 0..7 {
                args.push(pattern.clone().into());
            }
        }
    }
    (where_sql, args)
}

pub async fn overview(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<OverviewOut>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let conn = state.db.lock();

    let org_name: String = conn
        .query_row(
            "SELECT name FROM organizations WHERE id = ?1",
            params![&user.org_id],
            |r| r.get(0),
        )
        .unwrap_or_else(|_| state.settings.default_org_name.clone());
    let entity_name: String = conn
        .query_row(
            "SELECT name FROM entities WHERE id = ?1",
            params![&user.entity_id],
            |r| r.get(0),
        )
        .unwrap_or_else(|_| state.settings.default_entity_name.clone());

    let assigned = state
        .extensions
        .entity_framework_filter(&conn, &user.entity_id);
    let (frameworks, total_controls, total_pass_controls) = compute_frameworks_summary_filtered(
        &conn,
        &user.org_id,
        &user.entity_id,
        assigned.as_deref(),
    )
    .map_err(ApiError::internal)?;

    let mut status_counts = BTreeMap::from([
        ("pass".to_string(), 0usize),
        ("fail".to_string(), 0usize),
        ("partial".to_string(), 0usize),
        ("unknown".to_string(), 0usize),
    ]);
    let mut severity_counts = BTreeMap::from([
        ("critical".to_string(), 0usize),
        ("high".to_string(), 0usize),
        ("medium".to_string(), 0usize),
        ("low".to_string(), 0usize),
    ]);

    let mut f_stmt = conn
        .prepare(
            "SELECT status, severity, framework FROM findings WHERE org_id = ?1 AND entity_id = ?2",
        )
        .map_err(|e| ApiError::internal(format!("Failed reading overview findings: {e}")))?;
    let f_rows: Vec<(String, String, String)> = f_stmt
        .query_map(params![&user.org_id, &user.entity_id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .map_err(|e| ApiError::internal(format!("Failed mapping overview findings: {e}")))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| ApiError::internal(format!("Failed collecting overview findings: {e}")))?;
    drop(f_stmt);

    let f_rows: Vec<(String, String)> = f_rows
        .into_iter()
        .filter(|(_, _, fw)| {
            assigned
                .as_ref()
                .is_none_or(|allowed| allowed.iter().any(|a| a == fw))
        })
        .map(|(st, sev, _)| (st, sev))
        .collect();
    let total_findings = f_rows.len();
    for (st, sev) in f_rows {
        // Severity counts are honest (#128): only real fail/partial
        // findings count. Unknown (unevaluated) and pass findings must
        // not inflate critical/high numbers on a fresh dashboard.
        if st == "fail" || st == "partial" {
            *severity_counts.entry(sev).or_insert(0) += 1;
        }
        *status_counts.entry(st).or_insert(0) += 1;
    }

    let overall_posture_score = posture_score(total_pass_controls, total_controls);

    let mut plugin_counts = BTreeMap::from([
        ("total".to_string(), 0usize),
        ("healthy".to_string(), 0usize),
        ("partial".to_string(), 0usize),
        ("error".to_string(), 0usize),
        ("configured".to_string(), 0usize),
        ("installed".to_string(), 0usize),
        ("installed_platform".to_string(), 0usize),
        ("installed_compliance".to_string(), 0usize),
        // Enabled instances that are configured and not in error: a
        // platform actually connected, not merely installed (#128).
        ("connected_platform".to_string(), 0usize),
    ]);
    let mut p_stmt = conn
        .prepare(
            "SELECT status, enabled FROM plugin_instances WHERE org_id = ?1 AND entity_id = ?2",
        )
        .map_err(|e| ApiError::internal(format!("Failed querying plugin counts: {e}")))?;
    let p_rows: Vec<(String, i64)> = p_stmt
        .query_map(params![&user.org_id, &user.entity_id], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .map_err(|e| ApiError::internal(format!("Failed mapping plugin counts: {e}")))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| ApiError::internal(format!("Failed collecting plugin counts: {e}")))?;
    drop(p_stmt);

    // Installed counts are reported for the marketplace/setup copy, but
    // they do NOT complete the connect step (#128): only a connected,
    // configured instance (connected_platform above) does.
    let mut i_stmt = conn
        .prepare("SELECT plugin_type, COUNT(*) FROM installed_plugins WHERE enabled = 1 GROUP BY plugin_type")
        .map_err(|e| ApiError::internal(format!("Failed querying installed plugin counts: {e}")))?;
    let i_rows: Vec<(String, i64)> = i_stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .map_err(|e| ApiError::internal(format!("Failed mapping installed plugin counts: {e}")))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| {
            ApiError::internal(format!("Failed collecting installed plugin counts: {e}"))
        })?;
    drop(i_stmt);
    for (plugin_type, count) in i_rows {
        *plugin_counts.get_mut("installed").unwrap() += count as usize;
        let key = match plugin_type.as_str() {
            "platform" => "installed_platform",
            "compliance" => "installed_compliance",
            _ => continue,
        };
        *plugin_counts.get_mut(key).unwrap() += count as usize;
    }

    *plugin_counts.get_mut("total").unwrap() = p_rows.len();
    for (st, enabled) in p_rows {
        if enabled != 0 && matches!(st.as_str(), "configured" | "healthy" | "partial") {
            *plugin_counts.get_mut("connected_platform").unwrap() += 1;
        }
        *plugin_counts.entry(st).or_insert(0) += 1;
    }

    let mut a_stmt = conn
        .prepare(
            "SELECT id, org_id, entity_id, actor, action, target, metadata_json, at
             FROM audit_events
             WHERE org_id = ?1 AND (entity_id = ?2 OR entity_id IS NULL)
             ORDER BY at DESC LIMIT 12",
        )
        .map_err(|e| ApiError::internal(format!("Failed querying audit events: {e}")))?;
    let recent_audit_events = a_stmt
        .query_map(params![&user.org_id, &user.entity_id], |r| {
            let meta_str: String = r.get(6)?;
            Ok(AuditEventRow {
                id: r.get(0)?,
                org_id: r.get(1)?,
                entity_id: r.get(2)?,
                actor: r.get(3)?,
                action: r.get(4)?,
                target: r.get(5)?,
                metadata_json: serde_json::from_str::<Value>(&meta_str)
                    .unwrap_or_else(|_| json!({})),
                at: parse_dt(&r.get::<_, String>(7)?),
            })
        })
        .map_err(|e| ApiError::internal(format!("Failed iterating audit events: {e}")))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| ApiError::internal(format!("Failed collecting audit events: {e}")))?;

    // Focus framework (#128): headline posture is computed over the
    // chosen framework when one is set and present; other packs stay
    // visible below and can be enabled any time.
    let focus_framework: Option<String> = conn
        .query_row(
            "SELECT focus_framework FROM entities WHERE id = ?1",
            params![&user.entity_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| ApiError::internal(format!("Failed reading focus framework: {e}")))?
        .flatten()
        .map(|v: String| v.trim().to_string())
        .filter(|v| !v.is_empty());
    let headline = focus_framework.as_ref().and_then(|fw| {
        frameworks
            .iter()
            .find(|f| &f.framework == fw && f.applicable)
    });
    let (
        headline_framework,
        headline_posture_score,
        headline_pass_count,
        headline_total_controls,
        headline_evaluated_controls,
    ) = match headline {
        Some(fw) => (
            Some(fw.framework.clone()),
            fw.posture_score,
            fw.pass_count,
            fw.control_count,
            fw.pass_count + fw.fail_count + fw.partial_count,
        ),
        None => (
            None,
            overall_posture_score,
            total_pass_controls,
            total_controls,
            frameworks
                .iter()
                .filter(|f| f.applicable)
                .map(|f| f.pass_count + f.fail_count + f.partial_count)
                .sum(),
        ),
    };
    let headline_state = if headline_evaluated_controls == 0 {
        "not_evaluated".to_string()
    } else {
        "evaluated".to_string()
    };
    let has_evidence: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM evidence WHERE org_id = ?1 AND entity_id = ?2)
                    OR EXISTS(SELECT 1 FROM manual_evidence_uploads WHERE org_id = ?1 AND entity_id = ?2)",
            params![&user.org_id, &user.entity_id],
            |r| r.get::<_, i64>(0),
        )
        .map(|v| v != 0)
        .unwrap_or(false);

    let common_control_posture =
        overview_summary(&conn, &user.scope(), assigned.as_deref()).map_err(ApiError::internal)?;
    let next_actions = manual_expiry_next_actions(&conn, &user.org_id, &user.entity_id)?;

    Ok(Json(OverviewOut {
        organization_name: org_name,
        entity_name,
        edition: state.extensions.edition().to_string(),
        overall_posture_score,
        focus_framework,
        headline_framework,
        headline_posture_score,
        headline_pass_count,
        headline_total_controls,
        headline_evaluated_controls,
        headline_state,
        has_evidence,
        total_controls,
        total_findings,
        status_counts,
        severity_counts,
        plugin_counts,
        frameworks,
        common_control_posture,
        recent_audit_events,
        next_actions,
    }))
}

#[derive(Debug, Deserialize)]
pub struct FocusFrameworkRequest {
    /// Framework name to headline, or null/empty to clear the focus.
    pub framework: Option<String>,
}

/// PUT /v1/overview/focus-framework — choose (or clear) the framework
/// whose posture headlines the dashboard (#128). Admin-only workspace
/// setting; the framework must exist in the synced catalogue and, for
/// assigned-framework workspaces, be one of the assigned frameworks.
pub async fn set_focus_framework(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<FocusFrameworkRequest>,
) -> Result<Json<Value>, ApiError> {
    let user = authenticate(&state, &headers)?;
    require_min_role(&user, Role::Admin)?;
    let framework = req
        .framework
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    let conn = state.db.lock();
    if let Some(fw) = &framework {
        let exists: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM controls WHERE framework = ?1)",
                params![fw],
                |r| r.get::<_, i64>(0),
            )
            .map(|v| v != 0)
            .map_err(|e| ApiError::internal(format!("Failed checking framework: {e}")))?;
        if !exists {
            return Err(ApiError::bad_request(format!(
                "Unknown framework '{fw}': choose one of the installed compliance packs"
            )));
        }
        if let Some(allowed) = state
            .extensions
            .entity_framework_filter(&conn, &user.entity_id)
            && !allowed.iter().any(|a| a == fw)
        {
            return Err(ApiError::bad_request(format!(
                "Framework '{fw}' is not assigned to this workspace"
            )));
        }
    }
    conn.execute(
        "UPDATE entities SET focus_framework = ?1, updated_at = ?2 WHERE id = ?3 AND org_id = ?4",
        params![
            framework.as_deref(),
            crate::db::now_iso(),
            &user.entity_id,
            &user.org_id
        ],
    )
    .map_err(|e| ApiError::internal(format!("Failed saving focus framework: {e}")))?;
    append_audit_event(
        &conn,
        &user.org_id,
        Some(&user.entity_id),
        &user.email,
        "overview.focus_framework",
        framework.as_deref().unwrap_or(""),
        json!({ "framework": framework }),
    )
    .map_err(ApiError::internal)?;
    Ok(Json(json!({ "focus_framework": framework })))
}

pub async fn list_frameworks(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<FrameworkSummary>>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let conn = state.db.lock();
    let assigned = state
        .extensions
        .entity_framework_filter(&conn, &user.entity_id);
    let (frameworks, _, _) = compute_frameworks_summary_filtered(
        &conn,
        &user.org_id,
        &user.entity_id,
        assigned.as_deref(),
    )
    .map_err(ApiError::internal)?;
    Ok(Json(frameworks))
}

/// Default window when the caller gives no dates.
const DEFAULT_HISTORY_DAYS: i64 = 30;
/// Widest window served in one request.
const MAX_HISTORY_DAYS: i64 = 366;

#[derive(Debug, Deserialize)]
pub struct PostureHistoryQuery {
    pub from: Option<String>,
    pub to: Option<String>,
    pub framework: Option<String>,
}

fn parse_history_date(label: &str, raw: Option<&str>) -> Result<Option<NaiveDate>, ApiError> {
    match raw.map(str::trim).filter(|v| !v.is_empty()) {
        None => Ok(None),
        Some(v) => NaiveDate::parse_from_str(v, "%Y-%m-%d")
            .map(Some)
            .map_err(|_| ApiError::bad_request(format!("'{label}' must be a date as YYYY-MM-DD"))),
    }
}

pub async fn posture_history(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<PostureHistoryQuery>,
) -> Result<Json<PostureHistory>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let to = parse_history_date("to", q.to.as_deref())?.unwrap_or_else(|| Utc::now().date_naive());
    let from = parse_history_date("from", q.from.as_deref())?
        .unwrap_or_else(|| to - Duration::days(DEFAULT_HISTORY_DAYS - 1));
    if from > to {
        return Err(ApiError::bad_request("'from' must not be after 'to'"));
    }
    if (to - from).num_days() >= MAX_HISTORY_DAYS {
        return Err(ApiError::bad_request(format!(
            "Date range must not exceed {MAX_HISTORY_DAYS} days"
        )));
    }
    let conn = state.db.lock();
    let history = load_posture_history(&conn, &user.scope(), from, to, q.framework.as_deref())
        .map_err(ApiError::internal)?;
    Ok(Json(history))
}

fn decode_control_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ControlRow> {
    let req_str: String = r.get(9)?;
    let rule_str: String = r.get(11)?;
    let manual_str: Option<String> = r.get(12)?;
    let cite_str: String = r.get(13)?;
    Ok(ControlRow {
        id: r.get(0)?,
        plugin_id: r.get(1)?,
        control_id: r.get(2)?,
        framework: r.get(3)?,
        framework_version: r.get(4)?,
        title: r.get(5)?,
        description: r.get(6)?,
        category: r.get(7)?,
        severity: r.get(8)?,
        requires: serde_json::from_str(&req_str).unwrap_or_default(),
        max_evidence_age_hours: u32::try_from(r.get::<_, i64>(10)?.max(1)).unwrap_or(168),
        rule: serde_json::from_str(&rule_str).unwrap_or_else(|_| json!({})),
        manual_evidence: manual_str.and_then(|s| serde_json::from_str(&s).ok()),
        citations: serde_json::from_str(&cite_str).unwrap_or_default(),
        remediation: r.get(14)?,
        owner_role_hint: r.get(15)?,
    })
}

#[derive(Clone)]
struct ControlWorkflowState {
    status: String,
    findings_count: usize,
    evidence_count: usize,
}

impl Default for ControlWorkflowState {
    fn default() -> Self {
        Self {
            status: "unknown".to_string(),
            findings_count: 0,
            evidence_count: 0,
        }
    }
}

/// Per-control workflow state for one page of controls: merged finding
/// status (accepted-risk / false-positive decisions honoured), finding
/// count and linked evidence count. Scoped to the page's controls so
/// the catalogue size does not change the cost of one page.
fn control_workflow_state(
    conn: &rusqlite::Connection,
    org_id: &str,
    entity_id: &str,
    controls: &[ControlRow],
) -> std::collections::HashMap<(String, String), ControlWorkflowState> {
    let mut out: std::collections::HashMap<(String, String), ControlWorkflowState> =
        std::collections::HashMap::new();
    if controls.is_empty() {
        return out;
    }
    let rank = |status: &str| match status {
        "fail" => 4,
        "partial" => 3,
        "unknown" => 2,
        "pass" => 1,
        _ => 0,
    };
    let mut decided: std::collections::HashMap<(String, String), String> =
        std::collections::HashMap::new();
    let mut evidence_ids: std::collections::HashMap<
        (String, String),
        std::collections::HashSet<String>,
    > = std::collections::HashMap::new();
    for control in controls {
        let key = (control.framework.clone(), control.control_id.clone());
        let mut stmt = match conn.prepare(
            "SELECT status, remediation_status, evidence_ids FROM findings
             WHERE org_id = ?1 AND entity_id = ?2 AND framework = ?3 AND control_id = ?4",
        ) {
            Ok(stmt) => stmt,
            Err(_) => continue,
        };
        let rows: Vec<(String, String, String)> = match stmt.query_map(
            params![org_id, entity_id, &control.framework, &control.control_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        ) {
            Ok(mapped) => mapped.filter_map(Result::ok).collect(),
            Err(_) => Vec::new(),
        };
        drop(stmt);
        let entry = out.entry(key.clone()).or_default();
        entry.findings_count = rows.len();
        let mut worst: Option<&str> = None;
        for (status, remediation_status, ev_json) in &rows {
            if let Ok(ids) = serde_json::from_str::<Vec<String>>(ev_json) {
                for id in ids {
                    if !id.starts_with("manual:") {
                        evidence_ids.entry(key.clone()).or_default().insert(id);
                    }
                }
            }
            if matches!(
                remediation_status.as_str(),
                "accepted_risk" | "false_positive"
            ) {
                // Accepted risk outranks false positive as the label
                // when a control carries both decisions.
                let current = decided
                    .entry(key.clone())
                    .or_insert_with(|| remediation_status.clone());
                if remediation_status == "accepted_risk" {
                    *current = remediation_status.clone();
                }
                continue;
            }
            if worst.is_none_or(|w| rank(status) > rank(w)) {
                worst = Some(match status.as_str() {
                    "fail" => "fail",
                    "partial" => "partial",
                    "pass" => "pass",
                    _ => "unknown",
                });
            }
        }
        entry.status = match worst {
            Some(status) => status.to_string(),
            None => decided
                .get(&key)
                .cloned()
                .unwrap_or_else(|| "unknown".to_string()),
        };
        entry.evidence_count = evidence_ids.get(&key).map_or(0, |ids| ids.len());
    }
    // Manual uploads are keyed by control_id (the table predates
    // framework scoping), matching how evaluation links them.
    let control_ids: Vec<&str> = controls.iter().map(|c| c.control_id.as_str()).collect();
    let marks = vec!["?"; control_ids.len()].join(", ");
    let mut args: Vec<rusqlite::types::Value> =
        vec![org_id.to_string().into(), entity_id.to_string().into()];
    args.extend(
        control_ids
            .iter()
            .map(|id| rusqlite::types::Value::from(id.to_string())),
    );
    if let Ok(mut stmt) = conn.prepare(&format!(
        "SELECT control_id, COUNT(*) FROM manual_evidence_uploads
         WHERE org_id = ? AND entity_id = ? AND control_id IN ({marks})
         GROUP BY control_id"
    )) && let Ok(mapped) = stmt.query_map(rusqlite::params_from_iter(args.iter()), |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
    }) {
        let manual_counts: std::collections::HashMap<String, usize> = mapped
            .filter_map(Result::ok)
            .map(|(id, count)| (id, count.max(0) as usize))
            .collect();
        for control in controls {
            if let Some(count) = manual_counts.get(&control.control_id)
                && let Some(entry) =
                    out.get_mut(&(control.framework.clone(), control.control_id.clone()))
            {
                entry.evidence_count += count;
            }
        }
    }
    out
}

pub async fn list_controls(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ControlsQuery>,
) -> Result<(HeaderMap, Json<Vec<ControlOut>>), ApiError> {
    let user = authenticate(&state, &headers)?;
    let page = resolve_page(q.limit, q.offset, q.page, q.per_page, MAX_LIMIT)?;
    let order_by = controls_order_by(q.sort.as_deref(), q.order.as_deref())?;
    let conn = state.db.lock();
    let assigned = state
        .extensions
        .entity_framework_filter(&conn, &user.entity_id);
    let (where_sql, mut args) = controls_filter(&q, assigned.as_deref());

    let total: i64 = conn
        .query_row(
            &format!("SELECT COUNT(*) FROM controls WHERE {where_sql}"),
            rusqlite::params_from_iter(args.iter()),
            |r| r.get(0),
        )
        .map_err(|e| ApiError::internal(format!("Failed counting controls: {e}")))?;

    let mut stmt = conn
        .prepare(&format!(
            "SELECT id, plugin_id, control_id, framework, framework_version, title, description, category, severity, requires, max_evidence_age_hours, rule, manual_evidence, citations, remediation, owner_role_hint
             FROM controls WHERE {where_sql} ORDER BY {order_by} LIMIT ? OFFSET ?"
        ))
        .map_err(|e| ApiError::internal(format!("Failed preparing controls query: {e}")))?;
    args.push(page.limit.into());
    args.push(page.offset.into());
    let rows = stmt
        .query_map(rusqlite::params_from_iter(args.iter()), decode_control_row)
        .map_err(|e| ApiError::internal(format!("Failed querying controls: {e}")))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| ApiError::internal(format!("Control decode error: {e}")))?;
    // Evidence guidance (#123) is attached to the returned page only;
    // the payload stays one page even though guidance is derived from
    // the tenant's evidence state.
    let definitions = load_control_definitions(&conn, None).unwrap_or_default();
    let (present, manual, _) =
        tenant_evidence_state(&conn, &user.org_id, &user.entity_id).unwrap_or_default();
    let guidance = guidance_map(&definitions, &present, &manual);
    let workflow = control_workflow_state(&conn, &user.org_id, &user.entity_id, &rows);
    let rows = rows
        .into_iter()
        .map(|c| {
            let state = workflow
                .get(&(c.framework.clone(), c.control_id.clone()))
                .cloned()
                .unwrap_or_default();
            ControlOut {
                evidence_guidance: guidance.get(&c.control_id).cloned(),
                status: state.status,
                findings_count: state.findings_count,
                evidence_count: state.evidence_count,
                control: c,
            }
        })
        .collect();
    Ok((page_headers(total, page), Json(rows)))
}

#[derive(Debug, Serialize)]
pub struct FrameworkCountOut {
    pub framework: String,
    pub count: usize,
}

#[derive(Debug, Serialize)]
pub struct RequirementCoverageOut {
    pub requirement: String,
    pub control_count: usize,
    pub frameworks: Vec<FrameworkCountOut>,
}

#[derive(Debug, Serialize)]
pub struct ControlsSummaryOut {
    /// Controls matching the filters.
    pub total: usize,
    pub frameworks: Vec<FrameworkCountOut>,
    /// Evidence-requirement groups among the matching controls, largest
    /// cross-framework groups first. A control with several requirements
    /// appears in each of its groups.
    pub requirements: Vec<RequirementCoverageOut>,
    /// Requirement coverage over every visible control (filters ignored),
    /// so a control still shows the other frameworks sharing its evidence
    /// while a framework filter is on.
    pub requirement_coverage: Vec<RequirementCoverageOut>,
    pub distinct_frameworks: usize,
    pub distinct_requirements: usize,
    /// Requirements at least two frameworks map to (over all visible controls).
    pub shared_requirements: usize,
    /// Matching controls sitting under a shared requirement, counted once.
    pub controls_on_shared_requirements: usize,
}

fn requirement_coverage(rows: &[(String, String, Vec<String>)]) -> Vec<RequirementCoverageOut> {
    // requirement -> framework -> set of control ids
    let mut by_req: BTreeMap<String, BTreeMap<String, std::collections::BTreeSet<String>>> =
        BTreeMap::new();
    for (id, framework, requires) in rows {
        let mut reqs: Vec<String> = requires
            .iter()
            .map(|r| r.trim().to_string())
            .filter(|r| !r.is_empty())
            .collect();
        reqs.sort();
        reqs.dedup();
        if reqs.is_empty() {
            reqs.push(String::new());
        }
        for req in reqs {
            by_req
                .entry(req)
                .or_default()
                .entry(framework.clone())
                .or_default()
                .insert(id.clone());
        }
    }
    let mut out: Vec<RequirementCoverageOut> = by_req
        .into_iter()
        .map(|(requirement, frameworks)| {
            let mut counts: Vec<FrameworkCountOut> = frameworks
                .into_iter()
                .map(|(framework, ids)| FrameworkCountOut {
                    framework,
                    count: ids.len(),
                })
                .collect();
            counts.sort_by(|a, b| b.count.cmp(&a.count).then(a.framework.cmp(&b.framework)));
            RequirementCoverageOut {
                control_count: counts.iter().map(|c| c.count).sum(),
                requirement,
                frameworks: counts,
            }
        })
        .collect();
    out.sort_by(|a, b| {
        (a.requirement.is_empty())
            .cmp(&b.requirement.is_empty())
            .then(b.frameworks.len().cmp(&a.frameworks.len()))
            .then(b.control_count.cmp(&a.control_count))
            .then(a.requirement.cmp(&b.requirement))
    });
    out
}

fn load_control_index(
    conn: &rusqlite::Connection,
    where_sql: &str,
    args: &[rusqlite::types::Value],
) -> Result<Vec<(String, String, Vec<String>)>, ApiError> {
    let mut stmt = conn
        .prepare(&format!(
            "SELECT id, framework, requires FROM controls WHERE {where_sql}"
        ))
        .map_err(|e| ApiError::internal(format!("Failed preparing controls summary: {e}")))?;
    let rows = stmt
        .query_map(rusqlite::params_from_iter(args.iter()), |r| {
            let requires: String = r.get(2)?;
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                serde_json::from_str::<Vec<String>>(&requires).unwrap_or_default(),
            ))
        })
        .map_err(|e| ApiError::internal(format!("Failed querying controls summary: {e}")))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| ApiError::internal(format!("Controls summary decode error: {e}")))?;
    Ok(rows)
}

/// Aggregates for the controls page, computed server-side over the whole
/// catalogue so the page itself only ever loads one page of controls.
pub async fn controls_summary(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ControlsQuery>,
) -> Result<Json<ControlsSummaryOut>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let conn = state.db.lock();
    let assigned = state
        .extensions
        .entity_framework_filter(&conn, &user.entity_id);
    let (where_sql, args) = controls_filter(&q, assigned.as_deref());
    let matching = load_control_index(&conn, &where_sql, &args)?;
    let universe_query = ControlsQuery {
        framework: None,
        control_id: None,
        severity: None,
        category: None,
        requirement: None,
        search: None,
        limit: None,
        per_page: None,
        offset: None,
        page: None,
        sort: None,
        order: None,
    };
    let (universe_where, universe_args) = controls_filter(&universe_query, assigned.as_deref());
    let universe = load_control_index(&conn, &universe_where, &universe_args)?;

    let requirements = requirement_coverage(&matching);
    let requirement_coverage_all = requirement_coverage(&universe);
    let shared: std::collections::BTreeSet<&str> = requirement_coverage_all
        .iter()
        .filter(|g| !g.requirement.is_empty() && g.frameworks.len() > 1)
        .map(|g| g.requirement.as_str())
        .collect();
    let controls_on_shared = matching
        .iter()
        .filter(|(_, _, requires)| requires.iter().any(|r| shared.contains(r.trim())))
        .count();
    let mut framework_counts: BTreeMap<String, usize> = BTreeMap::new();
    for (_, framework, _) in &matching {
        *framework_counts.entry(framework.clone()).or_insert(0) += 1;
    }
    let frameworks: Vec<FrameworkCountOut> = framework_counts
        .into_iter()
        .map(|(framework, count)| FrameworkCountOut { framework, count })
        .collect();
    Ok(Json(ControlsSummaryOut {
        total: matching.len(),
        distinct_frameworks: frameworks.len(),
        distinct_requirements: requirements
            .iter()
            .filter(|g| !g.requirement.is_empty())
            .count(),
        shared_requirements: requirements
            .iter()
            .filter(|g| shared.contains(g.requirement.as_str()))
            .count(),
        controls_on_shared_requirements: controls_on_shared,
        frameworks,
        requirements,
        requirement_coverage: requirement_coverage_all,
    }))
}

pub async fn get_control(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(control_id): Path<String>,
) -> Result<Json<ControlRow>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let conn = state.db.lock();
    let assigned = state
        .extensions
        .entity_framework_filter(&conn, &user.entity_id);
    let row = conn
        .query_row(
            "SELECT id, plugin_id, control_id, framework, framework_version, title, description, category, severity, requires, max_evidence_age_hours, rule, manual_evidence, citations, remediation, owner_role_hint
             FROM controls WHERE control_id = ?1 LIMIT 1",
            params![&control_id],
            decode_control_row,
        )
        .optional()
        .map_err(|e| ApiError::internal(format!("Failed reading control: {e}")))?
        .ok_or_else(|| ApiError::not_found(format!("Control '{control_id}' not found")))?;
    if let Some(allowed) = &assigned
        && !allowed.iter().any(|a| a == &row.framework)
    {
        return Err(ApiError::not_found(format!(
            "Control '{control_id}' not found"
        )));
    }
    Ok(Json(row))
}
