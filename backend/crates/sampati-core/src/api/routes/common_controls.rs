// SPDX-License-Identifier: AGPL-3.0-or-later
//! Common-control API: the user's task list is common controls, framework
//! requirements are the drill-down. Every response carries mapping
//! confidence and review status so draft mappings are labelled as draft.

use std::collections::{BTreeMap, HashMap, HashSet};

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use rusqlite::params;
use serde::{Deserialize, Serialize};

use crate::api::AppState;
use crate::api::auth::{authenticate, require_min_role};
use crate::api::error::ApiError;
use crate::contracts::{EvaluationStatus, ManualEvidenceSpec, MappingDelta};
use crate::core::auto_mapping::{ReviewQueueEntry, list_review_queue, resolve_review_entry};
use crate::core::common_controls::{
    CommonControl, CoverageCounts, coverage_percent, load_from_db, resolve_legacy_alias,
    sync_bundle, worst_status,
};
use crate::core::posture::posture_score;
use crate::core::security::Role;
use crate::db::TenantScope;

#[derive(Debug, Clone, Serialize)]
pub struct CommonControlSummary {
    pub id: String,
    pub title: String,
    pub category: String,
    pub description: String,
    pub evidence_types: Vec<String>,
    pub owner_role_hint: String,
    pub review_interval_days: u32,
    pub version: u32,
    /// Definition review state: `draft` until expert review.
    pub definition_status: String,
    /// Latest evaluation status for this tenant: pass/fail/partial/unknown.
    pub status: String,
    pub reason: String,
    pub evidence_ids: Vec<String>,
    pub last_seen: Option<String>,
    pub mapped_control_count: usize,
    /// Alias of `mapped_control_count`: requirements this control covers.
    pub covers_count: usize,
    pub framework_count: usize,
    pub frameworks: Vec<String>,
    pub mapping_type_counts: BTreeMap<String, usize>,
    pub review_status_counts: BTreeMap<String, usize>,
    /// `draft` while the definition or any mapping awaits expert review.
    pub review_status: String,
    pub evidence_freshness: Option<serde_json::Value>,
    pub manual_evidence: Option<ManualEvidenceSpec>,
    pub mapped_controls: Vec<MappedControl>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct CommonControlPosture {
    pub total: usize,
    pub pass_count: usize,
    pub fail_count: usize,
    pub partial_count: usize,
    pub unknown_count: usize,
    pub posture_score: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct FrameworkCoverage {
    pub framework: String,
    pub framework_version: String,
    pub total_controls: usize,
    pub mapped_controls: usize,
    pub unmapped_controls: usize,
    pub coverage_percent: f64,
    pub pass_count: usize,
    pub fail_count: usize,
    pub partial_count: usize,
    pub unknown_count: usize,
    pub posture_score: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct CommonControlList {
    pub common_controls: Vec<CommonControlSummary>,
    pub posture: CommonControlPosture,
    pub coverage: CoverageCounts,
}

#[derive(Debug, Clone, Serialize)]
pub struct MappedControl {
    pub pack: String,
    pub framework: String,
    pub framework_version: String,
    pub control_id: String,
    pub title: Option<String>,
    pub severity: Option<String>,
    pub mapping_type: String,
    pub confidence: String,
    pub review_status: String,
    pub source: String,
    pub delta: Option<MappingDelta>,
    pub finding_status: Option<String>,
    /// Alias of `finding_status`.
    pub status: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CommonControlDetail {
    pub common_control: CommonControlSummary,
    pub mapped_controls: Vec<MappedControl>,
    pub coverage: CoverageCounts,
}

#[derive(Debug, Clone, Serialize)]
pub struct CommonControlPostureResponse {
    pub overall: CommonControlPosture,
    pub frameworks: Vec<FrameworkCoverage>,
    pub coverage: CoverageCounts,
}

/// Headline common-control posture embedded in the overview response.
/// Kept separate from framework posture: the two are never blended.
#[derive(Debug, Clone, Default, Serialize)]
pub struct CommonControlOverview {
    pub total: usize,
    pub pass_count: usize,
    pub fail_count: usize,
    pub partial_count: usize,
    pub unknown_count: usize,
    pub posture_score: f64,
    pub mapped_controls: usize,
    pub total_controls: usize,
    pub coverage_percent: f64,
}

#[derive(Debug, Deserialize)]
pub struct CommonControlsQuery {
    pub category: Option<String>,
    pub status: Option<String>,
    pub framework: Option<String>,
    pub q: Option<String>,
}

struct InstalledControl {
    framework: String,
    framework_version: String,
    control_id: String,
    title: String,
    severity: String,
}

struct LayerState {
    controls: Vec<CommonControl>,
    installed: Vec<InstalledControl>,
    /// (framework, control_id) -> worst finding status.
    finding_status: HashMap<(String, String), EvaluationStatus>,
    /// common control id -> (worst status, reason, evidence ids, last seen).
    cc_findings: HashMap<String, (EvaluationStatus, String, Vec<String>, Option<String>)>,
}

fn load_layer(
    conn: &rusqlite::Connection,
    scope: &TenantScope,
    assigned: Option<&[String]>,
) -> Result<LayerState, String> {
    sync_bundle(conn)?;
    let mut controls = load_from_db(conn)?;

    let mut stmt = conn
        .prepare(
            "SELECT framework, framework_version, control_id, title, severity
             FROM controls ORDER BY framework, control_id",
        )
        .map_err(|e| format!("Failed preparing controls query: {e}"))?;
    let installed: Vec<InstalledControl> = stmt
        .query_map([], |r| {
            Ok(InstalledControl {
                framework: r.get(0)?,
                framework_version: r.get(1)?,
                control_id: r.get(2)?,
                title: r.get(3)?,
                severity: r.get(4)?,
            })
        })
        .map_err(|e| format!("Failed querying controls: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("Failed collecting controls: {e}"))?
        .into_iter()
        .filter(|c| assigned.is_none_or(|allowed| allowed.iter().any(|a| a == &c.framework)))
        .collect();
    drop(stmt);
    let installed_keys: HashSet<(&str, &str)> = installed
        .iter()
        .map(|c| (c.framework.as_str(), c.control_id.as_str()))
        .collect();

    // Mappings only count against installed, assigned requirements. With no
    // packs installed at all, show the full bundled mapping set instead of
    // an empty layer.
    for cc in &mut controls {
        cc.mappings.retain(|m| {
            // Plugin-declared controls (framework `plugin:<id>`) are not
            // installed framework requirements, but their auto-mappings are
            // part of the catalogue and stay visible.
            m.framework.starts_with("plugin:")
                || (assigned.is_none_or(|allowed| allowed.iter().any(|a| a == &m.framework))
                    && (installed.is_empty()
                        || installed_keys.contains(&(m.framework.as_str(), m.control_id.as_str()))))
        });
    }
    if assigned.is_some() {
        controls.retain(|cc| !cc.mappings.is_empty());
    }

    let mut stmt = conn
        .prepare(
            "SELECT framework, control_id, status FROM findings
             WHERE org_id = ?1 AND entity_id = ?2",
        )
        .map_err(|e| format!("Failed preparing findings query: {e}"))?;
    let finding_rows: Vec<(String, String, String)> = stmt
        .query_map(params![&scope.org_id, &scope.entity_id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .map_err(|e| format!("Failed querying findings: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("Failed collecting findings: {e}"))?;
    drop(stmt);
    let mut finding_status: HashMap<(String, String), Vec<EvaluationStatus>> = HashMap::new();
    for (framework, control_id, status) in finding_rows {
        finding_status
            .entry((framework, control_id))
            .or_default()
            .push(EvaluationStatus::from_str_lossy(&status));
    }
    let finding_status = finding_status
        .into_iter()
        .map(|(k, v)| (k, worst_status(v.iter())))
        .collect();

    let mut stmt = conn
        .prepare(
            "SELECT common_control_id, status, reason, evidence_ids, last_seen
             FROM common_control_findings WHERE org_id = ?1 AND entity_id = ?2
             ORDER BY last_seen DESC",
        )
        .map_err(|e| format!("Failed preparing common control findings query: {e}"))?;
    let cc_rows: Vec<(String, String, String, String, String)> = stmt
        .query_map(params![&scope.org_id, &scope.entity_id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })
        .map_err(|e| format!("Failed querying common control findings: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("Failed collecting common control findings: {e}"))?;
    drop(stmt);
    let mut cc_findings: HashMap<String, (EvaluationStatus, String, Vec<String>, Option<String>)> =
        HashMap::new();
    for (cc_id, status, reason, evidence_json, last_seen) in cc_rows {
        let status = EvaluationStatus::from_str_lossy(&status);
        let evidence_ids: Vec<String> = serde_json::from_str(&evidence_json).unwrap_or_default();
        cc_findings
            .entry(cc_id)
            .and_modify(|entry| {
                if status.precedence_rank() > entry.0.precedence_rank() {
                    entry.0 = status.clone();
                    entry.1 = reason.clone();
                }
                for id in &evidence_ids {
                    if !entry.2.contains(id) {
                        entry.2.push(id.clone());
                    }
                }
            })
            .or_insert((status, reason, evidence_ids, Some(last_seen)));
    }

    Ok(LayerState {
        controls,
        installed,
        finding_status,
        cc_findings,
    })
}

fn mapped_controls_of(state: &LayerState, cc: &CommonControl) -> Vec<MappedControl> {
    let installed_by_key: HashMap<(&str, &str), &InstalledControl> = state
        .installed
        .iter()
        .map(|c| ((c.framework.as_str(), c.control_id.as_str()), c))
        .collect();
    cc.mappings
        .iter()
        .map(|mapping| {
            let installed =
                installed_by_key.get(&(mapping.framework.as_str(), mapping.control_id.as_str()));
            let finding_status = state
                .finding_status
                .get(&(mapping.framework.clone(), mapping.control_id.clone()))
                .map(|s| s.as_str().to_string());
            MappedControl {
                pack: mapping.pack.clone(),
                framework: mapping.framework.clone(),
                framework_version: mapping.framework_version.clone(),
                control_id: mapping.control_id.clone(),
                title: installed.map(|c| c.title.clone()),
                severity: installed.map(|c| c.severity.clone()),
                mapping_type: mapping.mapping_type.as_str().to_string(),
                confidence: mapping.confidence.clone(),
                review_status: mapping.review_status.clone(),
                source: mapping.source.clone(),
                delta: mapping.delta.clone(),
                status: finding_status.clone(),
                finding_status,
            }
        })
        .collect()
}

fn summarize(state: &LayerState, cc: &CommonControl) -> CommonControlSummary {
    let mut frameworks: Vec<String> = cc.mappings.iter().map(|m| m.framework.clone()).collect();
    frameworks.sort();
    frameworks.dedup();
    let mut mapping_type_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut review_status_counts: BTreeMap<String, usize> = BTreeMap::new();
    for mapping in &cc.mappings {
        *mapping_type_counts
            .entry(mapping.mapping_type.as_str().to_string())
            .or_insert(0) += 1;
        *review_status_counts
            .entry(mapping.review_status.clone())
            .or_insert(0) += 1;
    }
    let (status, reason, evidence_ids, last_seen) =
        state.cc_findings.get(&cc.id).cloned().unwrap_or_else(|| {
            (
                EvaluationStatus::Unknown,
                "Not evaluated yet".to_string(),
                vec![],
                None,
            )
        });
    CommonControlSummary {
        id: cc.id.clone(),
        title: cc.title.clone(),
        category: cc.category.clone(),
        description: cc.description.clone(),
        evidence_types: cc.evidence_types.clone(),
        owner_role_hint: cc.owner_role_hint.clone(),
        review_interval_days: cc.review_interval_days,
        version: cc.version,
        definition_status: cc.status.clone(),
        status: status.as_str().to_string(),
        reason,
        evidence_ids,
        last_seen: last_seen.clone(),
        mapped_control_count: cc.mappings.len(),
        covers_count: cc.mappings.len(),
        framework_count: frameworks.len(),
        frameworks,
        mapping_type_counts,
        review_status: if cc.status == "draft"
            || cc.mappings.iter().any(|m| m.review_status == "draft")
        {
            "draft".to_string()
        } else {
            "expert_reviewed".to_string()
        },
        review_status_counts,
        evidence_freshness: last_seen
            .as_ref()
            .map(|seen| serde_json::json!({ "last_evidence_at": seen })),
        manual_evidence: cc.manual_evidence.clone(),
        mapped_controls: mapped_controls_of(state, cc),
    }
}

fn posture_of(state: &LayerState) -> CommonControlPosture {
    let mut posture = CommonControlPosture::default();
    for cc in state.controls.iter().filter(|cc| !cc.mappings.is_empty()) {
        posture.total += 1;
        match state
            .cc_findings
            .get(&cc.id)
            .map(|(status, _, _, _)| status)
        {
            Some(EvaluationStatus::Pass) => posture.pass_count += 1,
            Some(EvaluationStatus::Fail) => posture.fail_count += 1,
            Some(EvaluationStatus::Partial) => posture.partial_count += 1,
            _ => posture.unknown_count += 1,
        }
    }
    posture.posture_score = posture_score(posture.pass_count, posture.total);
    posture
}

fn coverage_of(state: &LayerState) -> CoverageCounts {
    let mapped: HashSet<(&str, &str)> = state
        .controls
        .iter()
        .flat_map(|cc| cc.mappings.iter())
        .map(|m| (m.framework.as_str(), m.control_id.as_str()))
        .collect();
    let total_controls = state.installed.len();
    let mapped_controls = if state.installed.is_empty() {
        mapped.len()
    } else {
        state
            .installed
            .iter()
            .filter(|c| mapped.contains(&(c.framework.as_str(), c.control_id.as_str())))
            .count()
    };
    let mut mappings_by_type: BTreeMap<String, usize> = BTreeMap::new();
    let mut mappings_by_review_status: BTreeMap<String, usize> = BTreeMap::new();
    let mut mappings = 0;
    for cc in &state.controls {
        for mapping in &cc.mappings {
            mappings += 1;
            *mappings_by_type
                .entry(mapping.mapping_type.as_str().to_string())
                .or_insert(0) += 1;
            *mappings_by_review_status
                .entry(mapping.review_status.clone())
                .or_insert(0) += 1;
        }
    }
    CoverageCounts {
        total_controls,
        mapped_controls,
        unmapped_controls: total_controls.saturating_sub(mapped_controls),
        coverage_percent: coverage_percent(mapped_controls, total_controls),
        common_controls: state
            .controls
            .iter()
            .filter(|cc| !cc.mappings.is_empty())
            .count(),
        mappings,
        mappings_by_type,
        mappings_by_review_status,
    }
}

fn framework_coverage(state: &LayerState) -> Vec<FrameworkCoverage> {
    let mapped: HashSet<(&str, &str)> = state
        .controls
        .iter()
        .flat_map(|cc| cc.mappings.iter())
        .map(|m| (m.framework.as_str(), m.control_id.as_str()))
        .collect();
    let mut by_framework: BTreeMap<(String, String), FrameworkCoverage> = BTreeMap::new();
    for control in &state.installed {
        let entry = by_framework
            .entry((control.framework.clone(), control.framework_version.clone()))
            .or_insert_with(|| FrameworkCoverage {
                framework: control.framework.clone(),
                framework_version: control.framework_version.clone(),
                total_controls: 0,
                mapped_controls: 0,
                unmapped_controls: 0,
                coverage_percent: 0.0,
                pass_count: 0,
                fail_count: 0,
                partial_count: 0,
                unknown_count: 0,
                posture_score: 0.0,
            });
        entry.total_controls += 1;
        if mapped.contains(&(control.framework.as_str(), control.control_id.as_str())) {
            entry.mapped_controls += 1;
        }
        match state
            .finding_status
            .get(&(control.framework.clone(), control.control_id.clone()))
        {
            Some(EvaluationStatus::Pass) => entry.pass_count += 1,
            Some(EvaluationStatus::Fail) => entry.fail_count += 1,
            Some(EvaluationStatus::Partial) => entry.partial_count += 1,
            _ => entry.unknown_count += 1,
        }
    }
    by_framework
        .into_values()
        .map(|mut entry| {
            entry.unmapped_controls = entry.total_controls - entry.mapped_controls;
            entry.coverage_percent = coverage_percent(entry.mapped_controls, entry.total_controls);
            entry.posture_score = posture_score(entry.pass_count, entry.total_controls);
            entry
        })
        .collect()
}

/// Headline summary for the overview endpoint.
pub fn overview_summary(
    conn: &rusqlite::Connection,
    scope: &TenantScope,
    assigned: Option<&[String]>,
) -> Result<CommonControlOverview, String> {
    let state = load_layer(conn, scope, assigned)?;
    let posture = posture_of(&state);
    let coverage = coverage_of(&state);
    Ok(CommonControlOverview {
        total: posture.total,
        pass_count: posture.pass_count,
        fail_count: posture.fail_count,
        partial_count: posture.partial_count,
        unknown_count: posture.unknown_count,
        posture_score: posture.posture_score,
        mapped_controls: coverage.mapped_controls,
        total_controls: coverage.total_controls,
        coverage_percent: coverage.coverage_percent,
    })
}

pub async fn list_common_controls(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<CommonControlsQuery>,
) -> Result<Json<CommonControlList>, ApiError> {
    let user = authenticate(&state, &headers)?;
    if let Some(status) = q.status.as_deref().map(str::trim).filter(|s| !s.is_empty())
        && !matches!(status, "pass" | "fail" | "partial" | "unknown")
    {
        return Err(ApiError::bad_request(
            "'status' must be one of pass, fail, partial, unknown",
        ));
    }
    let conn = state.db.lock();
    let assigned = state
        .extensions
        .entity_framework_filter(&conn, &user.entity_id);
    let layer =
        load_layer(&conn, &user.scope(), assigned.as_deref()).map_err(ApiError::internal)?;
    let posture = posture_of(&layer);
    let coverage = coverage_of(&layer);
    let needle =
        q.q.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_lowercase);
    let common_controls = layer
        .controls
        .iter()
        .map(|cc| summarize(&layer, cc))
        .filter(|summary| {
            q.category
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_none_or(|category| summary.category == category)
                && q.status
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .is_none_or(|status| summary.status == status)
                && q.framework
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .is_none_or(|framework| summary.frameworks.iter().any(|f| f == framework))
                && needle.as_ref().is_none_or(|needle| {
                    summary.id.to_lowercase().contains(needle)
                        || summary.title.to_lowercase().contains(needle)
                })
        })
        .collect();
    Ok(Json(CommonControlList {
        common_controls,
        posture,
        coverage,
    }))
}

pub async fn get_common_control(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<CommonControlDetail>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let conn = state.db.lock();
    let assigned = state
        .extensions
        .entity_framework_filter(&conn, &user.entity_id);
    let layer =
        load_layer(&conn, &user.scope(), assigned.as_deref()).map_err(ApiError::internal)?;
    let resolved = resolve_legacy_alias(&id).unwrap_or_else(|| id.clone());
    let cc = layer
        .controls
        .iter()
        .find(|cc| cc.id == resolved)
        .ok_or_else(|| ApiError::not_found(format!("Common control '{id}' not found")))?;
    let mapped_controls = mapped_controls_of(&layer, cc);
    Ok(Json(CommonControlDetail {
        common_control: summarize(&layer, cc),
        mapped_controls,
        coverage: coverage_of(&layer),
    }))
}

pub async fn common_control_posture(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<CommonControlPostureResponse>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let conn = state.db.lock();
    let assigned = state
        .extensions
        .entity_framework_filter(&conn, &user.entity_id);
    let layer =
        load_layer(&conn, &user.scope(), assigned.as_deref()).map_err(ApiError::internal)?;
    Ok(Json(CommonControlPostureResponse {
        overall: posture_of(&layer),
        frameworks: framework_coverage(&layer),
        coverage: coverage_of(&layer),
    }))
}

/// Auto-mapping review queue: plugin controls whose match against the
/// catalogue was uncertain. Strong matches carry a draft `related`
/// mapping (never auto-pass); weak/ambiguous matches have no mapping at
/// all until a human resolves them here.
#[derive(Debug, Deserialize)]
pub struct ReviewQueueQuery {
    pub status: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReviewQueueResponse {
    pub entries: Vec<ReviewQueueEntry>,
    pub pending_count: usize,
}

pub async fn list_review_queue_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ReviewQueueQuery>,
) -> Result<Json<ReviewQueueResponse>, ApiError> {
    let _user = authenticate(&state, &headers)?;
    if let Some(status) = q.status.as_deref().map(str::trim).filter(|s| !s.is_empty())
        && !matches!(
            status,
            "pending" | "approved" | "rejected" | "created_unique"
        )
    {
        return Err(ApiError::bad_request(
            "'status' must be one of pending, approved, rejected, created_unique",
        ));
    }
    let conn = state.db.lock();
    let entries = list_review_queue(&conn, q.status.as_deref()).map_err(ApiError::internal)?;
    let pending_count = list_review_queue(&conn, Some("pending"))
        .map_err(ApiError::internal)?
        .len();
    Ok(Json(ReviewQueueResponse {
        entries,
        pending_count,
    }))
}

#[derive(Debug, Deserialize)]
pub struct ResolveReviewRequest {
    /// `approve`, `create_unique` or `reject`.
    pub action: String,
    /// Catalogue control to approve against; defaults to the best
    /// candidate when omitted.
    pub common_control_id: Option<String>,
}

pub async fn resolve_review_queue_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<ResolveReviewRequest>,
) -> Result<Json<ReviewQueueEntry>, ApiError> {
    let user = authenticate(&state, &headers)?;
    require_min_role(&user, Role::Admin)?;
    if !matches!(body.action.as_str(), "approve" | "create_unique" | "reject") {
        return Err(ApiError::bad_request(
            "'action' must be one of approve, create_unique, reject",
        ));
    }
    let conn = state.db.lock();
    let entry = resolve_review_entry(
        &conn,
        &id,
        &body.action,
        body.common_control_id.as_deref(),
        &user.email,
    )
    .map_err(|e| {
        if e.contains("not found") {
            ApiError::not_found(e)
        } else {
            ApiError::bad_request(e)
        }
    })?;
    Ok(Json(entry))
}

/// Framework citation metadata visible to this tier. CE exposes exactly
/// the eight bundled frameworks; EE unlocks 60+. The response separates
/// mapping accuracy (our draft crosswalk, confidence/review status shown
/// elsewhere) from verbatim regulatory text, which Sampati does not
/// provide for proprietary standards: customers hold their own licensed
/// copy of ISO/AICPA/PCI publications and read the cited clause there.
#[derive(Debug, Clone, Serialize)]
pub struct FrameworkMetadataList {
    pub tier: String,
    pub frameworks: Vec<crate::core::citation::FrameworkMetadata>,
    pub disclaimer: String,
}

pub async fn list_framework_metadata_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<FrameworkMetadataList>, ApiError> {
    let _user = authenticate(&state, &headers)?;
    // CE binary: tier is always Ce. EE injects its own backend and tier.
    let tier = crate::core::citation::Tier::Ce;
    let conn = state.db.lock();
    crate::core::citation::seed_framework_metadata(&conn).map_err(ApiError::internal)?;
    let frameworks =
        crate::core::citation::list_framework_metadata(&conn, tier).map_err(ApiError::internal)?;
    Ok(Json(FrameworkMetadataList {
        tier: tier.as_str().to_string(),
        frameworks,
        disclaimer: "Sampati provides its own control objectives, tests and evidence \
                     guidance plus factual clause citations. It does not provide the \
                     verbatim text of proprietary standards (for example ISO/IEC 27001, \
                     SOC 2, PCI DSS); you are responsible for holding a licensed copy \
                     and reading the cited clause there. Mapping accuracy is our \
                     judgement, labelled draft until expert review, and is not a \
                     certification or legal advice."
            .to_string(),
    }))
}
