use std::collections::{HashMap, HashSet};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{DateTime, Duration, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::core::audit::append_audit_event;
use crate::core::pdf_report::render_pdf_report;
use crate::core::posture::{
    FrameworkSummary, apply_read_path_expiry, compute_frameworks_summary, is_risk_decision_active,
    posture_score,
};
use crate::db::{ExportRow, FindingRow, TenantScope, now_iso, parse_dt, parse_opt_dt};

#[derive(Debug, Clone, Serialize)]
pub struct ReportMetadata {
    pub organization_name: String,
    pub entity_name: String,
    pub entity_industry: String,
    pub entity_country: String,
    pub org_id: String,
    pub entity_id: String,
    pub framework: Option<String>,
    pub framework_version: Option<String>,
    pub status_filter: Option<String>,
    pub generated_by: String,
    pub generated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ReportCitation {
    pub source: String,
    pub clause: String,
    pub excerpt: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceReferenceKind {
    Collected,
    Manual,
    Unresolved,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct EvidenceReference {
    pub reference_id: String,
    pub kind: EvidenceReferenceKind,
    pub evidence_type: String,
    pub source: String,
    pub title: Option<String>,
    pub resource_id: Option<String>,
    pub resource_name: Option<String>,
    pub collection_status: String,
    pub collected_at: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
    pub submitted_by: Option<String>,
    /// Uploader attestation for manual evidence; None for collected.
    pub attestation: Option<String>,
    pub content_hash: Option<String>,
    pub expired: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditReportRow {
    pub finding: FindingRow,
    pub is_unevaluated: bool,
    pub owner_name: Option<String>,
    pub citations: Vec<ReportCitation>,
    pub evidence_references: Vec<EvidenceReference>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditReportData {
    pub metadata: ReportMetadata,
    pub framework_summaries: Vec<FrameworkSummary>,
    pub overall_posture_score: f64,
    pub total_controls: usize,
    pub passing_controls: usize,
    /// Passing rows whose pass rests on a manual upload + attestation,
    /// counted separately so reports never blend them with collected
    /// evidence passes.
    pub manual_passing_controls: usize,
    /// Active accepted-risk findings (valid unexpired `decision_review_date`).
    pub accepted_risk_count: usize,
    /// Active false-positive findings (valid unexpired `decision_review_date`).
    pub false_positive_count: usize,
    /// Controls excluded from the posture denominator by active accepted-risk
    /// or false-positive decisions.
    pub excluded_control_count: usize,
    pub rows: Vec<AuditReportRow>,
    pub evidence_appendix: Vec<EvidenceReference>,
}

/// Exports are kept for this long, then purged. The content is a snapshot
/// of compliance state, so keeping it forever only accumulates stale,
/// sensitive copies.
pub const EXPORT_RETENTION_DAYS: i64 = 90;

pub const VALID_EXPORT_STATUSES: [&str; 4] = ["pass", "fail", "partial", "unknown"];

pub fn export_expires_at(created_at: DateTime<Utc>) -> DateTime<Utc> {
    created_at + Duration::days(EXPORT_RETENTION_DAYS)
}

pub fn export_is_expired(created_at: DateTime<Utc>, now: DateTime<Utc>) -> bool {
    export_expires_at(created_at) <= now
}

/// Delete this tenant's expired exports. Returns how many were removed.
/// Called on list, create and download so old exports cannot accumulate
/// forever even without a background job.
pub fn purge_expired_exports(
    conn: &Connection,
    scope: &TenantScope,
    now: DateTime<Utc>,
) -> Result<usize, String> {
    let cutoff = (now - Duration::days(EXPORT_RETENTION_DAYS)).to_rfc3339();
    let removed = conn
        .execute(
            "DELETE FROM exports WHERE org_id = ?1 AND entity_id = ?2 AND created_at <= ?3",
            params![&scope.org_id, &scope.entity_id, &cutoff],
        )
        .map_err(|e| format!("Failed purging expired exports: {e}"))?;
    Ok(removed)
}

/// Whether a report may honestly be called audit-ready, and the wording
/// to use when it may not.
#[derive(Debug, Clone, Serialize)]
pub struct ReportReadiness {
    pub audit_ready: bool,
    pub label: String,
    pub note: String,
    pub evaluated_controls: usize,
    pub unknown_controls: usize,
    pub unknown_share_percent: f64,
}

pub fn report_readiness(report: &AuditReportData) -> ReportReadiness {
    let unknown_rows = report
        .rows
        .iter()
        .filter(|r| r.finding.status == "unknown")
        .count();
    let evaluated = report.rows.len().saturating_sub(unknown_rows);
    let unknown_share = if report.rows.is_empty() {
        100.0
    } else {
        unknown_rows as f64 * 100.0 / report.rows.len() as f64
    };
    // Audit-ready needs a report that is mostly evaluated evidence, not
    // mostly controls nobody has looked at yet.
    let audit_ready = !report.rows.is_empty() && unknown_share <= 20.0;
    let (label, note) = if audit_ready {
        (
            "Audit-ready".to_string(),
            format!(
                "{evaluated} of {} rows are evaluated; {unknown_rows} remain unknown.",
                report.rows.len()
            ),
        )
    } else {
        (
            "Not audit-ready yet".to_string(),
            format!(
                "This is an assessment snapshot, not an audit-ready report: {unknown_rows} of {} rows are still unknown or unevaluated. Collect evidence and evaluate those controls before presenting this to an auditor.",
                report.rows.len()
            ),
        )
    };
    ReportReadiness {
        audit_ready,
        label,
        note,
        evaluated_controls: evaluated,
        unknown_controls: unknown_rows,
        unknown_share_percent: (unknown_share * 10.0).round() / 10.0,
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ExportPreviewRow {
    pub framework: String,
    pub control_id: String,
    pub control_title: String,
    pub severity: String,
    pub status: String,
    pub is_unevaluated: bool,
}

/// What an export with this scope would contain, before generating it.
#[derive(Debug, Clone, Serialize)]
pub struct ExportPreview {
    pub framework: Option<String>,
    pub status: Option<String>,
    pub row_count: usize,
    pub total_controls: usize,
    pub pass_count: usize,
    pub fail_count: usize,
    pub partial_count: usize,
    pub unknown_count: usize,
    pub unevaluated_count: usize,
    pub accepted_risk_count: usize,
    pub false_positive_count: usize,
    pub excluded_control_count: usize,
    pub evidence_reference_count: usize,
    pub citation_count: usize,
    pub readiness: ReportReadiness,
    pub warning: Option<String>,
    /// A narrower scope worth starting from when the requested scope is
    /// very large or mostly unknown: the framework with the most
    /// evaluated controls.
    pub recommended_framework: Option<String>,
    pub sample_rows: Vec<ExportPreviewRow>,
}

pub fn preview_export(
    conn: &Connection,
    scope: &TenantScope,
    actor: &str,
    framework: Option<&str>,
    status: Option<&str>,
) -> Result<ExportPreview, String> {
    let report = build_audit_report_data(conn, scope, actor, framework, status)?;
    let count_status = |wanted: &str| {
        report
            .rows
            .iter()
            .filter(|r| r.finding.status == wanted)
            .count()
    };
    let readiness = report_readiness(&report);
    let warning = if report.rows.is_empty() {
        Some(
            "No rows match this scope, so no export can be generated from it. Widen the framework or status scope."
                .to_string(),
        )
    } else if !readiness.audit_ready {
        Some(readiness.note.clone())
    } else if report.rows.len() > 200 {
        Some(format!(
            "This scope produces {} rows. Consider starting with a single framework.",
            report.rows.len()
        ))
    } else {
        None
    };
    let recommended_framework = if report.metadata.framework.is_none() {
        report
            .framework_summaries
            .iter()
            .max_by_key(|s| s.pass_count + s.fail_count + s.partial_count)
            .filter(|s| s.pass_count + s.fail_count + s.partial_count > 0)
            .map(|s| s.framework.clone())
            .or_else(|| {
                report
                    .framework_summaries
                    .first()
                    .map(|s| s.framework.clone())
            })
    } else {
        None
    };
    Ok(ExportPreview {
        framework: report.metadata.framework.clone(),
        status: report.metadata.status_filter.clone(),
        row_count: report.rows.len(),
        total_controls: report.total_controls,
        pass_count: count_status("pass"),
        fail_count: count_status("fail"),
        partial_count: count_status("partial"),
        unknown_count: count_status("unknown"),
        unevaluated_count: report.rows.iter().filter(|r| r.is_unevaluated).count(),
        accepted_risk_count: report.accepted_risk_count,
        false_positive_count: report.false_positive_count,
        excluded_control_count: report.excluded_control_count,
        evidence_reference_count: report.evidence_appendix.len(),
        citation_count: report.rows.iter().map(|r| r.citations.len()).sum(),
        readiness,
        warning,
        recommended_framework,
        sample_rows: report
            .rows
            .iter()
            .take(10)
            .map(|r| ExportPreviewRow {
                framework: r.finding.framework.clone(),
                control_id: r.finding.control_id.clone(),
                control_title: r.finding.control_title.clone(),
                severity: r.finding.severity.clone(),
                status: r.finding.status.clone(),
                is_unevaluated: r.is_unevaluated,
            })
            .collect(),
    })
}

struct ControlSnapshot {
    framework: String,
    framework_version: String,
    control_id: String,
    title: String,
    severity: String,
    remediation: String,
    max_evidence_age_hours: u32,
    citations: Vec<ReportCitation>,
}

pub fn neutralize_csv_cell(raw: &str) -> String {
    if let Some(first) = raw.chars().next()
        && matches!(first, '=' | '+' | '-' | '@' | '\t' | '\r')
    {
        return format!("'{raw}");
    }
    raw.to_string()
}

pub fn query_findings(
    conn: &Connection,
    scope: &TenantScope,
    status: Option<&str>,
    severity: Option<&str>,
    framework: Option<&str>,
    owner_user_id: Option<&str>,
    search: Option<&str>,
) -> Result<Vec<FindingRow>, String> {
    let now = Utc::now();
    let mut stmt = conn
        .prepare(
            "SELECT id, org_id, entity_id, framework, framework_version, control_id, control_title, severity, resource_id, status, reason, remediation, evidence_ids, details, owner_user_id, triage_note, first_seen, last_seen, due_date, remediation_status, remediation_reason, decision_review_date, evidence_expires_at, stale_at
             FROM findings
             WHERE org_id = ?1 AND entity_id = ?2 AND stale_at IS NULL
             ORDER BY
               CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END,
               control_id, resource_id",
        )
        .map_err(|e| format!("Failed preparing findings query: {e}"))?;

    let rows = stmt
        .query_map(params![&scope.org_id, &scope.entity_id], |r| {
            let ev_str: String = r.get(12)?;
            let det_str: String = r.get(13)?;
            Ok(FindingRow {
                id: r.get(0)?,
                org_id: r.get(1)?,
                entity_id: r.get(2)?,
                framework: r.get(3)?,
                framework_version: r.get(4)?,
                control_id: r.get(5)?,
                control_title: r.get(6)?,
                severity: r.get(7)?,
                resource_id: r.get(8)?,
                status: r.get(9)?,
                reason: r.get(10)?,
                remediation: r.get(11)?,
                evidence_ids: serde_json::from_str(&ev_str).unwrap_or_default(),
                details: serde_json::from_str(&det_str).unwrap_or_else(|_| json!({})),
                owner_user_id: r.get(14)?,
                triage_note: r.get(15)?,
                due_date: r.get(18)?,
                decision_review_date: r.get(21)?,
                remediation_status: r.get(19)?,
                remediation_reason: r.get(20)?,
                evidence_expires_at: parse_opt_dt(r.get(22)?),
                stale_at: parse_opt_dt(r.get(23)?),
                first_seen: parse_dt(&r.get::<_, String>(16)?),
                last_seen: parse_dt(&r.get::<_, String>(17)?),
            })
        })
        .map_err(|e| format!("Failed iterating findings: {e}"))?;

    let search_lower = search.map(|s| s.trim().to_ascii_lowercase());
    let mut filtered = Vec::new();
    for item in rows {
        let mut f = item.map_err(|e| format!("Finding row error: {e}"))?;
        apply_read_path_expiry(&mut f, now);
        if let Some(st) = status
            && !st.trim().is_empty()
            && f.status != st
        {
            continue;
        }
        if let Some(sev) = severity
            && !sev.trim().is_empty()
            && f.severity != sev
        {
            continue;
        }
        if let Some(fw) = framework
            && !fw.trim().is_empty()
            && f.framework != fw
        {
            continue;
        }
        if let Some(owner) = owner_user_id
            && !owner.trim().is_empty()
            && f.owner_user_id.as_deref() != Some(owner)
        {
            continue;
        }
        if let Some(ref q) = search_lower
            && !q.is_empty()
        {
            let hay = format!(
                "{} {} {} {} {}",
                f.control_id, f.control_title, f.resource_id, f.reason, f.framework
            )
            .to_ascii_lowercase();
            if !hay.contains(q) {
                continue;
            }
        }
        filtered.push(f);
    }
    Ok(filtered)
}

fn parse_citations(raw: &str) -> Vec<ReportCitation> {
    let vals: Vec<Value> = serde_json::from_str(raw).unwrap_or_default();
    vals.into_iter()
        .filter_map(|v| {
            let source = v.get("source")?.as_str()?.trim().to_string();
            let clause = v.get("clause")?.as_str()?.trim().to_string();
            if source.is_empty() && clause.is_empty() {
                return None;
            }
            let excerpt = v
                .get("excerpt")
                .and_then(|e| e.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            Some(ReportCitation {
                source,
                clause,
                excerpt,
            })
        })
        .collect()
}

fn load_controls_for_report(
    conn: &Connection,
    framework: Option<&str>,
) -> Result<Vec<ControlSnapshot>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT framework, framework_version, control_id, title, severity, remediation, citations, max_evidence_age_hours
             FROM controls
             ORDER BY
               CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END,
               framework, control_id",
        )
        .map_err(|e| format!("Failed preparing controls query: {e}"))?;

    let rows = stmt
        .query_map([], |r| {
            let cite_raw: String = r.get(6)?;
            let max_age: i64 = r.get(7)?;
            Ok(ControlSnapshot {
                framework: r.get(0)?,
                framework_version: r.get(1)?,
                control_id: r.get(2)?,
                title: r.get(3)?,
                severity: r.get(4)?,
                remediation: r.get(5)?,
                max_evidence_age_hours: u32::try_from(max_age.max(1)).unwrap_or(168),
                citations: parse_citations(&cite_raw),
            })
        })
        .map_err(|e| format!("Failed iterating controls: {e}"))?;

    let mut out = Vec::new();
    for item in rows {
        let ctrl = item.map_err(|e| format!("Control row error: {e}"))?;
        if let Some(fw) = framework
            && ctrl.framework != fw
        {
            continue;
        }
        out.push(ctrl);
    }
    Ok(out)
}

fn load_evaluated_control_keys(
    conn: &Connection,
    scope: &TenantScope,
) -> Result<HashSet<(String, String)>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT DISTINCT framework, control_id FROM findings WHERE org_id = ?1 AND entity_id = ?2 AND stale_at IS NULL",
        )
        .map_err(|e| format!("Failed preparing evaluated controls query: {e}"))?;

    let rows = stmt
        .query_map(params![&scope.org_id, &scope.entity_id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })
        .map_err(|e| format!("Failed iterating evaluated controls: {e}"))?;

    let mut set = HashSet::new();
    for item in rows {
        set.insert(item.map_err(|e| format!("Evaluated control decode error: {e}"))?);
    }
    Ok(set)
}

fn load_user_display_names(
    conn: &Connection,
    org_id: &str,
) -> Result<HashMap<String, String>, String> {
    let mut stmt = conn
        .prepare("SELECT id, full_name, email FROM users WHERE org_id = ?1")
        .map_err(|e| format!("Failed preparing users query: {e}"))?;

    let rows = stmt
        .query_map(params![org_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })
        .map_err(|e| format!("Failed iterating users: {e}"))?;

    let mut map = HashMap::new();
    for item in rows {
        let (id, full_name, email) = item.map_err(|e| format!("User row error: {e}"))?;
        let display = if !full_name.trim().is_empty() {
            full_name.trim().to_string()
        } else {
            email
        };
        map.insert(id, display);
    }
    Ok(map)
}

fn unresolved_evidence_ref(reference_id: &str) -> EvidenceReference {
    EvidenceReference {
        reference_id: reference_id.to_string(),
        kind: EvidenceReferenceKind::Unresolved,
        evidence_type: "unresolved".to_string(),
        source: String::new(),
        title: None,
        resource_id: None,
        resource_name: None,
        collection_status: "missing".to_string(),
        collected_at: None,
        expires_at: None,
        submitted_by: None,
        attestation: None,
        content_hash: None,
        expired: false,
    }
}

fn resolve_evidence_reference(
    conn: &Connection,
    scope: &TenantScope,
    reference_id: &str,
    max_age_hours: Option<u32>,
    now: DateTime<Utc>,
) -> Result<EvidenceReference, String> {
    if let Some(manual_id) = reference_id.strip_prefix("manual:") {
        let row = conn
            .query_row(
                "SELECT title, document_ref, content_hash, submitted_by, expires_at, original_filename, created_at, attestation
                 FROM manual_evidence_uploads
                 WHERE id = ?1 AND org_id = ?2 AND entity_id = ?3",
                params![manual_id, &scope.org_id, &scope.entity_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        parse_opt_dt(r.get(4)?),
                        r.get::<_, Option<String>>(5)?,
                        parse_dt(&r.get::<_, String>(6)?),
                        r.get::<_, String>(7)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| format!("Failed resolving manual evidence '{reference_id}': {e}"))?;

        return match row {
            Some((
                title,
                doc_ref,
                hash,
                submitted_by,
                expires_at,
                orig_filename,
                created_at,
                attestation,
            )) => {
                let expired = expires_at.is_some_and(|exp| exp <= now);
                Ok(EvidenceReference {
                    reference_id: reference_id.to_string(),
                    kind: EvidenceReferenceKind::Manual,
                    evidence_type: "manual".to_string(),
                    source: doc_ref,
                    title: Some(title),
                    resource_id: None,
                    resource_name: orig_filename,
                    collection_status: if expired {
                        "expired".to_string()
                    } else {
                        "valid".to_string()
                    },
                    collected_at: Some(created_at),
                    expires_at,
                    submitted_by: Some(submitted_by),
                    attestation: Some(attestation),
                    content_hash: Some(hash),
                    expired,
                })
            }
            None => Ok(unresolved_evidence_ref(reference_id)),
        };
    }

    let row = conn
        .query_row(
            "SELECT source_plugin_id, evidence_type, resource_id, resource_name, collection_status, content_hash, collected_at
             FROM evidence
             WHERE id = ?1 AND org_id = ?2 AND entity_id = ?3",
            params![reference_id, &scope.org_id, &scope.entity_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    parse_dt(&r.get::<_, String>(6)?),
                ))
            },
        )
        .optional()
        .map_err(|e| format!("Failed resolving collected evidence '{reference_id}': {e}"))?;

    match row {
        Some((source_plugin, ev_type, res_id, res_name, col_status, hash, collected_at)) => {
            let expires_at = max_age_hours.map(|h| collected_at + Duration::hours(i64::from(h)));
            let expired = expires_at.is_some_and(|exp| exp <= now);
            Ok(EvidenceReference {
                reference_id: reference_id.to_string(),
                kind: EvidenceReferenceKind::Collected,
                evidence_type: ev_type,
                source: source_plugin,
                title: None,
                resource_id: Some(res_id),
                resource_name: Some(res_name),
                collection_status: if expired {
                    "stale".to_string()
                } else {
                    col_status
                },
                collected_at: Some(collected_at),
                expires_at,
                submitted_by: None,
                attestation: None,
                content_hash: Some(hash),
                expired,
            })
        }
        None => Ok(unresolved_evidence_ref(reference_id)),
    }
}

pub fn build_audit_report_data(
    conn: &Connection,
    scope: &TenantScope,
    actor: &str,
    framework: Option<&str>,
    status: Option<&str>,
) -> Result<AuditReportData, String> {
    let fw_filter = framework.map(str::trim).filter(|s| !s.is_empty());
    let status_filter = status.map(str::trim).filter(|s| !s.is_empty());
    let now = Utc::now();

    // A typo must fail loudly. Silently producing an empty report that
    // looks like a successful export is how a mistyped framework ends up
    // in front of an auditor.
    if let Some(st) = status_filter
        && !VALID_EXPORT_STATUSES.contains(&st)
    {
        return Err(format!(
            "Unknown export status '{st}'. Valid statuses are: {}.",
            VALID_EXPORT_STATUSES.join(", ")
        ));
    }
    if let Some(fw) = fw_filter {
        let mut stmt = conn
            .prepare("SELECT DISTINCT framework FROM controls ORDER BY framework")
            .map_err(|e| format!("Failed preparing framework list query: {e}"))?;
        let known: Vec<String> = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| format!("Failed listing known frameworks: {e}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("Known framework decode error: {e}"))?;
        if !known.iter().any(|k| k == fw) {
            return Err(if known.is_empty() {
                format!(
                    "Unknown export framework '{fw}'. No compliance packs are installed yet, so there is nothing to export."
                )
            } else {
                format!(
                    "Unknown export framework '{fw}'. Installed frameworks are: {}.",
                    known.join(", ")
                )
            });
        }
    }

    let org_name: String = conn
        .query_row(
            "SELECT name FROM organizations WHERE id = ?1",
            params![&scope.org_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| format!("Failed querying organization: {e}"))?
        .unwrap_or_default();

    let (entity_name, entity_industry, entity_country): (String, String, String) = conn
        .query_row(
            "SELECT name, industry, country FROM entities WHERE id = ?1 AND org_id = ?2",
            params![&scope.entity_id, &scope.org_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(|e| format!("Failed querying entity: {e}"))?
        .unwrap_or_else(|| (String::new(), String::new(), "IN".to_string()));

    let (all_summaries, _, _) = compute_frameworks_summary(conn, &scope.org_id, &scope.entity_id)?;
    let framework_summaries: Vec<FrameworkSummary> = match fw_filter {
        Some(fw) => all_summaries
            .into_iter()
            .filter(|s| s.framework == fw)
            .collect(),
        None => all_summaries,
    };

    let total_controls: usize = framework_summaries.iter().map(|s| s.control_count).sum();
    let passing_controls: usize = framework_summaries.iter().map(|s| s.pass_count).sum();
    let overall_posture_score = posture_score(passing_controls, total_controls);

    let controls = load_controls_for_report(conn, fw_filter)?;
    let mut citations_by_control: HashMap<(String, String, String), Vec<ReportCitation>> =
        HashMap::new();
    let mut max_age_by_control: HashMap<(String, String, String), u32> = HashMap::new();
    for c in &controls {
        let key = (
            c.framework.clone(),
            c.framework_version.clone(),
            c.control_id.clone(),
        );
        citations_by_control
            .entry(key.clone())
            .or_insert_with(|| c.citations.clone());
        max_age_by_control
            .entry(key)
            .or_insert(c.max_evidence_age_hours);
    }

    let evaluated_keys = load_evaluated_control_keys(conn, scope)?;
    let mut findings = query_findings(conn, scope, status_filter, None, fw_filter, None, None)?;

    let include_unevaluated = status_filter.is_none() || status_filter == Some("unknown");
    let mut unevaluated_ids: HashSet<String> = HashSet::new();
    if include_unevaluated {
        for ctrl in &controls {
            if !evaluated_keys.contains(&(ctrl.framework.clone(), ctrl.control_id.clone())) {
                let synth_id = format!("unevaluated:{}:{}", ctrl.framework, ctrl.control_id);
                unevaluated_ids.insert(synth_id.clone());
                findings.push(FindingRow {
                    id: synth_id,
                    org_id: scope.org_id.clone(),
                    entity_id: scope.entity_id.clone(),
                    framework: ctrl.framework.clone(),
                    framework_version: ctrl.framework_version.clone(),
                    control_id: ctrl.control_id.clone(),
                    control_title: ctrl.title.clone(),
                    severity: ctrl.severity.clone(),
                    resource_id: format!("org:{}", scope.entity_id),
                    status: "unknown".to_string(),
                    reason: "Control has not been evaluated yet; no evidence collected."
                        .to_string(),
                    remediation: ctrl.remediation.clone(),
                    evidence_ids: vec![],
                    details: json!({"unevaluated": true}),
                    owner_user_id: None,
                    triage_note: String::new(),
                    due_date: None,
                    decision_review_date: None,
                    remediation_status: "open".to_string(),
                    remediation_reason: String::new(),
                    evidence_expires_at: None,
                    stale_at: None,
                    first_seen: now,
                    last_seen: now,
                });
            }
        }
    }

    let framework_version = fw_filter.and_then(|_| {
        framework_summaries
            .first()
            .map(|s| s.framework_version.clone())
            .or_else(|| findings.first().map(|f| f.framework_version.clone()))
    });

    let user_names = load_user_display_names(conn, &scope.org_id)?;
    let mut evidence_cache: HashMap<(String, Option<u32>), EvidenceReference> = HashMap::new();
    let mut appendix_seen: HashSet<String> = HashSet::new();
    let mut evidence_appendix: Vec<EvidenceReference> = Vec::new();
    let mut rows = Vec::with_capacity(findings.len());

    for f in findings {
        let is_unevaluated = unevaluated_ids.contains(&f.id);
        let owner_name = f
            .owner_user_id
            .as_deref()
            .and_then(|uid| user_names.get(uid).cloned());
        let ctrl_key = (
            f.framework.clone(),
            f.framework_version.clone(),
            f.control_id.clone(),
        );
        let citations = citations_by_control
            .get(&ctrl_key)
            .cloned()
            .unwrap_or_default();
        let max_age_hours = max_age_by_control.get(&ctrl_key).copied();

        let mut ev_refs = Vec::with_capacity(f.evidence_ids.len());
        for ev_id in &f.evidence_ids {
            let cache_key = (ev_id.clone(), max_age_hours);
            let resolved = if let Some(cached) = evidence_cache.get(&cache_key) {
                cached.clone()
            } else {
                let item = resolve_evidence_reference(conn, scope, ev_id, max_age_hours, now)?;
                evidence_cache.insert(cache_key, item.clone());
                item
            };
            if appendix_seen.insert(resolved.reference_id.clone()) {
                evidence_appendix.push(resolved.clone());
            }
            ev_refs.push(resolved);
        }

        rows.push(AuditReportRow {
            finding: f,
            is_unevaluated,
            owner_name,
            citations,
            evidence_references: ev_refs,
        });
    }

    let manual_passing_controls = rows
        .iter()
        .filter(|r| {
            r.finding.status == "pass"
                && r.evidence_references
                    .iter()
                    .any(|e| e.kind == EvidenceReferenceKind::Manual && !e.expired)
        })
        .count();
    let today_utc = now.date_naive();
    let accepted_risk_count = rows
        .iter()
        .filter(|r| {
            r.finding.remediation_status == "accepted_risk"
                && is_risk_decision_active(
                    &r.finding.remediation_status,
                    r.finding.decision_review_date.as_deref(),
                    today_utc,
                )
        })
        .count();
    let false_positive_count = rows
        .iter()
        .filter(|r| {
            r.finding.remediation_status == "false_positive"
                && is_risk_decision_active(
                    &r.finding.remediation_status,
                    r.finding.decision_review_date.as_deref(),
                    today_utc,
                )
        })
        .count();
    let excluded_control_count: usize = framework_summaries
        .iter()
        .map(|s| s.excluded_control_count)
        .sum();
    Ok(AuditReportData {
        metadata: ReportMetadata {
            organization_name: org_name,
            entity_name,
            entity_industry,
            entity_country,
            org_id: scope.org_id.clone(),
            entity_id: scope.entity_id.clone(),
            framework: fw_filter.map(ToString::to_string),
            framework_version,
            status_filter: status_filter.map(ToString::to_string),
            generated_by: actor.to_string(),
            generated_at: now,
        },
        framework_summaries,
        overall_posture_score,
        total_controls,
        passing_controls,
        manual_passing_controls,
        accepted_risk_count,
        false_positive_count,
        excluded_control_count,
        rows,
        evidence_appendix,
    })
}

fn format_citations_cell(citations: &[ReportCitation]) -> String {
    citations
        .iter()
        .map(|c| {
            if c.clause.is_empty() {
                c.source.clone()
            } else if c.source.is_empty() {
                c.clause.clone()
            } else {
                format!("{}: {}", c.source, c.clause)
            }
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn format_evidence_hashes_cell(refs: &[EvidenceReference]) -> String {
    refs.iter()
        .map(|r| match &r.content_hash {
            Some(hash) => format!("{}={hash}", r.reference_id),
            None => format!("{}=missing", r.reference_id),
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn format_evidence_refs_cell(refs: &[EvidenceReference]) -> String {
    refs.iter()
        .map(|r| match r.kind {
            EvidenceReferenceKind::Collected => {
                let res = r.resource_id.as_deref().unwrap_or("-");
                let at = r
                    .collected_at
                    .map(|dt| dt.to_rfc3339())
                    .unwrap_or_else(|| "-".to_string());
                format!(
                    "{} (collected:{} via {} resource={} status={} at={})",
                    r.reference_id, r.evidence_type, r.source, res, r.collection_status, at
                )
            }
            EvidenceReferenceKind::Manual => {
                let title = r.title.as_deref().unwrap_or("-");
                let exp = r
                    .expires_at
                    .map(|dt| format!(" expires={}", dt.to_rfc3339()))
                    .unwrap_or_default();
                let by = r.submitted_by.as_deref().unwrap_or("-");
                let att = r.attestation.as_deref().unwrap_or("");
                format!(
                    "{} (manual:{} ref={} status={}{} attested_by={} attestation=\"{}\")",
                    r.reference_id, title, r.source, r.collection_status, exp, by, att
                )
            }
            EvidenceReferenceKind::Unresolved => {
                format!("{} (unresolved:missing)", r.reference_id)
            }
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// How a row's status was reached, so a manual-attestation pass is
/// never read as a collected-evidence pass.
fn pass_basis(row: &AuditReportRow) -> &'static str {
    if row.finding.status != "pass" {
        return "not_passing";
    }
    if row
        .evidence_references
        .iter()
        .any(|e| e.kind == EvidenceReferenceKind::Manual && !e.expired)
    {
        "manual_attestation"
    } else if row
        .evidence_references
        .iter()
        .any(|e| e.kind == EvidenceReferenceKind::Collected)
    {
        "collected_evidence"
    } else {
        "other"
    }
}

pub fn render_csv_report(report: &AuditReportData) -> Result<String, String> {
    let mut wtr = csv::Writer::from_writer(Vec::new());
    wtr.write_record([
        "finding_id",
        "framework",
        "framework_version",
        "control_id",
        "control_title",
        "severity",
        "resource_id",
        "status",
        "reason",
        "remediation",
        "owner_user_id",
        "triage_note",
        "first_seen",
        "last_seen",
        "evidence_ids",
        "owner_name",
        "citations",
        "evidence_hashes",
        "evidence_refs",
        "pass_basis",
        "is_unevaluated",
        "due_date",
        "remediation_status",
        "remediation_reason",
        "decision_review_date",
    ])
    .map_err(|e| format!("CSV header error: {e}"))?;

    for row in &report.rows {
        let f = &row.finding;
        wtr.write_record([
            neutralize_csv_cell(&f.id),
            neutralize_csv_cell(&f.framework),
            neutralize_csv_cell(&f.framework_version),
            neutralize_csv_cell(&f.control_id),
            neutralize_csv_cell(&f.control_title),
            neutralize_csv_cell(&f.severity),
            neutralize_csv_cell(&f.resource_id),
            neutralize_csv_cell(&f.status),
            neutralize_csv_cell(&f.reason),
            neutralize_csv_cell(&f.remediation),
            neutralize_csv_cell(f.owner_user_id.as_deref().unwrap_or("")),
            neutralize_csv_cell(&f.triage_note),
            neutralize_csv_cell(&f.first_seen.to_rfc3339()),
            neutralize_csv_cell(&f.last_seen.to_rfc3339()),
            neutralize_csv_cell(&f.evidence_ids.join(",")),
            neutralize_csv_cell(row.owner_name.as_deref().unwrap_or("")),
            neutralize_csv_cell(&format_citations_cell(&row.citations)),
            neutralize_csv_cell(&format_evidence_hashes_cell(&row.evidence_references)),
            neutralize_csv_cell(&format_evidence_refs_cell(&row.evidence_references)),
            neutralize_csv_cell(pass_basis(row)),
            neutralize_csv_cell(if row.is_unevaluated { "true" } else { "false" }),
            neutralize_csv_cell(f.due_date.as_deref().unwrap_or("")),
            neutralize_csv_cell(&f.remediation_status),
            neutralize_csv_cell(&f.remediation_reason),
            neutralize_csv_cell(f.decision_review_date.as_deref().unwrap_or("")),
        ])
        .map_err(|e| format!("CSV row write error: {e}"))?;
    }

    let bytes = wtr
        .into_inner()
        .map_err(|e| format!("CSV finalize error: {e}"))?;
    String::from_utf8(bytes).map_err(|e| format!("CSV UTF-8 error: {e}"))
}

fn validate_export_format(format: &str) -> Result<String, String> {
    let fmt = format.trim().to_ascii_lowercase();
    if fmt != "csv" && fmt != "json" && fmt != "pdf" {
        return Err(format!(
            "Unsupported export format '{format}', expected csv, json, or pdf"
        ));
    }
    Ok(fmt)
}

/// Render export bytes from already-loaded report data. This is the
/// expensive part (PDF layout especially) and needs no database
/// access, so callers must run it without holding a connection.
fn render_export_content(
    report: &AuditReportData,
    fmt: &str,
    id: &str,
    scope: &TenantScope,
    now: &str,
) -> Result<(String, String, i64), String> {
    if report.rows.is_empty() {
        return Err(
            "No rows match this export scope, so no report was generated. Check the framework and status scope, or evaluate controls first."
                .to_string(),
        );
    }
    if fmt == "csv" {
        let csv_str = render_csv_report(report)?;
        let mut hasher = Sha256::new();
        hasher.update(csv_str.as_bytes());
        Ok((
            csv_str,
            hex::encode(hasher.finalize()),
            report.rows.len() as i64,
        ))
    } else if fmt == "pdf" {
        let pdf = render_pdf_report(report, id)?;
        let mut hasher = Sha256::new();
        hasher.update(&pdf.bytes);
        let raw_checksum = hex::encode(hasher.finalize());
        let encoded = BASE64_STANDARD.encode(&pdf.bytes);
        Ok((encoded, raw_checksum, report.rows.len() as i64))
    } else {
        // JSON tells the same story as PDF and CSV: metadata, summaries,
        // every row including unevaluated controls, citations, resolved
        // evidence references and the evidence appendix. The flat
        // `findings` list stays for older consumers, now covering all
        // rows so its count matches the other formats.
        let count = report.rows.len() as i64;
        let rows: Vec<Value> = report
            .rows
            .iter()
            .map(|r| {
                json!({
                    "finding": r.finding,
                    "is_unevaluated": r.is_unevaluated,
                    "owner_name": r.owner_name,
                    "citations": r.citations,
                    "evidence_references": r.evidence_references,
                    "pass_basis": pass_basis(r),
                })
            })
            .collect();
        let manual_passes: Vec<Value> = report
            .rows
            .iter()
            .filter(|r| pass_basis(r) == "manual_attestation")
            .map(|r| {
                let ev = r
                    .evidence_references
                    .iter()
                    .find(|e| e.kind == EvidenceReferenceKind::Manual);
                json!({
                    "control_id": r.finding.control_id,
                    "framework": r.finding.framework,
                    "pass_basis": "manual_attestation",
                    "evidence_title": ev.and_then(|e| e.title.clone()),
                    "attested_by": ev.and_then(|e| e.submitted_by.clone()),
                    "attestation": ev.and_then(|e| e.attestation.clone()),
                    "expires_at": ev.and_then(|e| e.expires_at).map(|d| d.to_rfc3339()),
                })
            })
            .collect();
        let payload = json!({
            "exported_at": now,
            "org_id": scope.org_id,
            "entity_id": scope.entity_id,
            "count": count,
            "metadata": report.metadata,
            "framework_summaries": report.framework_summaries,
            "overall_posture_score": report.overall_posture_score,
            "total_controls": report.total_controls,
            "passing_controls": report.passing_controls,
            "manual_passing_controls": report.manual_passing_controls,
            "accepted_risk_count": report.accepted_risk_count,
            "false_positive_count": report.false_positive_count,
            "excluded_control_count": report.excluded_control_count,
            "readiness": report_readiness(report),
            "manual_evidence_passes": manual_passes,
            "rows": rows,
            "evidence_appendix": report.evidence_appendix,
            "findings": report.rows.iter().map(|r| &r.finding).collect::<Vec<_>>(),
        });
        let json_str = serde_json::to_string_pretty(&payload)
            .map_err(|e| format!("JSON serialize error: {e}"))?;
        let mut hasher = Sha256::new();
        hasher.update(json_str.as_bytes());
        Ok((json_str, hex::encode(hasher.finalize()), count))
    }
}

#[allow(clippy::too_many_arguments)]
fn persist_export(
    conn: &Connection,
    scope: &TenantScope,
    actor: &str,
    fmt: &str,
    framework: Option<&str>,
    status: Option<&str>,
    id: &str,
    now: &str,
    content: String,
    checksum: String,
    row_count: i64,
) -> Result<ExportRow, String> {
    let scope_val = json!({
        "framework": framework,
        "status": status,
    });
    let scope_str = serde_json::to_string(&scope_val).unwrap_or_else(|_| "{}".to_string());
    purge_expired_exports(conn, scope, Utc::now())?;

    conn.execute(
        "INSERT INTO exports (id, org_id, entity_id, scope, format, status, created_by, checksum, row_count, content, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, 'ready', ?6, ?7, ?8, ?9, ?10)",
        params![
            id,
            &scope.org_id,
            &scope.entity_id,
            &scope_str,
            fmt,
            actor,
            &checksum,
            row_count,
            &content,
            now
        ],
    )
    .map_err(|e| format!("Failed saving export row: {e}"))?;

    append_audit_event(
        conn,
        &scope.org_id,
        Some(&scope.entity_id),
        actor,
        "export.create",
        id,
        json!({"format": fmt, "row_count": row_count, "checksum": checksum}),
    )?;

    Ok(ExportRow {
        id: id.to_string(),
        scope: Value::Object(scope_val.as_object().cloned().unwrap_or_default()),
        format: fmt.to_string(),
        status: "ready".to_string(),
        created_by: actor.to_string(),
        checksum,
        row_count,
        content,
        created_at: parse_dt(now),
    })
}

pub fn generate_export(
    conn: &Connection,
    scope: &TenantScope,
    actor: &str,
    format: &str,
    framework: Option<&str>,
    status: Option<&str>,
) -> Result<ExportRow, String> {
    let fmt = validate_export_format(format)?;
    let report = build_audit_report_data(conn, scope, actor, framework, status)?;
    let now = now_iso();
    let id = Uuid::new_v4().to_string();
    let (content, checksum, row_count) = render_export_content(&report, &fmt, &id, scope, &now)?;
    persist_export(
        conn, scope, actor, &fmt, framework, status, &id, &now, content, checksum, row_count,
    )
}

/// Export generation that never holds a database connection while
/// rendering (issue #130): load the report data on one pooled
/// connection, release it, render CSV/JSON/PDF with no connection
/// held, then check a connection out again only to persist the
/// result. Dashboard reads and writes proceed throughout the render.
pub fn generate_export_pooled(
    db: &crate::db::Database,
    scope: &TenantScope,
    actor: &str,
    format: &str,
    framework: Option<&str>,
    status: Option<&str>,
) -> Result<ExportRow, String> {
    let fmt = validate_export_format(format)?;
    let report = {
        let conn = db.lock();
        build_audit_report_data(&conn, scope, actor, framework, status)?
    };
    let now = now_iso();
    let id = Uuid::new_v4().to_string();
    let (content, checksum, row_count) = render_export_content(&report, &fmt, &id, scope, &now)?;
    let conn = db.lock();
    persist_export(
        &conn, scope, actor, &fmt, framework, status, &id, &now, content, checksum, row_count,
    )
}
