// SPDX-License-Identifier: AGPL-3.0-or-later
//! Per-framework posture summaries and their daily history.
//!
//! A snapshot is one row per tenant, framework and UTC day. Re-evaluating on
//! the same day overwrites that day's row, so the table grows by at most
//! `frameworks x days` and a trend line never has two points for one date.

use std::collections::BTreeMap;

use chrono::{DateTime, NaiveDate, Utc};
use rusqlite::{Connection, params};
use serde::Serialize;
use uuid::Uuid;

use crate::db::{FindingRow, TenantScope};

/// Maximum validity window for an accepted-risk or false-positive review date
/// (matches `MAX_MANUAL_EVIDENCE_DAYS`).
pub const MAX_DECISION_REVIEW_DAYS: i64 = 366;

/// Returns true when a persisted `pass` finding has backing evidence that has
/// expired or exceeded `max_evidence_age_hours` at `now`.
pub fn is_evidence_expired(
    status: &str,
    evidence_expires_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> bool {
    status == "pass" && evidence_expires_at.is_some_and(|exp| exp <= now)
}

/// Effective status on the read path: a `pass` backed by expired evidence is
/// immediately degraded to `unknown`, never shown as `pass`.
pub fn effective_finding_status(
    status: &str,
    evidence_expires_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> &str {
    if is_evidence_expired(status, evidence_expires_at, now) {
        "unknown"
    } else {
        status
    }
}

/// Mutates a `FindingRow` in place if its backing evidence has expired,
/// degrading `pass` to `unknown` with an explicit audit-safe reason.
pub fn apply_read_path_expiry(finding: &mut FindingRow, now: DateTime<Utc>) -> bool {
    if let Some(exp) = finding.evidence_expires_at
        && finding.status == "pass"
        && exp <= now
    {
        finding.status = "unknown".to_string();
        let prev = finding.reason.trim();
        finding.reason = if prev.is_empty() {
            format!(
                "Evidence expired at {} — control is unknown until fresh evidence is collected or re-attested.",
                exp.to_rfc3339()
            )
        } else {
            format!(
                "Evidence expired at {} — control is unknown until fresh evidence is collected or re-attested. (Prior verdict: {})",
                exp.to_rfc3339(),
                prev
            )
        };
        return true;
    }
    false
}

/// Whether an `accepted_risk` or `false_positive` decision is currently active
/// at `today_utc`. Decisions without a review date or whose review date has
/// passed automatically return to the posture denominator.
pub fn is_risk_decision_active(
    remediation_status: &str,
    decision_review_date: Option<&str>,
    today_utc: NaiveDate,
) -> bool {
    if !matches!(remediation_status, "accepted_risk" | "false_positive") {
        return false;
    }
    decision_review_date
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| NaiveDate::parse_from_str(s, "%Y-%m-%d").ok())
        .is_some_and(|d| d >= today_utc)
}

#[derive(Debug, Clone, Serialize)]
pub struct FrameworkSummary {
    pub framework: String,
    pub framework_version: String,
    /// Controls counted in the posture denominator: catalog controls
    /// minus those whose only findings are accepted risks or false
    /// positives.
    pub control_count: usize,
    /// Every catalog control in the framework, denominator or not.
    pub catalog_control_count: usize,
    pub pass_count: usize,
    pub fail_count: usize,
    pub partial_count: usize,
    pub unknown_count: usize,
    /// Controls kept out of the denominator by an accepted-risk or
    /// false-positive decision on every finding they have.
    pub excluded_control_count: usize,
    /// False when the workspace applied applicability answers that
    /// judge this framework unlikely to apply: it stays listed (so
    /// filters and findings remain reachable) but contributes nothing
    /// to the overall posture denominator.
    pub applicable: bool,
    pub posture_score: f64,
}

/// Frameworks the workspace's applied applicability answers judge
/// unlikely to apply. Empty when no answers were applied. Tolerates a
/// database created before the applicability_answers table existed.
pub fn applicability_excluded_frameworks(
    conn: &Connection,
    org_id: &str,
    entity_id: &str,
) -> Vec<String> {
    let has_table: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'applicability_answers')",
            [],
            |r| r.get::<_, i64>(0),
        )
        .map(|v| v != 0)
        .unwrap_or(false);
    if !has_table {
        return Vec::new();
    }
    let raw: Option<String> = conn
        .query_row(
            "SELECT excluded_frameworks_json FROM applicability_answers WHERE org_id = ?1 AND entity_id = ?2",
            params![org_id, entity_id],
            |r| r.get(0),
        )
        .ok();
    raw.and_then(|v| serde_json::from_str::<Vec<String>>(&v).ok())
        .unwrap_or_default()
}

/// One framework's posture on one UTC day.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct PostureHistoryPoint {
    pub date: String,
    pub framework: String,
    pub framework_version: String,
    pub control_count: usize,
    pub pass_count: usize,
    pub fail_count: usize,
    pub partial_count: usize,
    pub unknown_count: usize,
    pub posture_score: f64,
}

/// All frameworks combined on one UTC day.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct OverallPosturePoint {
    pub date: String,
    pub control_count: usize,
    pub pass_count: usize,
    pub posture_score: f64,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct PostureHistory {
    pub from: String,
    pub to: String,
    pub frameworks: Vec<String>,
    pub points: Vec<PostureHistoryPoint>,
    pub overall: Vec<OverallPosturePoint>,
}

/// Share of passing controls as a percentage rounded to one decimal place.
pub fn posture_score(pass: usize, total: usize) -> f64 {
    if total == 0 {
        return 0.0;
    }
    ((pass as f64) * 100.0 / (total as f64) * 10.0).round() / 10.0
}

/// Current posture per framework for a tenant. A control with no finding, or
/// with any unknown finding and no failing one, counts as unknown, never pass.
///
/// Returns the summaries plus total controls and total passing controls.
pub fn compute_frameworks_summary(
    conn: &Connection,
    org_id: &str,
    entity_id: &str,
) -> Result<(Vec<FrameworkSummary>, usize, usize), String> {
    compute_frameworks_summary_filtered(conn, org_id, entity_id, None)
}

/// As above, restricted to `framework_filter` when present
/// (Enterprise per-client framework assignment). Controls and
/// findings outside the client's assigned frameworks are not that
/// client's posture and are excluded entirely.
pub fn compute_frameworks_summary_filtered(
    conn: &Connection,
    org_id: &str,
    entity_id: &str,
    framework_filter: Option<&[String]>,
) -> Result<(Vec<FrameworkSummary>, usize, usize), String> {
    // One aggregate query (#145): findings are first merged per control
    // with the worst-status-wins rule (fail > partial > unknown > pass,
    // missing finding = unknown), then counted per framework, so the
    // overview no longer loads every control and finding row into Rust.
    // A control whose findings all carry an accepted-risk or
    // false-positive decision (#143) leaves the denominator entirely
    // (counted in excluded_control_count, still in the catalog count);
    // one still-open finding keeps it in. Frameworks the applied
    // applicability answers judge unlikely to apply stay listed with
    // applicable = false and contribute nothing to the totals.
    let has_col = |name: &str| -> bool {
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('findings') WHERE name = ?1)",
            params![name],
            |r| r.get::<_, i64>(0),
        )
        .map(|v| v != 0)
        .unwrap_or(false)
    };
    let has_remediation = has_col("remediation_status");
    let has_expiry = has_col("evidence_expires_at");
    let has_review_date = has_col("decision_review_date");
    let has_stale = has_col("stale_at");

    let now = Utc::now();
    let now_iso = now.to_rfc3339();
    let today_utc = now.date_naive().format("%Y-%m-%d").to_string();

    let remediation = if has_remediation {
        "COALESCE(remediation_status, 'open')"
    } else {
        "'open'"
    };
    let mut where_sql = String::new();
    let mut args: Vec<rusqlite::types::Value> = Vec::new();

    // Effective status degrades stale `pass` rows to `unknown` on every read.
    let eff_status = if has_expiry {
        args.push(now_iso.clone().into());
        "CASE WHEN status = 'pass' AND evidence_expires_at IS NOT NULL AND evidence_expires_at <= ? THEN 'unknown' ELSE status END"
    } else {
        "status"
    };
    // An accepted-risk or false-positive decision excludes a control from the
    // denominator only while its mandatory review date is still valid (>= today).
    let decided = if has_remediation && has_review_date {
        args.push(today_utc.into());
        format!(
            "({remediation} IN ('accepted_risk', 'false_positive') AND decision_review_date IS NOT NULL AND decision_review_date >= ?)"
        )
    } else {
        format!("{remediation} IN ('accepted_risk', 'false_positive')")
    };

    args.push(org_id.to_string().into());
    args.push(entity_id.to_string().into());
    let active_filter = if has_stale {
        " AND stale_at IS NULL"
    } else {
        ""
    };

    if let Some(allowed) = framework_filter {
        if allowed.is_empty() {
            return Ok((Vec::new(), 0, 0));
        }
        let marks = vec!["?"; allowed.len()].join(", ");
        where_sql = format!(" WHERE c.framework IN ({marks})");
        args.extend(allowed.iter().cloned().map(rusqlite::types::Value::from));
    }
    let sql = format!(
        "SELECT c.framework, c.framework_version, COUNT(*) AS catalog,
                SUM(CASE WHEN COALESCE(f.excluded, 0) = 0 THEN 1 ELSE 0 END),
                SUM(CASE WHEN f.merged = 'pass' THEN 1 ELSE 0 END),
                SUM(CASE WHEN f.merged = 'fail' THEN 1 ELSE 0 END),
                SUM(CASE WHEN f.merged = 'partial' THEN 1 ELSE 0 END),
                SUM(CASE WHEN COALESCE(f.excluded, 0) = 0
                          AND COALESCE(f.merged, 'unknown') NOT IN ('pass', 'fail', 'partial')
                         THEN 1 ELSE 0 END),
                SUM(COALESCE(f.excluded, 0))
         FROM controls AS c
         LEFT JOIN (
             SELECT framework, control_id,
                    CASE WHEN SUM(CASE WHEN is_decided THEN 0 ELSE 1 END) = 0
                         THEN 1 ELSE 0 END AS excluded,
                    CASE
                        WHEN SUM(CASE WHEN NOT is_decided AND eff_status = 'fail'
                                      THEN 1 ELSE 0 END) > 0 THEN 'fail'
                        WHEN SUM(CASE WHEN NOT is_decided AND eff_status = 'partial'
                                      THEN 1 ELSE 0 END) > 0 THEN 'partial'
                        WHEN SUM(CASE WHEN NOT is_decided
                                       AND eff_status NOT IN ('pass', 'fail', 'partial')
                                      THEN 1 ELSE 0 END) > 0 THEN 'unknown'
                        WHEN SUM(CASE WHEN NOT is_decided THEN 1 ELSE 0 END) > 0
                            THEN 'pass'
                    END AS merged
             FROM (
                 SELECT framework, control_id,
                        {eff_status} AS eff_status,
                        ({decided}) AS is_decided
                 FROM findings
                 WHERE org_id = ? AND entity_id = ?{active_filter}
             )
             GROUP BY framework, control_id
         ) AS f ON f.framework = c.framework AND f.control_id = c.control_id
         {where_sql}
         GROUP BY c.framework, c.framework_version
         ORDER BY c.framework, c.framework_version"
    );
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| format!("Failed querying framework posture: {e}"))?;
    let rows = stmt
        .query_map(rusqlite::params_from_iter(args.iter()), |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, i64>(6)?,
                r.get::<_, i64>(7)?,
                r.get::<_, i64>(8)?,
            ))
        })
        .map_err(|e| format!("Failed mapping framework posture: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("Failed collecting framework posture: {e}"))?;
    drop(stmt);

    let excluded_frameworks = applicability_excluded_frameworks(conn, org_id, entity_id);
    let mut total_controls = 0usize;
    let mut total_pass_controls = 0usize;
    let mut out = Vec::new();
    for (framework, framework_version, catalog, total, pass, fail, partial, unknown, excluded) in
        rows
    {
        let total = total.max(0) as usize;
        let pass = pass.max(0) as usize;
        let applicable = !excluded_frameworks.iter().any(|e| e == &framework);
        if applicable {
            total_controls += total;
            total_pass_controls += pass;
        }
        out.push(FrameworkSummary {
            framework,
            framework_version,
            control_count: total,
            catalog_control_count: catalog.max(0) as usize,
            pass_count: pass,
            fail_count: fail.max(0) as usize,
            partial_count: partial.max(0) as usize,
            unknown_count: unknown.max(0) as usize,
            excluded_control_count: excluded.max(0) as usize,
            applicable,
            posture_score: posture_score(pass, total),
        });
    }
    Ok((out, total_controls, total_pass_controls))
}

/// Stores today's posture for every framework the tenant has controls for.
/// Returns how many framework rows were written.
pub fn record_posture_snapshot(
    conn: &Connection,
    scope: &TenantScope,
    at: DateTime<Utc>,
) -> Result<usize, String> {
    record_posture_snapshot_filtered(conn, scope, at, None)
}

pub fn record_posture_snapshot_filtered(
    conn: &Connection,
    scope: &TenantScope,
    at: DateTime<Utc>,
    framework_filter: Option<&[String]>,
) -> Result<usize, String> {
    let (frameworks, _, _) = compute_frameworks_summary_filtered(
        conn,
        &scope.org_id,
        &scope.entity_id,
        framework_filter,
    )?;
    let date = at.date_naive().format("%Y-%m-%d").to_string();
    let recorded_at = at.to_rfc3339();

    for fw in frameworks.iter().filter(|fw| fw.applicable) {
        conn.execute(
            "INSERT INTO posture_snapshots (
                id, org_id, entity_id, snapshot_date, framework, framework_version,
                control_count, pass_count, fail_count, partial_count, unknown_count,
                posture_score, recorded_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
             ON CONFLICT(org_id, entity_id, framework, framework_version, snapshot_date) DO UPDATE SET
                control_count = excluded.control_count,
                pass_count = excluded.pass_count,
                fail_count = excluded.fail_count,
                partial_count = excluded.partial_count,
                unknown_count = excluded.unknown_count,
                posture_score = excluded.posture_score,
                recorded_at = excluded.recorded_at",
            params![
                Uuid::new_v4().to_string(),
                &scope.org_id,
                &scope.entity_id,
                &date,
                &fw.framework,
                &fw.framework_version,
                fw.control_count as i64,
                fw.pass_count as i64,
                fw.fail_count as i64,
                fw.partial_count as i64,
                fw.unknown_count as i64,
                fw.posture_score,
                &recorded_at,
            ],
        )
        .map_err(|e| format!("Failed storing posture snapshot: {e}"))?;
    }

    // A framework that was removed (pack uninstalled) or re-versioned earlier
    // today must not linger in today's row set.
    let mut stale_stmt = conn
        .prepare(
            "SELECT id, framework, framework_version FROM posture_snapshots
             WHERE org_id = ?1 AND entity_id = ?2 AND snapshot_date = ?3",
        )
        .map_err(|e| format!("Failed reading today's posture snapshots: {e}"))?;
    let todays: Vec<(String, String, String)> = stale_stmt
        .query_map(params![&scope.org_id, &scope.entity_id, &date], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .map_err(|e| format!("Failed mapping today's posture snapshots: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("Failed collecting today's posture snapshots: {e}"))?;
    drop(stale_stmt);
    for (id, framework, version) in todays {
        let still_present = frameworks
            .iter()
            .any(|f| f.applicable && f.framework == framework && f.framework_version == version);
        if !still_present {
            conn.execute("DELETE FROM posture_snapshots WHERE id = ?1", params![&id])
                .map_err(|e| format!("Failed pruning stale posture snapshot: {e}"))?;
        }
    }

    Ok(frameworks.iter().filter(|fw| fw.applicable).count())
}

/// Snapshots between two dates, both inclusive, oldest first. `framework`
/// narrows the result to one framework; `overall` is then that framework only.
pub fn load_posture_history(
    conn: &Connection,
    scope: &TenantScope,
    from: NaiveDate,
    to: NaiveDate,
    framework: Option<&str>,
) -> Result<PostureHistory, String> {
    let from_s = from.format("%Y-%m-%d").to_string();
    let to_s = to.format("%Y-%m-%d").to_string();

    let mut stmt = conn
        .prepare(
            "SELECT snapshot_date, framework, framework_version, control_count, pass_count,
                    fail_count, partial_count, unknown_count, posture_score
             FROM posture_snapshots
             WHERE org_id = ?1 AND entity_id = ?2 AND snapshot_date >= ?3 AND snapshot_date <= ?4
             ORDER BY snapshot_date, framework, framework_version",
        )
        .map_err(|e| format!("Failed querying posture history: {e}"))?;
    let rows: Vec<PostureHistoryPoint> = stmt
        .query_map(
            params![&scope.org_id, &scope.entity_id, &from_s, &to_s],
            |r| {
                Ok(PostureHistoryPoint {
                    date: r.get(0)?,
                    framework: r.get(1)?,
                    framework_version: r.get(2)?,
                    control_count: r.get::<_, i64>(3)?.max(0) as usize,
                    pass_count: r.get::<_, i64>(4)?.max(0) as usize,
                    fail_count: r.get::<_, i64>(5)?.max(0) as usize,
                    partial_count: r.get::<_, i64>(6)?.max(0) as usize,
                    unknown_count: r.get::<_, i64>(7)?.max(0) as usize,
                    posture_score: r.get(8)?,
                })
            },
        )
        .map_err(|e| format!("Failed mapping posture history: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("Failed collecting posture history: {e}"))?;

    let wanted = framework.map(str::trim).filter(|f| !f.is_empty());
    let points: Vec<PostureHistoryPoint> = rows
        .into_iter()
        .filter(|p| wanted.is_none_or(|w| p.framework == w))
        .collect();

    let mut frameworks: Vec<String> = points.iter().map(|p| p.framework.clone()).collect();
    frameworks.sort();
    frameworks.dedup();

    let excluded = if wanted.is_none() {
        applicability_excluded_frameworks(conn, &scope.org_id, &scope.entity_id)
    } else {
        Vec::new()
    };
    let mut by_date: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for p in points
        .iter()
        .filter(|p| !excluded.iter().any(|e| e == &p.framework))
    {
        let entry = by_date.entry(p.date.clone()).or_insert((0, 0));
        entry.0 += p.control_count;
        entry.1 += p.pass_count;
    }
    let overall = by_date
        .into_iter()
        .map(|(date, (total, pass))| OverallPosturePoint {
            date,
            control_count: total,
            pass_count: pass,
            posture_score: posture_score(pass, total),
        })
        .collect();

    Ok(PostureHistory {
        from: from_s,
        to: to_s,
        frameworks,
        points,
        overall,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn at(secs: i64) -> DateTime<Utc> {
        Utc.timestamp_opt(secs, 0).unwrap()
    }

    #[test]
    fn evidence_expiring_exactly_now_degrades_pass_to_unknown() {
        let now = at(1_800_000_000);
        assert!(is_evidence_expired("pass", Some(now), now));
        assert_eq!(effective_finding_status("pass", Some(now), now), "unknown");
    }

    #[test]
    fn evidence_expiring_one_second_from_now_keeps_pass() {
        let now = at(1_800_000_000);
        let expiry = at(1_800_000_001);
        assert!(!is_evidence_expired("pass", Some(expiry), now));
        assert_eq!(effective_finding_status("pass", Some(expiry), now), "pass");
    }

    #[test]
    fn expiry_never_rewrites_non_pass_or_missing_expiry() {
        let now = at(1_800_000_000);
        let past = at(1_799_999_999);
        for status in ["fail", "partial", "unknown"] {
            assert!(!is_evidence_expired(status, Some(past), now));
            assert_eq!(effective_finding_status(status, Some(past), now), status);
        }
        assert!(!is_evidence_expired("pass", None, now));
        assert_eq!(effective_finding_status("pass", None, now), "pass");
    }

    #[test]
    fn risk_decision_is_active_through_its_review_date_only() {
        let today = NaiveDate::from_ymd_opt(2027, 1, 15).unwrap();
        assert!(is_risk_decision_active(
            "accepted_risk",
            Some("2027-01-15"),
            today
        ));
        assert!(!is_risk_decision_active(
            "accepted_risk",
            Some("2027-01-14"),
            today
        ));
        assert!(!is_risk_decision_active("false_positive", None, today));
        assert!(!is_risk_decision_active(
            "false_positive",
            Some("not-a-date"),
            today
        ));
        assert!(!is_risk_decision_active("open", Some("2027-02-01"), today));
    }
}
