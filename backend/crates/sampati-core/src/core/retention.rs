// SPDX-License-Identifier: AGPL-3.0-or-later
//! Retention and pruning (issue #145).
//!
//! Before this, nothing was ever pruned: a year of scheduled
//! collection meant a year of evidence rows, finding history, posture
//! snapshots, exports and webhook events, and the database only grew.
//! The worker now runs this once a day (and once shortly after
//! startup) with the policy from settings:
//!
//! | Data | Default | Rule |
//! | --- | --- | --- |
//! | Collected evidence | 365 days | Older rows pruned, but the latest record per type/resource is always kept, however old |
//! | Finding history | 365 days | Older rows pruned |
//! | Posture snapshots | 730 days | Older rows pruned |
//! | Finished job runs | 90 days | Older terminal rows pruned |
//! | Exports | 90 days | Existing export expiry, now also enforced globally by the worker |
//! | Webhook deliveries/events | 30 days | Terminal deliveries and orphaned events pruned |
//! | Audit events | never | Append-only hash chain; pruning would break verification |
//! | Manual evidence | never | Attested compliance documents; expiry is a control state, not a deletion rule |
//!
//! Setting a period to 0 keeps that data forever. Each run deletes a
//! bounded batch per table so a first run on a large database cannot
//! hold the write lock for minutes; the next daily run continues.
//! Every run that prunes anything records a `retention.prune` audit
//! event per affected organisation with the counts, so evidence
//! deletion is itself part of the audit record.
//!
//! Evidence rows are protected by immutability triggers. Pruning is
//! the one sanctioned exception: inside the prune transaction the
//! triggers are dropped, the bounded delete runs, and the triggers
//! are recreated before commit. A crash mid-transaction rolls the
//! whole thing back, triggers included. The update trigger must drop
//! too, because deleting a row nulls `supersedes_id` on its successor
//! through the foreign key, which counts as an update.

use chrono::{DateTime, Duration, Utc};
use rusqlite::{Connection, params};
use serde::Serialize;
use serde_json::json;

use crate::config::Settings;
use crate::core::audit::append_audit_event;
use crate::core::exporters::EXPORT_RETENTION_DAYS;

/// Terminal webhook records are kept this long (matches the webhook
/// worker's own pruning).
pub const WEBHOOK_RETENTION_DAYS: i64 = 30;

/// Upper bound on rows deleted per table per run.
pub const MAX_PRUNE_BATCH: i64 = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetentionPolicy {
    pub evidence_days: i64,
    pub finding_history_days: i64,
    pub posture_days: i64,
    pub job_days: i64,
}

impl RetentionPolicy {
    pub fn from_settings(settings: &Settings) -> Self {
        Self {
            evidence_days: settings.evidence_retention_days,
            finding_history_days: settings.finding_history_retention_days,
            posture_days: settings.posture_retention_days,
            job_days: settings.job_retention_days,
        }
    }
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            evidence_days: 365,
            finding_history_days: 365,
            posture_days: 730,
            job_days: 90,
        }
    }
}

#[derive(Debug, Default, Clone, Serialize, PartialEq, Eq)]
pub struct RetentionReport {
    pub evidence_pruned: usize,
    pub finding_history_pruned: usize,
    pub posture_pruned: usize,
    pub exports_pruned: usize,
    pub job_runs_pruned: usize,
    pub webhook_deliveries_pruned: usize,
    pub webhook_events_pruned: usize,
    pub revoked_tokens_pruned: usize,
}

impl RetentionReport {
    pub fn total(&self) -> usize {
        self.evidence_pruned
            + self.finding_history_pruned
            + self.posture_pruned
            + self.exports_pruned
            + self.job_runs_pruned
            + self.webhook_deliveries_pruned
            + self.webhook_events_pruned
            + self.revoked_tokens_pruned
    }
}

fn cutoff(now: DateTime<Utc>, days: i64) -> String {
    (now - Duration::days(days)).to_rfc3339()
}

/// Organisations with rows in `table` matching `where_sql` (which may
/// reference `?1` as the cutoff), for the audit record.
fn affected_orgs(
    conn: &Connection,
    table: &str,
    where_sql: &str,
    cutoff: &str,
) -> Result<Vec<String>, String> {
    let mut stmt = conn
        .prepare(&format!(
            "SELECT DISTINCT org_id FROM {table} WHERE {where_sql}"
        ))
        .map_err(|e| format!("Failed listing retention organisations: {e}"))?;
    let orgs = stmt
        .query_map(params![cutoff], |r| r.get::<_, String>(0))
        .map_err(|e| format!("Failed reading retention organisations: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("Failed collecting retention organisations: {e}"))?;
    Ok(orgs)
}

fn delete_bounded(
    conn: &Connection,
    table: &str,
    where_sql: &str,
    cutoff: &str,
) -> Result<usize, String> {
    conn.execute(
        &format!(
            "DELETE FROM {table} WHERE rowid IN (SELECT rowid FROM {table} WHERE {where_sql} LIMIT {MAX_PRUNE_BATCH})"
        ),
        params![cutoff],
    )
    .map_err(|e| format!("Failed pruning {table}: {e}"))
}

/// Run one retention pass. Safe to call repeatedly; each call prunes
/// at most [`MAX_PRUNE_BATCH`] rows per table.
pub fn prune_retention(
    conn: &Connection,
    policy: &RetentionPolicy,
    now: DateTime<Utc>,
) -> Result<RetentionReport, String> {
    let own_txn = conn.is_autocommit();
    if own_txn {
        conn.execute_batch("BEGIN IMMEDIATE;")
            .map_err(|e| format!("Failed starting retention transaction: {e}"))?;
    }
    let result = prune_retention_inner(conn, policy, now);
    if own_txn {
        match &result {
            Ok(_) => conn
                .execute_batch("COMMIT;")
                .map_err(|e| format!("Failed committing retention transaction: {e}"))?,
            Err(_) => {
                let _ = conn.execute_batch("ROLLBACK;");
            }
        }
    }
    result
}

fn prune_retention_inner(
    conn: &Connection,
    policy: &RetentionPolicy,
    now: DateTime<Utc>,
) -> Result<RetentionReport, String> {
    let mut report = RetentionReport::default();
    let mut orgs: Vec<String> = Vec::new();
    let mut note_orgs = |found: Vec<String>| {
        for org in found {
            if !orgs.contains(&org) {
                orgs.push(org);
            }
        }
    };

    // Collected evidence: older than the policy AND superseded by a
    // newer record for the same type/resource. The latest record is
    // never pruned, so evaluation and posture never lose their input
    // just because a connector stopped running.
    if policy.evidence_days > 0 {
        let cut = cutoff(now, policy.evidence_days);
        let candidate = "collected_at < ?1 AND EXISTS (
                SELECT 1 FROM evidence AS newer
                WHERE newer.org_id = evidence.org_id
                  AND newer.entity_id = evidence.entity_id
                  AND newer.evidence_type = evidence.evidence_type
                  AND newer.resource_id = evidence.resource_id
                  AND (newer.collected_at > evidence.collected_at
                       OR (newer.collected_at = evidence.collected_at
                           AND newer.created_at > evidence.created_at)
                       OR (newer.collected_at = evidence.collected_at
                           AND newer.created_at = evidence.created_at
                           AND newer.id > evidence.id))
            )";
        note_orgs(affected_orgs(conn, "evidence", candidate, &cut)?);
        conn.execute_batch(
            "DROP TRIGGER IF EXISTS trg_evidence_no_delete;
             DROP TRIGGER IF EXISTS trg_evidence_no_update;",
        )
        .map_err(|e| format!("Failed preparing evidence pruning: {e}"))?;
        let deleted = delete_bounded(conn, "evidence", candidate, &cut);
        // Recreate the immutability triggers even if the delete failed;
        // the surrounding transaction decides commit or rollback.
        let recreated = conn.execute_batch(
            "CREATE TRIGGER IF NOT EXISTS trg_evidence_no_update
             BEFORE UPDATE ON evidence
             BEGIN
                 SELECT RAISE(ABORT, 'evidence table is immutable and append-only');
             END;
             CREATE TRIGGER IF NOT EXISTS trg_evidence_no_delete
             BEFORE DELETE ON evidence
             BEGIN
                 SELECT RAISE(ABORT, 'evidence table is immutable and append-only');
             END;",
        );
        report.evidence_pruned = deleted?;
        recreated.map_err(|e| format!("Failed restoring evidence triggers: {e}"))?;
    }

    if policy.finding_history_days > 0 {
        let cut = cutoff(now, policy.finding_history_days);
        note_orgs(affected_orgs(
            conn,
            "finding_history",
            "created_at < ?1",
            &cut,
        )?);
        report.finding_history_pruned =
            delete_bounded(conn, "finding_history", "created_at < ?1", &cut)?;
    }

    if policy.posture_days > 0 {
        let cut_date = (now - Duration::days(policy.posture_days))
            .format("%Y-%m-%d")
            .to_string();
        note_orgs(affected_orgs(
            conn,
            "posture_snapshots",
            "snapshot_date < ?1",
            &cut_date,
        )?);
        // Pruning old snapshots is not a posture change: suppress the
        // webhook delete trigger for this transaction so subscribers
        // are not told a framework was "removed" every retention run.
        // Keep the recreated trigger in sync with db/scale_v13.sql.
        conn.execute_batch("DROP TRIGGER IF EXISTS trg_webhook_posture_delete;")
            .map_err(|e| format!("Failed preparing posture pruning: {e}"))?;
        let deleted = delete_bounded(conn, "posture_snapshots", "snapshot_date < ?1", &cut_date);
        let recreated = conn.execute_batch(
            "CREATE TRIGGER IF NOT EXISTS trg_webhook_posture_delete AFTER DELETE ON posture_snapshots
             WHEN EXISTS (
                 SELECT 1 FROM webhook_subscriptions AS s
                 WHERE s.org_id = OLD.org_id AND s.entity_id = OLD.entity_id AND s.enabled = 1
                   AND EXISTS (SELECT 1 FROM json_each(s.events_json) WHERE value = 'posture.changed')
             )
             BEGIN
                 INSERT INTO webhook_events (id, org_id, entity_id, event_type, payload_json, created_at)
                 SELECT x.id, OLD.org_id, OLD.entity_id, 'posture.changed',
                     json_object('id', x.id, 'type', 'posture.changed', 'created_at', x.at,
                         'data', json_object('framework', OLD.framework,
                             'framework_version', OLD.framework_version, 'removed', 1)), x.at
                 FROM (SELECT lower(hex(randomblob(16))) AS id,
                     strftime('%Y-%m-%dT%H:%M:%fZ', 'now') AS at) AS x;
             END;",
        );
        report.posture_pruned = deleted?;
        recreated.map_err(|e| format!("Failed restoring posture webhook trigger: {e}"))?;
    }

    if policy.job_days > 0 {
        let cut = cutoff(now, policy.job_days);
        let candidate =
            "status IN ('succeeded', 'failed') AND finished_at IS NOT NULL AND finished_at < ?1";
        note_orgs(affected_orgs(conn, "job_runs", candidate, &cut)?);
        report.job_runs_pruned = delete_bounded(conn, "job_runs", candidate, &cut)?;
    }

    // Exports already expired on access; the worker enforces the same
    // window globally so exports of tenants nobody opens still go.
    {
        let cut = cutoff(now, EXPORT_RETENTION_DAYS);
        note_orgs(affected_orgs(conn, "exports", "created_at <= ?1", &cut)?);
        report.exports_pruned = delete_bounded(conn, "exports", "created_at <= ?1", &cut)?;
    }

    // Webhook terminal deliveries and events nobody will read again.
    {
        let cut = cutoff(now, WEBHOOK_RETENTION_DAYS);
        conn.execute(
            "DELETE FROM webhook_attempts WHERE delivery_id IN (
                 SELECT id FROM webhook_deliveries
                 WHERE status IN ('succeeded', 'failed', 'disabled')
                   AND finished_at IS NOT NULL AND finished_at < ?1)",
            params![&cut],
        )
        .map_err(|e| format!("Failed pruning webhook attempts: {e}"))?;
        report.webhook_deliveries_pruned = delete_bounded(
            conn,
            "webhook_deliveries",
            "status IN ('succeeded', 'failed', 'disabled') AND finished_at IS NOT NULL AND finished_at < ?1",
            &cut,
        )?;
        report.webhook_events_pruned = conn
            .execute(
                "DELETE FROM webhook_events WHERE rowid IN (
                     SELECT rowid FROM webhook_events
                     WHERE created_at < ?1
                       AND NOT EXISTS (SELECT 1 FROM webhook_deliveries WHERE event_id = webhook_events.id)
                     LIMIT ?2)",
                params![&cut, MAX_PRUNE_BATCH],
            )
            .map_err(|e| format!("Failed pruning webhook events: {e}"))?;
    }

    report.revoked_tokens_pruned = conn
        .execute(
            "DELETE FROM revoked_tokens WHERE expires_at < ?1",
            params![now.to_rfc3339()],
        )
        .map_err(|e| format!("Failed pruning revoked tokens: {e}"))?;

    // Deleting compliance history is itself an auditable event.
    if report.total() > 0 {
        for org_id in &orgs {
            append_audit_event(
                conn,
                org_id,
                None,
                "system:retention",
                "retention.prune",
                org_id,
                json!({
                    "evidence_pruned": report.evidence_pruned,
                    "finding_history_pruned": report.finding_history_pruned,
                    "posture_pruned": report.posture_pruned,
                    "exports_pruned": report.exports_pruned,
                    "job_runs_pruned": report.job_runs_pruned,
                    "webhook_deliveries_pruned": report.webhook_deliveries_pruned,
                    "webhook_events_pruned": report.webhook_events_pruned,
                    "policy_days": {
                        "evidence": policy.evidence_days,
                        "finding_history": policy.finding_history_days,
                        "posture": policy.posture_days,
                        "jobs": policy.job_days,
                        "exports": EXPORT_RETENTION_DAYS,
                        "webhooks": WEBHOOK_RETENTION_DAYS,
                    },
                }),
            )?;
        }
    }

    // Return freed pages to the OS when the database uses incremental
    // auto-vacuum; otherwise freed pages are reused by later writes
    // and the file stops growing once retention reaches steady state.
    let auto_vacuum: i64 = conn
        .query_row("PRAGMA auto_vacuum", [], |r| r.get(0))
        .unwrap_or(0);
    if auto_vacuum == 2 {
        let _ = conn.execute_batch("PRAGMA incremental_vacuum(1000);");
    }

    Ok(report)
}
