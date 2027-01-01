// SPDX-License-Identifier: AGPL-3.0-or-later
//! Background collection worker (issue #145).
//!
//! Reliability rules:
//! - A failed collection retries with exponential backoff and jitter
//!   (about 1, 2, 4 and 8 minutes) up to [`MAX_JOB_ATTEMPTS`] total
//!   attempts. Permanent failures (disabled, revoked or missing
//!   plugin) do not retry.
//! - A job left `running` by a crash is recovered: the running job
//!   heartbeats while it works, and anything whose heartbeat is older
//!   than [`STUCK_AFTER_SECS`] is requeued (or failed, with an alert,
//!   when its attempts are exhausted).
//! - The 6-hourly schedule catches up: if the process was down at a
//!   slot, the latest missed slot is enqueued once on return instead
//!   of vanishing. Missed slots are not replayed in a burst.
//! - A collection that still fails after retries alerts instead of
//!   vanishing: an audit event, a `collection.failed` webhook event
//!   for subscribers, a dashboard next-action, a metric and an error
//!   log line.
//! - Retention pruning runs daily (see `core::retention`), and queue
//!   gauges are published to `/metrics` every minute.

use std::sync::{Arc, RwLock};
use std::time::Duration;

use chrono::{DateTime, Timelike, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::sync::Notify;
use tracing::{error, info, warn};
use uuid::Uuid;

use crate::core::audit::append_audit_event;
use crate::core::crypto::KeyRing;
use crate::core::extensions::AppExtensionHooks;
use crate::core::pipeline::{collect_for_instance, evaluate_controls_for_tenant};
use crate::core::plugin_loader::{PluginExecutor, PluginRegistry};
use crate::core::retention::{RetentionPolicy, prune_retention};
use crate::db::{Database, JobRunRow, TenantScope, now_iso, parse_dt, parse_opt_dt};
use crate::telemetry::MetricsRegistry;

/// Total attempts for one job, including the first.
pub const MAX_JOB_ATTEMPTS: i64 = 5;
/// A running job with no heartbeat for this long is treated as crashed.
pub const STUCK_AFTER_SECS: i64 = 600;
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);
const RETENTION_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

/// Backoff before the next attempt: about 1, 2, 4, 8 minutes, capped
/// at an hour, plus up to 30 seconds of jitter derived from the job
/// id so many failing connectors do not retry in lockstep.
pub fn retry_delay_secs(attempts_done: i64, job_id: &str) -> i64 {
    let exponent = (attempts_done - 1).clamp(0, 6) as u32;
    let base = (60i64 << exponent).min(3600);
    let jitter = job_id
        .bytes()
        .fold(0i64, |acc, b| acc.wrapping_add(i64::from(b)))
        .rem_euclid(31);
    base + jitter
}

/// Failures retrying cannot fix: the plugin is disabled, revoked, not
/// loaded or gone. Everything else (network, upstream 5xx, timeouts)
/// is treated as transient.
pub fn is_permanent_failure(error: &str) -> bool {
    let lower = error.to_ascii_lowercase();
    [
        "is disabled",
        "has been revoked",
        "not currently loaded",
        "not found",
        "unsupported schedule",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

pub fn enqueue_collect_job(
    conn: &Connection,
    scope: &TenantScope,
    instance_id: &str,
    idempotency_key: &str,
) -> Result<(JobRunRow, bool), String> {
    let existing: Option<JobRunRow> = conn
        .query_row(
            "SELECT id, job_type, target_id, idempotency_key, status, attempts, result_summary, error_message, started_at, finished_at, created_at
             FROM job_runs WHERE idempotency_key = ?1",
            params![idempotency_key],
            decode_job_row,
        )
        .optional()
        .map_err(|e| format!("Failed checking existing job run: {e}"))?;

    if let Some(row) = existing {
        return Ok((row, false));
    }

    let id = Uuid::new_v4().to_string();
    let now = now_iso();
    conn.execute(
        "INSERT INTO job_runs (id, org_id, entity_id, job_type, target_id, idempotency_key, status, attempts, result_summary, error_message, started_at, finished_at, created_at, updated_at, next_attempt_at, heartbeat_at)
         VALUES (?1, ?2, ?3, 'collect_instance', ?4, ?5, 'queued', 0, '{}', NULL, NULL, NULL, ?6, ?6, ?6, NULL)",
        params![
            &id,
            &scope.org_id,
            &scope.entity_id,
            instance_id,
            idempotency_key,
            &now
        ],
    )
    .map_err(|e| format!("Failed enqueuing job run: {e}"))?;

    Ok((
        JobRunRow {
            id,
            job_type: "collect_instance".to_string(),
            target_id: Some(instance_id.to_string()),
            idempotency_key: idempotency_key.to_string(),
            status: "queued".to_string(),
            attempts: 0,
            result_summary: json!({}),
            error_message: None,
            started_at: None,
            finished_at: None,
            created_at: parse_dt(&now),
        },
        true,
    ))
}

/// Enqueue a tenant-wide stale-evidence / expired-decision re-evaluation job
/// using the existing `job_runs` queue and idempotency key deduplication
/// (issue #216).
pub fn enqueue_reevaluate_job(
    conn: &Connection,
    scope: &TenantScope,
    idempotency_key: &str,
) -> Result<(JobRunRow, bool), String> {
    let existing: Option<JobRunRow> = conn
        .query_row(
            "SELECT id, job_type, target_id, idempotency_key, status, attempts, result_summary, error_message, started_at, finished_at, created_at
             FROM job_runs WHERE idempotency_key = ?1",
            params![idempotency_key],
            decode_job_row,
        )
        .optional()
        .map_err(|e| format!("Failed checking existing re-evaluation job: {e}"))?;

    if let Some(row) = existing {
        return Ok((row, false));
    }

    let id = Uuid::new_v4().to_string();
    let now = now_iso();
    conn.execute(
        "INSERT INTO job_runs (id, org_id, entity_id, job_type, target_id, idempotency_key, status, attempts, result_summary, error_message, started_at, finished_at, created_at, updated_at, next_attempt_at, heartbeat_at)
         VALUES (?1, ?2, ?3, 'reevaluate_stale', ?4, ?5, 'queued', 0, '{}', NULL, NULL, NULL, ?6, ?6, ?6, NULL)",
        params![
            &id,
            &scope.org_id,
            &scope.entity_id,
            &scope.entity_id,
            idempotency_key,
            &now
        ],
    )
    .map_err(|e| format!("Failed enqueuing re-evaluation job: {e}"))?;

    Ok((
        JobRunRow {
            id,
            job_type: "reevaluate_stale".to_string(),
            target_id: Some(scope.entity_id.clone()),
            idempotency_key: idempotency_key.to_string(),
            status: "queued".to_string(),
            attempts: 0,
            result_summary: json!({}),
            error_message: None,
            started_at: None,
            finished_at: None,
            created_at: parse_dt(&now),
        },
        true,
    ))
}

fn decode_job_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<JobRunRow> {
    let sum_str: String = r.get(6)?;
    Ok(JobRunRow {
        id: r.get(0)?,
        job_type: r.get(1)?,
        target_id: r.get(2)?,
        idempotency_key: r.get(3)?,
        status: r.get(4)?,
        attempts: r.get(5)?,
        result_summary: serde_json::from_str(&sum_str).unwrap_or_else(|_| json!({})),
        error_message: r.get(7)?,
        started_at: parse_opt_dt(r.get(8)?),
        finished_at: parse_opt_dt(r.get(9)?),
        created_at: parse_dt(&r.get::<_, String>(10)?),
    })
}

#[derive(Clone)]
pub struct WorkerContext {
    pub db: Database,
    pub keyring: KeyRing,
    pub registry: Arc<RwLock<PluginRegistry>>,
    pub executor: Arc<dyn PluginExecutor>,
    pub extensions: Arc<dyn AppExtensionHooks>,
    pub notify: Arc<Notify>,
    pub scheduler_enabled: bool,
    pub metrics: MetricsRegistry,
    pub retention: RetentionPolicy,
}

/// Record a final collection failure where people will actually see
/// it: audit log, webhook subscribers, metrics and the error log.
/// The dashboard next-actions view reads the failed job itself.
fn alert_collection_failed(
    ctx: &WorkerContext,
    scope: &TenantScope,
    job_id: &str,
    target_id: &str,
    attempts: i64,
    error_message: &str,
) {
    ctx.metrics
        .inc("sampati_collection_failures_total", &[("result", "failed")]);
    error!(
        job_id = %job_id,
        target_id = %target_id,
        attempts,
        error = %error_message,
        "Background collection failed after all attempts"
    );
    let conn = ctx.db.lock();
    if let Err(err) = append_audit_event(
        &conn,
        &scope.org_id,
        Some(&scope.entity_id),
        "system:worker",
        "collection.failed",
        target_id,
        json!({
            "job_id": job_id,
            "instance_id": target_id,
            "attempts": attempts,
            "error": error_message.chars().take(1000).collect::<String>(),
        }),
    ) {
        warn!(job_id = %job_id, error = %err, "Failed recording collection failure audit event");
    }
    // Webhook event only when a subscriber wants it (#145): instances
    // without subscribers must not accumulate event rows.
    let event_id = Uuid::new_v4().to_string();
    let now = now_iso();
    let payload = json!({
        "id": event_id,
        "type": "collection.failed",
        "created_at": now,
        "data": {
            "job_id": job_id,
            "instance_id": target_id,
            "attempts": attempts,
            "error": error_message.chars().take(1000).collect::<String>(),
        }
    });
    if let Err(err) = conn.execute(
        "INSERT INTO webhook_events (id, org_id, entity_id, event_type, payload_json, created_at)
         SELECT ?1, ?2, ?3, 'collection.failed', ?4, ?5
         WHERE EXISTS (
             SELECT 1 FROM webhook_subscriptions AS s
             WHERE s.org_id = ?2 AND s.entity_id = ?3 AND s.enabled = 1
               AND EXISTS (SELECT 1 FROM json_each(s.events_json) WHERE value = 'collection.failed')
         )",
        params![
            &event_id,
            &scope.org_id,
            &scope.entity_id,
            payload.to_string(),
            &now
        ],
    ) {
        warn!(job_id = %job_id, error = %err, "Failed recording collection failure webhook event");
    }
}

struct ClaimedJob {
    job_id: String,
    job_type: String,
    scope: TenantScope,
    target_id: String,
    attempts: i64,
}

fn claim_next_due_job(ctx: &WorkerContext) -> Option<ClaimedJob> {
    let conn = ctx.db.lock();
    let now = now_iso();
    type RawJob = (String, String, String, String, String, i64);
    let next: Option<RawJob> = conn
        .query_row(
            "SELECT id, job_type, org_id, entity_id, target_id, attempts FROM job_runs
             WHERE status = 'queued' AND target_id IS NOT NULL
               AND (next_attempt_at IS NULL OR next_attempt_at <= ?1)
             ORDER BY COALESCE(next_attempt_at, created_at) ASC, created_at ASC
             LIMIT 1",
            params![&now],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, i64>(5)?,
                ))
            },
        )
        .optional()
        .ok()
        .flatten();
    let (job_id, job_type, org_id, entity_id, target_id, attempts) = next?;
    let updated = conn
        .execute(
            "UPDATE job_runs SET status = 'running', attempts = attempts + 1,
                    started_at = ?1, heartbeat_at = ?1, updated_at = ?1
             WHERE id = ?2 AND status = 'queued'",
            params![&now, &job_id],
        )
        .unwrap_or(0);
    if updated == 0 {
        return None;
    }
    Some(ClaimedJob {
        job_id,
        job_type,
        scope: TenantScope { org_id, entity_id },
        target_id,
        attempts: attempts + 1,
    })
}

pub async fn process_next_queued_job(ctx: &WorkerContext) -> bool {
    let Some(job) = claim_next_due_job(ctx) else {
        return false;
    };

    // Heartbeat while the job runs, so recovery can tell a slow job
    // from a crashed one.
    let heartbeat_db = ctx.db.clone();
    let heartbeat_job = job.job_id.clone();
    let heartbeat = tokio::spawn(async move {
        let mut interval = tokio::time::interval(HEARTBEAT_INTERVAL);
        interval.tick().await;
        loop {
            interval.tick().await;
            let conn = heartbeat_db.lock();
            let _ = conn.execute(
                "UPDATE job_runs SET heartbeat_at = ?1 WHERE id = ?2 AND status = 'running'",
                params![now_iso(), &heartbeat_job],
            );
        }
    });

    let registry_snapshot = crate::sync_util::read_recovering(&ctx.registry).clone();
    let outcome: Result<String, String> = if job.job_type == "reevaluate_stale" {
        evaluate_controls_for_tenant(
            &ctx.db,
            &job.scope,
            &registry_snapshot,
            ctx.executor.as_ref(),
            ctx.extensions.as_ref(),
            "system:worker",
            None,
            None,
        )
        .await
        .map(|summary| serde_json::to_string(&summary).unwrap_or_else(|_| "{}".to_string()))
    } else {
        let res = collect_for_instance(
            &ctx.db,
            &job.scope,
            &ctx.keyring,
            &registry_snapshot,
            ctx.executor.as_ref(),
            ctx.extensions.as_ref(),
            &job.target_id,
            "system:worker",
            true,
        )
        .await;
        // A collection that returns an error status is a failure even
        // though the call itself succeeded; marking it succeeded hid
        // broken connectors behind a green job list.
        match res {
            Ok(r) if r.status == "error" => Err(if r.errors.is_empty() {
                "Collection returned an error status".to_string()
            } else {
                r.errors.join("; ")
            }),
            Ok(r) => Ok(serde_json::to_string(&r).unwrap_or_else(|_| "{}".to_string())),
            Err(err) => Err(err),
        }
    };
    heartbeat.abort();

    let now = now_iso();
    match outcome {
        Ok(summary) => {
            let conn = ctx.db.lock();
            let _ = conn.execute(
                "UPDATE job_runs SET status = 'succeeded', result_summary = ?1, error_message = NULL,
                        finished_at = ?2, updated_at = ?2, next_attempt_at = NULL, heartbeat_at = NULL
                 WHERE id = ?3",
                params![&summary, &now, &job.job_id],
            );
            drop(conn);
            ctx.metrics
                .inc("sampati_jobs_total", &[("result", "succeeded")]);
            info!(job_id = %job.job_id, job_type = %job.job_type, target_id = %job.target_id, attempts = job.attempts, "Background worker job succeeded");
        }
        Err(err) => {
            let permanent = is_permanent_failure(&err);
            if !permanent && job.attempts < MAX_JOB_ATTEMPTS {
                let delay = retry_delay_secs(job.attempts, &job.job_id);
                let next_at = (Utc::now() + chrono::Duration::seconds(delay)).to_rfc3339();
                let conn = ctx.db.lock();
                let _ = conn.execute(
                    "UPDATE job_runs SET status = 'queued', error_message = ?1, finished_at = NULL,
                            next_attempt_at = ?2, heartbeat_at = NULL, updated_at = ?3
                     WHERE id = ?4",
                    params![&err, &next_at, &now, &job.job_id],
                );
                drop(conn);
                ctx.metrics
                    .inc("sampati_jobs_total", &[("result", "retry_scheduled")]);
                warn!(
                    job_id = %job.job_id,
                    target_id = %job.target_id,
                    attempts = job.attempts,
                    retry_in_secs = delay,
                    error = %err,
                    "Background collection job failed; retry scheduled"
                );
            } else {
                let conn = ctx.db.lock();
                let _ = conn.execute(
                    "UPDATE job_runs SET status = 'failed', error_message = ?1, finished_at = ?2,
                            updated_at = ?2, next_attempt_at = NULL, heartbeat_at = NULL
                     WHERE id = ?3",
                    params![&err, &now, &job.job_id],
                );
                drop(conn);
                ctx.metrics
                    .inc("sampati_jobs_total", &[("result", "failed")]);
                alert_collection_failed(
                    ctx,
                    &job.scope,
                    &job.job_id,
                    &job.target_id,
                    job.attempts,
                    &err,
                );
            }
        }
    }
    true
}

/// Recover jobs a crash left `running`, and fail queued jobs with no
/// target (they could never run and used to block the queue head).
/// Returns (requeued, failed) counts.
pub fn recover_stuck_jobs(ctx: &WorkerContext, now: DateTime<Utc>) -> (usize, usize) {
    let stuck_before = (now - chrono::Duration::seconds(STUCK_AFTER_SECS)).to_rfc3339();
    let now_iso_str = now.to_rfc3339();
    let (requeued, exhausted) = {
        let conn = ctx.db.lock();
        let _ = conn.execute(
            "UPDATE job_runs SET status = 'failed', finished_at = ?1, updated_at = ?1,
                    error_message = 'Job had no target and could not run'
             WHERE status = 'queued' AND target_id IS NULL",
            params![&now_iso_str],
        );
        // Jobs out of attempts fail for good; the rest go back to the
        // queue due immediately.
        let mut stmt = match conn.prepare(
            "SELECT id, org_id, entity_id, target_id, attempts FROM job_runs
             WHERE status = 'running'
               AND COALESCE(heartbeat_at, started_at, updated_at) < ?1",
        ) {
            Ok(stmt) => stmt,
            Err(_) => return (0, 0),
        };
        let stuck: Vec<(String, String, String, Option<String>, i64)> = match stmt
            .query_map(params![&stuck_before], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            }) {
            Ok(iter) => iter.filter_map(Result::ok).collect(),
            Err(_) => return (0, 0),
        };
        drop(stmt);
        let mut requeued = 0usize;
        let mut exhausted = Vec::new();
        for (job_id, org_id, entity_id, target_id, attempts) in stuck {
            if attempts >= MAX_JOB_ATTEMPTS {
                let updated = conn
                    .execute(
                        "UPDATE job_runs SET status = 'failed', finished_at = ?1, updated_at = ?1,
                                heartbeat_at = NULL, next_attempt_at = NULL,
                                error_message = 'Collection was interrupted and ran out of attempts'
                         WHERE id = ?2 AND status = 'running'",
                        params![&now_iso_str, &job_id],
                    )
                    .unwrap_or(0);
                if updated > 0 {
                    exhausted.push((job_id, org_id, entity_id, target_id, attempts));
                }
            } else {
                let updated = conn
                    .execute(
                        "UPDATE job_runs SET status = 'queued', next_attempt_at = ?1,
                                heartbeat_at = NULL, updated_at = ?1,
                                error_message = 'Recovered after the worker stopped mid-collection'
                         WHERE id = ?2 AND status = 'running'",
                        params![&now_iso_str, &job_id],
                    )
                    .unwrap_or(0);
                if updated > 0 {
                    requeued += 1;
                    warn!(job_id = %job_id, attempts, "Recovered stuck collection job; requeued");
                }
            }
        }
        (requeued, exhausted)
    };
    if requeued > 0 {
        ctx.metrics.add(
            "sampati_jobs_total",
            &[("result", "recovered")],
            requeued as u64,
        );
        ctx.notify.notify_one();
    }
    let failed = exhausted.len();
    for (job_id, org_id, entity_id, target_id, attempts) in exhausted {
        ctx.metrics
            .inc("sampati_jobs_total", &[("result", "failed")]);
        alert_collection_failed(
            ctx,
            &TenantScope { org_id, entity_id },
            &job_id,
            target_id.as_deref().unwrap_or_default(),
            attempts,
            "Collection was interrupted and ran out of attempts",
        );
    }
    (requeued, failed)
}

/// The most recent 6-hourly schedule slot at or before `now`
/// (00, 06, 12, 18 UTC).
pub fn latest_schedule_slot(now: DateTime<Utc>) -> DateTime<Utc> {
    let slot_hour = now.hour() - (now.hour() % 6);
    now.date_naive()
        .and_hms_opt(slot_hour, 0, 0)
        .map(|naive| DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc))
        .unwrap_or(now)
}

/// Enqueue scheduled collections for the latest slot, catching up a
/// slot missed while the process was down (#145). The slot
/// idempotency key makes this safe to run every minute: a slot that
/// already ran is never enqueued twice, and an instance collected
/// since the slot (manually or by catch-up) is skipped.
fn enqueue_scheduled_jobs(ctx: &WorkerContext) {
    let slot = latest_schedule_slot(Utc::now());
    let slot_key = slot.format("%Y-%m-%d-%H").to_string();
    let slot_start = slot.to_rfc3339();
    let conn = ctx.db.lock();
    let mut stmt = match conn.prepare(
        "SELECT id, org_id, entity_id FROM plugin_instances
         WHERE enabled = 1 AND schedule_cron IS NOT NULL AND schedule_cron != ''
           AND (last_collected_at IS NULL OR last_collected_at < ?1)",
    ) {
        Ok(s) => s,
        Err(_) => return,
    };
    let rows: Vec<(String, String, String)> = match stmt.query_map(params![&slot_start], |r| {
        Ok((r.get(0)?, r.get(1)?, r.get(2)?))
    }) {
        Ok(iter) => iter.filter_map(Result::ok).collect(),
        Err(_) => return,
    };
    drop(stmt);

    for (instance_id, org_id, entity_id) in rows {
        // Do not pile a scheduled job behind a manual one already
        // queued or running for the same instance.
        let already_active: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM job_runs WHERE target_id = ?1 AND status IN ('queued', 'running'))",
                params![&instance_id],
                |r| r.get::<_, i64>(0),
            )
            .map(|v| v != 0)
            .unwrap_or(false);
        if already_active {
            continue;
        }
        let key = format!("sched:{instance_id}:{slot_key}");
        let scope = TenantScope { org_id, entity_id };
        if let Ok((_, created)) = enqueue_collect_job(&conn, &scope, &instance_id, &key)
            && created
        {
            info!(instance_id = %instance_id, slot = %slot_key, "Scheduled collection enqueued");
            ctx.notify.notify_one();
        }
    }
}

/// Enqueue automatic re-evaluations for tenants that have:
/// 1. Active `pass` findings whose `evidence_expires_at <= now` (collected or manual),
/// 2. Active `pass` common-control findings whose `evidence_expires_at <= now`, or
/// 3. Active `accepted_risk` / `false_positive` findings whose `decision_review_date < today_utc`.
///
/// Deduplicated via `job_runs.idempotency_key` and active-job guards so idle
/// tenants incur zero evaluations and repeated sweeps never re-run unnecessarily
/// (issue #216). Returns the number of newly enqueued re-evaluation jobs.
pub fn enqueue_stale_reevaluations(ctx: &WorkerContext, now: DateTime<Utc>) -> usize {
    let now_str = now.to_rfc3339();
    let today_utc = now.date_naive().format("%Y-%m-%d").to_string();
    let conn = ctx.db.lock();

    // Collect (org_id, entity_id) -> sorted set of expired item tokens so the
    // idempotency key fingerprints the exact set of expired findings, common
    // controls, and risk decisions. If an earlier job fails permanently and a
    // different finding or decision subsequently expires (even with an earlier
    // or identical timestamp), the fingerprint changes and a new job is
    // enqueued; if nothing changes, the existing key prevents retry loops.
    let mut triggers: std::collections::BTreeMap<(String, String), Vec<String>> =
        std::collections::BTreeMap::new();

    if let Ok(mut stmt) = conn.prepare(
        "SELECT org_id, entity_id, id, evidence_expires_at
         FROM findings
         WHERE stale_at IS NULL AND status = 'pass'
           AND evidence_expires_at IS NOT NULL AND evidence_expires_at <= ?1
         ORDER BY org_id, entity_id, id",
    ) && let Ok(rows) = stmt.query_map(params![&now_str], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
        ))
    }) {
        for (org_id, entity_id, finding_id, exp) in rows.flatten() {
            triggers
                .entry((org_id, entity_id))
                .or_default()
                .push(format!("f:{finding_id}:{exp}"));
        }
    }

    if let Ok(mut stmt) = conn.prepare(
        "SELECT org_id, entity_id, id, evidence_expires_at
         FROM common_control_findings
         WHERE stale_at IS NULL AND status = 'pass'
           AND evidence_expires_at IS NOT NULL AND evidence_expires_at <= ?1
         ORDER BY org_id, entity_id, id",
    ) && let Ok(rows) = stmt.query_map(params![&now_str], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
        ))
    }) {
        for (org_id, entity_id, ccf_id, exp) in rows.flatten() {
            triggers
                .entry((org_id, entity_id))
                .or_default()
                .push(format!("cc:{ccf_id}:{exp}"));
        }
    }

    if let Ok(mut stmt) = conn.prepare(
        "SELECT org_id, entity_id, id, decision_review_date
         FROM findings
         WHERE stale_at IS NULL
           AND remediation_status IN ('accepted_risk', 'false_positive')
           AND decision_review_date IS NOT NULL
           AND decision_review_date < ?1
         ORDER BY org_id, entity_id, id",
    ) && let Ok(rows) = stmt.query_map(params![&today_utc], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
        ))
    }) {
        for (org_id, entity_id, finding_id, review_date) in rows.flatten() {
            triggers
                .entry((org_id, entity_id))
                .or_default()
                .push(format!("risk:{finding_id}:{review_date}"));
        }
    }

    let mut enqueued = 0usize;
    for ((org_id, entity_id), mut parts) in triggers {
        let already_active: bool = conn
            .query_row(
                "SELECT EXISTS(
                     SELECT 1 FROM job_runs
                     WHERE org_id = ?1 AND entity_id = ?2
                       AND job_type = 'reevaluate_stale'
                       AND status IN ('queued', 'running')
                 )",
                params![&org_id, &entity_id],
                |r| r.get::<_, i64>(0),
            )
            .map(|v| v != 0)
            .unwrap_or(false);
        if already_active {
            continue;
        }
        parts.sort();
        parts.dedup();
        let mut hasher = Sha256::new();
        for token in &parts {
            hasher.update(token.as_bytes());
            hasher.update(b"\n");
        }
        let digest = hex::encode(hasher.finalize());
        let key = format!("reeval:{org_id}:{entity_id}:{}", &digest[..24]);
        let scope = TenantScope {
            org_id,
            entity_id: entity_id.clone(),
        };
        if let Ok((_, created)) = enqueue_reevaluate_job(&conn, &scope, &key)
            && created
        {
            enqueued += 1;
            info!(entity_id = %entity_id, trigger = %key, "Scheduled stale-evidence re-evaluation enqueued");
        }
    }
    if enqueued > 0 {
        ctx.notify.notify_one();
    }
    enqueued
}

/// Publish queue gauges for `/metrics` and clear expired session
/// records (issue #146).
fn publish_queue_gauges(ctx: &WorkerContext) {
    let conn = ctx.db.lock();
    let now = now_iso();
    let _ = conn.execute(
        "DELETE FROM revoked_tokens WHERE expires_at < ?1",
        params![&now],
    );
    let _ = conn.execute(
        "DELETE FROM user_sessions WHERE expires_at < ?1",
        params![&now],
    );
    for status in ["queued", "running", "failed"] {
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM job_runs WHERE status = ?1",
                params![status],
                |r| r.get(0),
            )
            .unwrap_or(0);
        ctx.metrics
            .set_gauge("sampati_jobs", &[("status", status)], count);
    }
    let oldest_queued: Option<String> = conn
        .query_row(
            "SELECT MIN(created_at) FROM job_runs WHERE status = 'queued'",
            [],
            |r| r.get(0),
        )
        .ok()
        .flatten();
    let age_secs = oldest_queued
        .as_deref()
        .and_then(|v| DateTime::parse_from_rfc3339(v).ok())
        .map(|created| {
            (Utc::now() - created.with_timezone(&Utc))
                .num_seconds()
                .max(0)
        })
        .unwrap_or(0);
    ctx.metrics
        .set_gauge("sampati_oldest_queued_job_age_seconds", &[], age_secs);
}

fn run_retention(ctx: &WorkerContext) {
    let report = {
        let conn = ctx.db.lock();
        prune_retention(&conn, &ctx.retention, Utc::now())
    };
    match report {
        Ok(report) => {
            for (table, count) in [
                ("evidence", report.evidence_pruned),
                ("finding_history", report.finding_history_pruned),
                ("posture_snapshots", report.posture_pruned),
                ("exports", report.exports_pruned),
                ("job_runs", report.job_runs_pruned),
                ("webhook_deliveries", report.webhook_deliveries_pruned),
                ("webhook_events", report.webhook_events_pruned),
            ] {
                ctx.metrics.add(
                    "sampati_rows_pruned_total",
                    &[("table", table)],
                    count as u64,
                );
            }
            if report.total() > 0 {
                info!(
                    evidence = report.evidence_pruned,
                    finding_history = report.finding_history_pruned,
                    posture = report.posture_pruned,
                    exports = report.exports_pruned,
                    jobs = report.job_runs_pruned,
                    webhook_deliveries = report.webhook_deliveries_pruned,
                    webhook_events = report.webhook_events_pruned,
                    "Retention pruning complete"
                );
            }
        }
        Err(err) => {
            warn!(error = %err, "Retention pruning failed");
        }
    }
}

pub fn spawn_background_worker(ctx: WorkerContext) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        // Recover first: a crash must not leave collections stuck in
        // `running` or a missed schedule slot silently dropped.
        recover_stuck_jobs(&ctx, Utc::now());
        if ctx.scheduler_enabled {
            enqueue_scheduled_jobs(&ctx);
            enqueue_stale_reevaluations(&ctx, Utc::now());
        }
        publish_queue_gauges(&ctx);
        let mut last_retention: Option<std::time::Instant> = None;
        let mut sched_interval = tokio::time::interval(Duration::from_secs(60));
        loop {
            while process_next_queued_job(&ctx).await {}
            tokio::select! {
                _ = ctx.notify.notified() => {},
                _ = sched_interval.tick() => {
                    let now = Utc::now();
                    recover_stuck_jobs(&ctx, now);
                    if ctx.scheduler_enabled {
                        enqueue_scheduled_jobs(&ctx);
                        enqueue_stale_reevaluations(&ctx, now);
                    }
                    publish_queue_gauges(&ctx);
                    let due = last_retention
                        .is_none_or(|last| last.elapsed() >= RETENTION_INTERVAL);
                    if due {
                        run_retention(&ctx);
                        last_retention = Some(std::time::Instant::now());
                    }
                }
            }
        }
    })
}

pub fn list_job_runs(
    conn: &Connection,
    scope: &TenantScope,
    limit: i64,
) -> Result<Vec<JobRunRow>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT id, job_type, target_id, idempotency_key, status, attempts, result_summary, error_message, started_at, finished_at, created_at
             FROM job_runs
             WHERE org_id = ?1 AND entity_id = ?2
             ORDER BY created_at DESC LIMIT ?3",
        )
        .map_err(|e| format!("Failed preparing job runs query: {e}"))?;

    let rows = stmt
        .query_map(
            params![&scope.org_id, &scope.entity_id, limit.clamp(1, 200)],
            decode_job_row,
        )
        .map_err(|e| format!("Failed reading job runs: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("Failed collecting job runs: {e}"))?;
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn retry_backoff_grows_and_caps() {
        let first = retry_delay_secs(1, "job-a");
        let second = retry_delay_secs(2, "job-a");
        let fourth = retry_delay_secs(4, "job-a");
        assert!((60..=90).contains(&first), "{first}");
        assert!((120..=150).contains(&second), "{second}");
        assert!((480..=510).contains(&fourth), "{fourth}");
        assert!(retry_delay_secs(20, "job-a") <= 3630);
    }

    #[test]
    fn permanent_failures_do_not_retry() {
        assert!(is_permanent_failure(
            "Plugin instance 'x' or plugin 'y' is disabled"
        ));
        assert!(is_permanent_failure(
            "Plugin 'y' version 1 has been revoked in the marketplace registry"
        ));
        assert!(is_permanent_failure(
            "Platform plugin 'y' is not currently loaded in registry"
        ));
        assert!(!is_permanent_failure("connection timed out"));
        assert!(!is_permanent_failure("upstream returned 503"));
    }

    #[test]
    fn schedule_slot_is_latest_six_hour_boundary() {
        let now = Utc.with_ymd_and_hms(2027, 1, 1, 13, 45, 0).unwrap();
        assert_eq!(
            latest_schedule_slot(now),
            Utc.with_ymd_and_hms(2027, 1, 1, 12, 0, 0).unwrap()
        );
        let midnight = Utc.with_ymd_and_hms(2027, 1, 1, 0, 4, 0).unwrap();
        assert_eq!(
            latest_schedule_slot(midnight),
            midnight
                .date_naive()
                .and_hms_opt(0, 0, 0)
                .map(|n| DateTime::<Utc>::from_naive_utc_and_offset(n, Utc))
                .unwrap()
        );
    }
}
