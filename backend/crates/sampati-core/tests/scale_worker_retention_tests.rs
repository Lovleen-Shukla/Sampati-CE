// SPDX-License-Identifier: AGPL-3.0-or-later
//! Issue #145: retention pruning, webhook recording only for
//! subscribers, FTS search clauses and worker stuck-job recovery.

use std::sync::{Arc, RwLock};

use chrono::{Duration, Utc};
use rusqlite::params;
use sampati_core::api::pagination::search_clause;
use sampati_core::core::crypto::KeyRing;
use sampati_core::core::extensions::NoopExtensionHooks;
use sampati_core::core::plugin_loader::{PluginRegistry, SubprocessPluginExecutor};
use sampati_core::core::retention::{RetentionPolicy, prune_retention};
use sampati_core::db::Database;
use sampati_core::telemetry::MetricsRegistry;
use sampati_core::worker::{WorkerContext, recover_stuck_jobs};

fn seed_tenant(db: &Database) {
    let conn = db.lock();
    let now = Utc::now().to_rfc3339();
    conn.execute(
        "INSERT INTO organizations (id,name,slug,created_at,updated_at) VALUES ('o','Org','o',?1,?1)",
        params![&now],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO entities (id,org_id,name,slug,created_at,updated_at) VALUES ('e','o','Entity','e',?1,?1)",
        params![&now],
    )
    .unwrap();
}

fn insert_evidence(db: &Database, id: &str, resource: &str, collected_at: &str) {
    let conn = db.lock();
    conn.execute(
        "INSERT INTO evidence (id,org_id,entity_id,source_plugin_id,evidence_type,resource_id,resource_name,content_hash,collected_at,created_at)
         VALUES (?1,'o','e','plugin','type.a',?2,?2,'hash',?3,?3)",
        params![id, resource, collected_at],
    )
    .unwrap();
}

fn count(db: &Database, sql: &str) -> i64 {
    db.lock().query_row(sql, [], |r| r.get(0)).unwrap()
}

#[test]
fn retention_prunes_history_but_keeps_latest_and_audit() {
    let db = Database::open_in_memory().unwrap();
    seed_tenant(&db);
    let old = (Utc::now() - Duration::days(400)).to_rfc3339();
    let recent = Utc::now().to_rfc3339();
    // Old superseded evidence goes; old latest-per-resource stays;
    // recent evidence stays.
    insert_evidence(&db, "ev-old", "res-1", &old);
    insert_evidence(&db, "ev-new", "res-1", &recent);
    insert_evidence(&db, "ev-old-latest", "res-2", &old);
    {
        let conn = db.lock();
        conn.execute(
            "INSERT INTO findings (id,org_id,entity_id,framework,framework_version,control_id,control_title,severity,resource_id,status,reason,remediation,first_seen,last_seen,created_at,updated_at)
             VALUES ('f1','o','e','FW','1','C-1','Title','high','res-1','fail','r','fix',?1,?1,?1,?1)",
            params![&old],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO finding_history (id,org_id,entity_id,finding_id,new_status,reason,created_at)
             VALUES ('h1','o','e','f1','fail','r',?1)",
            params![&old],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO posture_snapshots (id,org_id,entity_id,snapshot_date,framework,framework_version,recorded_at)
             VALUES ('p1','o','e','2020-01-01','FW','1',?1)",
            params![&old],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO exports (id,org_id,entity_id,format,created_by,checksum,created_at)
             VALUES ('x1','o','e','json','admin','sum',?1)",
            params![&old],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO job_runs (id,org_id,entity_id,job_type,target_id,idempotency_key,status,attempts,finished_at,created_at,updated_at)
             VALUES ('j1','o','e','collect_instance','i1','k1','failed',5,?1,?1,?1)",
            params![&old],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO job_runs (id,org_id,entity_id,job_type,target_id,idempotency_key,status,attempts,created_at,updated_at)
             VALUES ('j2','o','e','collect_instance','i1','k2','queued',0,?1,?1)",
            params![&old],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO webhook_events (id,org_id,entity_id,event_type,payload_json,created_at)
             VALUES ('w1','o','e','evidence.collected','{}',?1)",
            params![&old],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO manual_evidence_uploads (id,org_id,entity_id,control_id,title,document_ref,content_hash,submitted_by,created_at)
             VALUES ('m1','o','e','C-1','Policy','ref','hash','admin',?1)",
            params![&old],
        )
        .unwrap();
    }
    // An old audit event must survive: the chain is never pruned.
    {
        let conn = db.lock();
        sampati_core::core::audit::append_audit_event(
            &conn,
            "o",
            Some("e"),
            "admin",
            "test.event",
            "t",
            serde_json::json!({}),
        )
        .unwrap();
    }

    let report = {
        let conn = db.lock();
        prune_retention(&conn, &RetentionPolicy::default(), Utc::now()).unwrap()
    };
    assert_eq!(report.evidence_pruned, 1, "{report:?}");
    assert_eq!(report.finding_history_pruned, 1);
    assert_eq!(report.posture_pruned, 1);
    assert_eq!(report.exports_pruned, 1);
    assert_eq!(report.job_runs_pruned, 1);
    assert_eq!(report.webhook_events_pruned, 1);

    assert_eq!(count(&db, "SELECT COUNT(*) FROM evidence"), 2);
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM evidence WHERE id = 'ev-old-latest'"
        ),
        1,
        "latest evidence per resource is always kept"
    );
    assert_eq!(
        count(&db, "SELECT COUNT(*) FROM job_runs WHERE id = 'j2'"),
        1
    );
    assert_eq!(
        count(&db, "SELECT COUNT(*) FROM manual_evidence_uploads"),
        1
    );
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM audit_events WHERE action = 'retention.prune'"
        ),
        1,
        "pruning is itself audited"
    );
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM audit_events WHERE action = 'test.event'"
        ),
        1
    );
    // Immutability triggers are back after pruning.
    let conn = db.lock();
    assert!(
        conn.execute("DELETE FROM evidence WHERE id = 'ev-new'", [])
            .is_err(),
        "evidence delete trigger must be restored"
    );
    assert!(
        conn.execute(
            "UPDATE evidence SET resource_name = 'x' WHERE id = 'ev-new'",
            []
        )
        .is_err(),
        "evidence update trigger must be restored"
    );
}

#[test]
fn retention_zero_days_keeps_evidence_forever() {
    let db = Database::open_in_memory().unwrap();
    seed_tenant(&db);
    let old = (Utc::now() - Duration::days(4000)).to_rfc3339();
    insert_evidence(&db, "ev-1", "res-1", &old);
    insert_evidence(&db, "ev-2", "res-1", &Utc::now().to_rfc3339());
    let policy = RetentionPolicy {
        evidence_days: 0,
        finding_history_days: 0,
        posture_days: 0,
        job_days: 0,
    };
    let report = {
        let conn = db.lock();
        prune_retention(&conn, &policy, Utc::now()).unwrap()
    };
    assert_eq!(report.evidence_pruned, 0);
    assert_eq!(count(&db, "SELECT COUNT(*) FROM evidence"), 2);
}

#[test]
fn webhook_events_only_recorded_for_subscribers() {
    let db = Database::open_in_memory().unwrap();
    seed_tenant(&db);
    let now = Utc::now().to_rfc3339();
    // No subscribers: evidence, findings and posture write no events.
    insert_evidence(&db, "ev-1", "res-1", &now);
    {
        let conn = db.lock();
        conn.execute(
            "INSERT INTO findings (id,org_id,entity_id,framework,framework_version,control_id,control_title,severity,resource_id,status,reason,remediation,first_seen,last_seen,created_at,updated_at)
             VALUES ('f1','o','e','FW','1','C-1','Title','high','res-1','fail','r','fix',?1,?1,?1,?1)",
            params![&now],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO posture_snapshots (id,org_id,entity_id,snapshot_date,framework,framework_version,control_count,pass_count,recorded_at)
             VALUES ('p1','o','e','2027-01-01','FW','1',10,5,?1)",
            params![&now],
        )
        .unwrap();
    }
    assert_eq!(count(&db, "SELECT COUNT(*) FROM webhook_events"), 0);

    // A subscriber for evidence.collected gets events and deliveries;
    // other event types still record nothing.
    {
        let conn = db.lock();
        let scope = sampati_core::db::TenantScope {
            org_id: "o".into(),
            entity_id: "e".into(),
        };
        let ring = KeyRing::from_entries(&["v1:test-key".to_string()]).unwrap();
        let (secret_id, _) =
            sampati_core::core::crypto::store_encrypted_secret(&conn, &scope, &ring, "s3cret")
                .unwrap();
        conn.execute(
            "INSERT INTO webhook_subscriptions (id,org_id,entity_id,destination_url,secret_id,events_json,created_at)
             VALUES ('sub-1','o','e','https://example.test/hook',?1,'[\"evidence.collected\"]',?2)",
            params![&secret_id, &now],
        )
        .unwrap();
    }
    insert_evidence(&db, "ev-2", "res-1", &now);
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM webhook_events WHERE event_type = 'evidence.collected'"
        ),
        1
    );
    assert_eq!(count(&db, "SELECT COUNT(*) FROM webhook_deliveries"), 1);
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM webhook_events WHERE event_type != 'evidence.collected'"
        ),
        0
    );
}

#[test]
fn fts_search_clause_matches_substrings() {
    let db = Database::open_in_memory().unwrap();
    seed_tenant(&db);
    let now = Utc::now().to_rfc3339();
    {
        let conn = db.lock();
        conn.execute(
            "INSERT INTO findings (id,org_id,entity_id,framework,framework_version,control_id,control_title,severity,resource_id,status,reason,remediation,first_seen,last_seen,created_at,updated_at)
             VALUES ('f1','o','e','FW','1','DPDP-1','Encryption at rest','high','bucket-1','fail','bucket is public','fix',?1,?1,?1,?1)",
            params![&now],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO findings (id,org_id,entity_id,framework,framework_version,control_id,control_title,severity,resource_id,status,reason,remediation,first_seen,last_seen,created_at,updated_at)
             VALUES ('f2','o','e','FW','1','DPDP-2','Access reviews','low','user-1','pass','reviewed','fix',?1,?1,?1,?1)",
            params![&now],
        )
        .unwrap();
    }
    let conn = db.lock();
    for (term, expected) in [("crypt", 1), ("bucket-1", 1), ("dpdp", 2), ("missing", 0)] {
        let (clause, args) = search_clause(
            "findings_fts",
            "findings.rowid",
            term,
            &["LOWER(control_title)"],
        );
        let found: i64 = conn
            .query_row(
                &format!("SELECT COUNT(*) FROM findings WHERE 1 = 1{clause}"),
                rusqlite::params_from_iter(args.iter()),
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(found, expected, "term {term}");
    }
    // Two-character terms keep the LIKE path and still match.
    let (clause, args) = search_clause(
        "findings_fts",
        "findings.rowid",
        "en",
        &["LOWER(control_title)", "LOWER(reason)"],
    );
    let found: i64 = conn
        .query_row(
            &format!("SELECT COUNT(*) FROM findings WHERE 1 = 1{clause}"),
            rusqlite::params_from_iter(args.iter()),
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(found, 1);
}

fn worker_ctx(db: Database) -> WorkerContext {
    WorkerContext {
        db,
        keyring: KeyRing::from_entries(&["v1:test-key".to_string()]).unwrap(),
        registry: Arc::new(RwLock::new(PluginRegistry::default())),
        executor: Arc::new(SubprocessPluginExecutor::default()),
        extensions: Arc::new(NoopExtensionHooks),
        notify: Arc::new(tokio::sync::Notify::new()),
        scheduler_enabled: false,
        metrics: MetricsRegistry::new(),
        retention: RetentionPolicy::default(),
    }
}

#[test]
fn stuck_jobs_are_requeued_or_failed_with_alert() {
    let db = Database::open_in_memory().unwrap();
    seed_tenant(&db);
    let stale = (Utc::now() - Duration::hours(2)).to_rfc3339();
    let fresh = Utc::now().to_rfc3339();
    {
        let conn = db.lock();
        for (id, attempts, heartbeat) in [
            ("job-retry", 1, &stale),
            ("job-exhausted", 5, &stale),
            ("job-running", 1, &fresh),
        ] {
            conn.execute(
                "INSERT INTO job_runs (id,org_id,entity_id,job_type,target_id,idempotency_key,status,attempts,started_at,heartbeat_at,created_at,updated_at)
                 VALUES (?1,'o','e','collect_instance','inst-1',?1,'running',?2,?3,?3,?3,?3)",
                params![id, attempts, heartbeat],
            )
            .unwrap();
        }
    }
    let ctx = worker_ctx(db.clone());
    let (requeued, failed) = recover_stuck_jobs(&ctx, Utc::now());
    assert_eq!((requeued, failed), (1, 1));
    let status = |id: &str| -> String {
        db.lock()
            .query_row(
                "SELECT status FROM job_runs WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .unwrap()
    };
    assert_eq!(status("job-retry"), "queued");
    assert_eq!(status("job-exhausted"), "failed");
    assert_eq!(status("job-running"), "running");
    // The exhausted job alerted through the audit log.
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM audit_events WHERE action = 'collection.failed'"
        ),
        1
    );
    assert!(
        ctx.metrics
            .render_prometheus()
            .contains("sampati_collection_failures_total")
    );
}
