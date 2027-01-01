// SPDX-License-Identifier: AGPL-3.0-or-later
//! Issue #216 (Batch 1): Schema v14 migration/backfill, evidence expiry metadata,
//! read-path enforcement across Findings, Overview, Posture, Common Controls and
//! Exports, quantifier expiry semantics (`all` vs `any`), and mandatory expiring
//! `decision_review_date` for accepted-risk / false-positive decisions.

use std::collections::HashMap;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use chrono::{Duration, Utc};
use rusqlite::{Connection, params};
use sampati_core::api::{AppState, build_router};
use sampati_core::config::Settings;
use sampati_core::contracts::{
    CheckContext, CheckResult, CollectContext, CollectionStatus, ControlDefinition,
    EvaluationStatus, EvidenceBatch, EvidenceRecord, HealthCheckResult, MapValue, RuleClause,
    RuleEngine, RuleSpec, Severity, V1_SCHEMA_VERSION,
};
use sampati_core::core::exporters::{
    EvidenceReferenceKind, build_audit_report_data, preview_export, render_csv_report,
};
use sampati_core::core::pipeline::{
    collect_for_instance, evaluate_controls_for_tenant, reconcile_collected_inventory,
};
use sampati_core::core::plugin_loader::{
    LoadedCompliancePlugin, LoadedPlatformPlugin, PluginExecutor, SubprocessPluginExecutor,
};
use sampati_core::core::posture::compute_frameworks_summary;
use sampati_core::core::retention::RetentionPolicy;
use sampati_core::core::rule_evaluator::evaluate_control;
use sampati_core::db::{Database, EvidenceRow, TenantScope};
use sampati_core::worker::{WorkerContext, enqueue_stale_reevaluations, process_next_queued_job};
use serde_json::{Value, json};
use tokio::sync::Notify;
use tower::ServiceExt;

fn write_test_pack(plugins_dir: &Path) {
    let pack = plugins_dir.join("unit.expiry");
    std::fs::create_dir_all(pack.join("controls")).unwrap();
    std::fs::write(
        pack.join("manifest.yaml"),
        r#"schema_version: "1.0.0"
id: "unit.expiry"
name: "Expiry Pack"
version: "0.1.0"
plugin_type: "compliance"
sdk_version: ">=0.1.0,<0.2.0"
runtime: "yaml"
entrypoint: "controls"
description: "Compliance pack for Issue #216 expiry tests."
framework: "EXPIRY"
framework_version: "1"
requires_evidence_types:
  - "unit.bucket"
"#,
    )
    .unwrap();
    std::fs::write(
        pack.join("controls").join("controls.yaml"),
        r#"controls:
- schema_version: 1.0.0
  control_id: EXPIRY-MAN-01
  framework: EXPIRY
  framework_version: "1"
  title: Information security policy attested
  description: Manual control with 90-day review interval.
  category: governance
  severity: high
  owner_role_hint: admin
  requires: []
  max_evidence_age_hours: 720
  rule:
    engine: manual
  manual_evidence:
    guidance: Upload signed PDF policy.
    accepted_types:
      - pdf
    review_interval_days: 90
  citations:
    - source: EXPIRY Standard
      clause: "1.1"
  remediation: Upload a current signed policy.
- schema_version: 1.0.0
  control_id: EXPIRY-COL-01
  framework: EXPIRY
  framework_version: "1"
  title: Buckets enforce encryption
  description: Collected control with 24h max evidence age.
  category: storage
  severity: critical
  owner_role_hint: admin
  requires:
    - unit.bucket
  max_evidence_age_hours: 24
  rule:
    engine: yaml
    all_of:
      - field: encrypted
        op: eq
        value: true
  citations:
    - source: EXPIRY Standard
      clause: "2.1"
  remediation: Enable encryption on all buckets.
"#,
    )
    .unwrap();
}

async fn body_json(resp: axum::response::Response) -> Value {
    let cookie_token = resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|cookie| cookie.to_str().ok())
        .filter_map(|cookie| cookie.split_once('='))
        .find(|(name, _)| *name == "sampati_session" || *name == "sampati_demo_session")
        .map(|(_, rest)| rest.split(';').next().unwrap_or_default().to_string())
        .filter(|token| !token.is_empty());
    let bytes = to_bytes(resp.into_body(), 4 * 1024 * 1024).await.unwrap();
    let mut value: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    if let (Some(token), Some(obj)) = (cookie_token, value.as_object_mut()) {
        obj.entry("access_token".to_string())
            .or_insert(Value::String(token));
    }
    value
}

async fn call(
    app: &axum::Router,
    method: &str,
    uri: &str,
    token: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"));
    let body = match body {
        Some(value) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(value.to_string())
        }
        None => Body::empty(),
    };
    let resp = app
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    (status, body_json(resp).await)
}

async fn setup_app(temp: &Path) -> (AppState, axum::Router, String, TenantScope) {
    let plugins_dir = temp.join("plugins");
    write_test_pack(&plugins_dir);
    let mut settings = Settings::for_test(temp);
    settings.plugins_dir = plugins_dir;
    let state = AppState::initialize(settings, None).unwrap();
    let app = build_router(state.clone());

    let boot = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/bootstrap")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "org_name": "Expiry Org",
                        "entity_name": "Expiry Entity",
                        "industry": "SaaS",
                        "admin_email": "admin@expiry.test",
                        "admin_name": "Expiry Admin",
                        "admin_password": "StrongAdminPassword123!"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(boot.status(), StatusCode::CREATED);
    let payload = body_json(boot).await;
    let token = payload["access_token"].as_str().unwrap().to_string();
    let scope = TenantScope {
        org_id: payload["user"]["org_id"].as_str().unwrap().to_string(),
        entity_id: payload["user"]["default_entity_id"]
            .as_str()
            .unwrap()
            .to_string(),
    };
    (state, app, token, scope)
}

#[tokio::test]
async fn expired_manual_and_collected_evidence_degrade_on_every_read_path() {
    let temp = tempfile::tempdir().unwrap();
    let (state, app, token, scope) = setup_app(temp.path()).await;

    // 1. Insert fresh collected evidence (1h old, max_age = 24h) and valid manual evidence (+30d).
    let now = Utc::now();
    let collected_at = (now - Duration::hours(1)).to_rfc3339();
    {
        let conn = state.db.lock();
        conn.execute(
            "INSERT INTO evidence (id, org_id, entity_id, plugin_instance_id, schema_version, source_plugin_id, evidence_type, resource_id, resource_name, collection_status, raw, normalized, content_hash, collected_at, created_at)
             VALUES (?1, ?2, ?3, 'inst-1', '1.0.0', 'platform.unit', 'unit.bucket', 'bucket-prod', 'bucket-prod', 'complete', '{}', '{\"encrypted\":true}', 'hash-col-1', ?4, ?4)",
            params!["ev-col-1", &scope.org_id, &scope.entity_id, &collected_at],
        )
        .unwrap();
    }
    let future_exp = (now + Duration::days(30)).to_rfc3339();
    let (status, _) = call(
        &app,
        "POST",
        "/v1/evidence/manual",
        &token,
        Some(json!({
            "control_id": "EXPIRY-MAN-01",
            "framework": "EXPIRY",
            "title": "Signed InfoSec Policy",
            "document_ref": "policy-2027.pdf",
            "file_type": "pdf",
            "attestation": "I attest this signed policy is current and covers EXPIRY-MAN-01.",
            "expires_at": future_exp
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, eval_body) = call(&app, "POST", "/v1/findings/evaluate", &token, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(eval_body["counts"]["pass"], 2);

    // Confirm both findings are persisted with `evidence_expires_at` and read as `pass`.
    let (status, pass_list) = call(&app, "GET", "/v1/findings?status=pass", &token, None).await;
    assert_eq!(status, StatusCode::OK);
    let pass_rows = pass_list.as_array().unwrap();
    assert_eq!(pass_rows.len(), 2);
    for row in pass_rows {
        assert!(
            row["evidence_expires_at"].is_string(),
            "passing finding must persist evidence_expires_at: {row}"
        );
    }

    // 2. Simulate time passing WITHOUT re-evaluating: backdate findings.evidence_expires_at
    // and manual_evidence_uploads.expires_at into the past, and also seed an expired
    // common_control_findings row.
    let past = (now - Duration::hours(2)).to_rfc3339();
    let stale_collected_at = (now - Duration::hours(48)).to_rfc3339();
    let finding_ids: Vec<String> = pass_rows
        .iter()
        .map(|r| r["id"].as_str().unwrap().to_string())
        .collect();
    {
        let conn = state.db.lock();
        conn.execute(
            "UPDATE findings SET evidence_expires_at = ?1 WHERE org_id = ?2 AND entity_id = ?3",
            params![&past, &scope.org_id, &scope.entity_id],
        )
        .unwrap();
        conn.execute(
            "UPDATE manual_evidence_uploads SET expires_at = ?1 WHERE org_id = ?2 AND entity_id = ?3",
            params![&past, &scope.org_id, &scope.entity_id],
        )
        .unwrap();
        // Insert a fresh stale collected evidence row to test collected-evidence export expiry
        // while keeping the immutable evidence table triggers intact.
        conn.execute(
            "INSERT INTO evidence (id, org_id, entity_id, plugin_instance_id, schema_version, source_plugin_id, evidence_type, resource_id, resource_name, collection_status, raw, normalized, content_hash, collected_at, created_at)
             VALUES ('ev-col-old', ?1, ?2, 'inst-1', '1.0.0', 'platform.unit', 'unit.bucket', 'bucket-prod', 'bucket-prod', 'complete', '{}', '{\"encrypted\":true}', 'hash-col-old', ?3, ?3)",
            params![&scope.org_id, &scope.entity_id, &stale_collected_at],
        )
        .unwrap();
        conn.execute(
            "UPDATE findings SET evidence_ids = '[\"ev-col-old\"]' WHERE control_id = 'EXPIRY-COL-01' AND org_id = ?1 AND entity_id = ?2",
            params![&scope.org_id, &scope.entity_id],
        )
        .unwrap();
        // Also ensure common_control_findings expired `pass` degrades on read path.
        conn.execute(
            "INSERT OR REPLACE INTO common_control_findings (id, org_id, entity_id, common_control_id, title, resource_id, status, reason, evidence_ids, details, evidence_expires_at, stale_at, first_seen, last_seen, created_at, updated_at)
             VALUES ('ccf-exp', ?1, ?2, 'IAM-01', 'Test CC', 'org:test', 'pass', 'Was passing', '[]', '{}', ?3, NULL, ?3, ?3, ?3, ?3)",
            params![&scope.org_id, &scope.entity_id, &past],
        )
        .unwrap();
    }

    // 3. Findings API: ?status=pass is empty; ?status=unknown returns both; detail degrades to unknown.
    let (status, pass_after) = call(&app, "GET", "/v1/findings?status=pass", &token, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(pass_after.as_array().unwrap().len(), 0);

    let (status, unknown_after) =
        call(&app, "GET", "/v1/findings?status=unknown", &token, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(unknown_after.as_array().unwrap().len(), 2);

    for fid in &finding_ids {
        let (status, detail) =
            call(&app, "GET", &format!("/v1/findings/{fid}"), &token, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(detail["status"], "unknown");
        assert!(
            detail["reason"]
                .as_str()
                .unwrap()
                .contains("Evidence expired"),
            "expected expiry reason, got: {}",
            detail["reason"]
        );
    }

    // 4. Overview & Posture API: never shows Pass or non-zero posture score.
    let (status, overview) = call(&app, "GET", "/v1/overview", &token, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(overview["overall_posture_score"], 0.0);
    assert_eq!(overview["status_counts"]["pass"], 0);
    assert_eq!(overview["status_counts"]["unknown"], 2);
    assert_eq!(overview["frameworks"][0]["pass_count"], 0);
    assert_eq!(overview["frameworks"][0]["unknown_count"], 2);

    // 5. Common-control posture API: never counts expired common_control_findings as Pass.
    let (status, cc_posture) = call(&app, "GET", "/v1/common-controls/posture", &token, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(cc_posture["overall"]["pass_count"], 0);

    // 6. Exports (preview, report model, CSV): never shows Pass; collected evidence marked stale.
    let conn = state.db.lock();
    let preview = preview_export(&conn, &scope, "admin@expiry.test", Some("EXPIRY"), None).unwrap();
    assert_eq!(preview.pass_count, 0);
    assert_eq!(preview.unknown_count, 2);

    let report =
        build_audit_report_data(&conn, &scope, "admin@expiry.test", Some("EXPIRY"), None).unwrap();
    assert_eq!(report.passing_controls, 0);
    assert_eq!(report.manual_passing_controls, 0);
    assert!(report.rows.iter().all(|r| r.finding.status == "unknown"));
    let col_ref = report
        .evidence_appendix
        .iter()
        .find(|e| e.reference_id == "ev-col-old")
        .expect("collected evidence reference present");
    assert_eq!(col_ref.kind, EvidenceReferenceKind::Collected);
    assert!(
        col_ref.expired,
        "collected evidence past max_age must be marked expired"
    );
    assert_eq!(col_ref.collection_status, "stale");

    let csv = render_csv_report(&report).unwrap();
    assert!(csv.contains(",unknown,"));
    assert!(!csv.contains(",pass,"));
}

#[tokio::test]
async fn quantifier_all_and_any_compute_expected_evidence_expiry() {
    let now = Utc::now();
    let scope = TenantScope {
        org_id: "o1".to_string(),
        entity_id: "e1".to_string(),
    };
    let make_ev = |id: &str, res: &str, age_hours: i64| EvidenceRow {
        id: id.to_string(),
        org_id: "o1".to_string(),
        entity_id: "e1".to_string(),
        plugin_instance_id: Some("inst-1".to_string()),
        schema_version: V1_SCHEMA_VERSION.to_string(),
        source_plugin_id: "platform.unit".to_string(),
        evidence_type: "unit.bucket".to_string(),
        resource_id: res.to_string(),
        resource_name: res.to_string(),
        collection_status: "complete".to_string(),
        collection_error: None,
        raw: json!({}),
        normalized: json!({"encrypted": true}),
        content_hash: "h".to_string(),
        supersedes_id: None,
        collected_at: now - Duration::hours(age_hours),
    };
    let ev_older = make_ev("ev1", "r1", 10); // expires at now + 14h
    let ev_newer = make_ev("ev2", "r2", 2); // expires at now + 22h
    let mut by_type = HashMap::new();
    by_type.insert(
        "unit.bucket".to_string(),
        vec![ev_older.clone(), ev_newer.clone()],
    );

    let base_control = |quantifier: &str| ControlDefinition {
        schema_version: V1_SCHEMA_VERSION.to_string(),
        control_id: "Q-01".to_string(),
        framework: "UNIT".to_string(),
        framework_version: "1".to_string(),
        title: "Quantifier test".to_string(),
        description: String::new(),
        category: "storage".to_string(),
        severity: Severity::High,
        requires: vec!["unit.bucket".to_string()],
        max_evidence_age_hours: 24,
        rule: RuleSpec {
            engine: RuleEngine::Yaml,
            quantifier: quantifier.to_string(),
            all_of: vec![RuleClause {
                field: "encrypted".to_string(),
                op: "eq".to_string(),
                value: Some(json!(true)),
                description: None,
            }],
            any_of: vec![],
            none_of: vec![],
            check_function: None,
            params: MapValue::new(),
        },
        manual_evidence: None,
        citations: vec![],
        remediation: String::new(),
        owner_role_hint: "admin".to_string(),
    };

    let executor = SubprocessPluginExecutor::new(std::time::Duration::from_secs(5));

    // `all`: each resource gets its own expiry = collected_at + 24h.
    let all_res = evaluate_control(
        &base_control("all"),
        &scope,
        &by_type,
        &[],
        None,
        &executor,
        now,
    )
    .await;
    assert_eq!(all_res.len(), 2);
    assert_eq!(all_res[0].status, EvaluationStatus::Pass);
    assert_eq!(
        all_res[0].evidence_expires_at,
        Some(ev_older.collected_at + Duration::hours(24))
    );
    assert_eq!(
        all_res[1].evidence_expires_at,
        Some(ev_newer.collected_at + Duration::hours(24))
    );

    // `any`: collapses to 1 org-level pass whose expiry is the *latest* among passing resources.
    let any_res = evaluate_control(
        &base_control("any"),
        &scope,
        &by_type,
        &[],
        None,
        &executor,
        now,
    )
    .await;
    assert_eq!(any_res.len(), 1);
    assert_eq!(any_res[0].status, EvaluationStatus::Pass);
    assert_eq!(
        any_res[0].evidence_expires_at,
        Some(ev_newer.collected_at + Duration::hours(24))
    );
}

#[tokio::test]
async fn accepted_risk_and_false_positive_require_review_date_and_expire_back_into_denominator() {
    let temp = tempfile::tempdir().unwrap();
    let (state, app, token, scope) = setup_app(temp.path()).await;

    let (status, _) = call(&app, "POST", "/v1/findings/evaluate", &token, None).await;
    assert_eq!(status, StatusCode::OK);
    let (_, list) = call(&app, "GET", "/v1/findings?framework=EXPIRY", &token, None).await;
    let finding_id = list.as_array().unwrap()[0]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Missing decision_review_date -> 400
    let (status, _) = call(
        &app,
        "PATCH",
        &format!("/v1/findings/{finding_id}"),
        &token,
        Some(json!({
            "remediation_status": "accepted_risk",
            "remediation_reason": "Compensating control"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Past decision_review_date -> 400
    let yesterday = (Utc::now() - Duration::days(1))
        .date_naive()
        .format("%Y-%m-%d")
        .to_string();
    let (status, _) = call(
        &app,
        "PATCH",
        &format!("/v1/findings/{finding_id}"),
        &token,
        Some(json!({
            "remediation_status": "false_positive",
            "remediation_reason": "Not applicable to this resource",
            "decision_review_date": yesterday
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Beyond 366 days -> 400
    let too_far = (Utc::now() + Duration::days(400))
        .date_naive()
        .format("%Y-%m-%d")
        .to_string();
    let (status, _) = call(
        &app,
        "PATCH",
        &format!("/v1/findings/{finding_id}"),
        &token,
        Some(json!({
            "remediation_status": "accepted_risk",
            "remediation_reason": "Too far out",
            "decision_review_date": too_far
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Valid future decision_review_date -> 200 and excluded from posture denominator.
    let valid_review = (Utc::now() + Duration::days(60))
        .date_naive()
        .format("%Y-%m-%d")
        .to_string();
    let (status, updated) = call(
        &app,
        "PATCH",
        &format!("/v1/findings/{finding_id}"),
        &token,
        Some(json!({
            "triage_note": "Signed off by CISO",
            "due_date": valid_review,
            "decision_review_date": valid_review,
            "remediation_status": "accepted_risk",
            "remediation_reason": "Temporary exception pending migration"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["decision_review_date"], valid_review);

    // Re-evaluation preserves triage & decision_review_date.
    let (status, _) = call(&app, "POST", "/v1/findings/evaluate", &token, None).await;
    assert_eq!(status, StatusCode::OK);
    let (_, after_eval) = call(
        &app,
        "GET",
        &format!("/v1/findings/{finding_id}"),
        &token,
        None,
    )
    .await;
    assert_eq!(after_eval["decision_review_date"], valid_review);
    assert_eq!(after_eval["remediation_status"], "accepted_risk");

    // While review date is active, 1 of 2 controls is excluded from denominator.
    {
        let conn = state.db.lock();
        let (fws, total, _) =
            compute_frameworks_summary(&conn, &scope.org_id, &scope.entity_id).unwrap();
        assert_eq!(fws[0].excluded_control_count, 1);
        assert_eq!(fws[0].control_count, 1);
        assert_eq!(total, 1);
    }

    // Backdate decision_review_date to yesterday -> control automatically re-enters denominator.
    {
        let conn = state.db.lock();
        conn.execute(
            "UPDATE findings SET decision_review_date = ?1 WHERE id = ?2",
            params![&yesterday, &finding_id],
        )
        .unwrap();
        let (fws, total, _) =
            compute_frameworks_summary(&conn, &scope.org_id, &scope.entity_id).unwrap();
        assert_eq!(fws[0].excluded_control_count, 0);
        assert_eq!(fws[0].control_count, 2);
        assert_eq!(total, 2);
    }
}

#[test]
fn v13_to_v14_migration_backfills_evidence_expires_at_for_existing_passes() {
    let temp = tempfile::tempdir().unwrap();
    let db_path = temp.path().join("upgrade_v13.db");

    // Create a database, then downgrade it to simulate a pre-v14 (v13) DB with a
    // passing finding whose evidence_expires_at is NULL.
    {
        let db = Database::open(&db_path).unwrap();
        let conn = db.lock();
        let now = Utc::now();
        let old_collected = (now - Duration::hours(48)).to_rfc3339();
        let now_str = now.to_rfc3339();
        conn.execute(
            "INSERT INTO organizations (id, name, slug, created_at, updated_at) VALUES ('o1', 'Org', 'org', ?1, ?1)",
            params![&now_str],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO entities (id, org_id, name, slug, created_at, updated_at) VALUES ('e1', 'o1', 'Ent', 'ent', ?1, ?1)",
            params![&now_str],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO controls (id, plugin_id, control_id, framework, framework_version, title, description, severity, requires, max_evidence_age_hours, rule, citations, remediation, created_at, updated_at)
             VALUES ('c1', 'p1', 'C-01', 'FW', '1', 'Title', 'Desc', 'high', '[\"t1\"]', 24, '{}', '[]', 'Rem', ?1, ?1)",
            params![&now_str],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO evidence (id, org_id, entity_id, schema_version, source_plugin_id, evidence_type, resource_id, resource_name, collection_status, raw, normalized, content_hash, collected_at, created_at)
             VALUES ('ev-1', 'o1', 'e1', '1.0.0', 'src', 't1', 'r1', 'r1', 'complete', '{}', '{}', 'h1', ?1, ?1)",
            params![&old_collected],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO findings (id, org_id, entity_id, framework, framework_version, control_id, control_title, severity, resource_id, status, reason, remediation, evidence_ids, details, evidence_expires_at, first_seen, last_seen, created_at, updated_at)
             VALUES ('f-1', 'o1', 'e1', 'FW', '1', 'C-01', 'Title', 'high', 'r1', 'pass', 'ok', 'Rem', '[\"ev-1\"]', '{}', NULL, ?1, ?1, ?1, ?1)",
            params![&now_str],
        )
        .unwrap();
    }

    // Reset user_version to 13 directly via rusqlite so Database::open runs v13 -> v14 backfill.
    {
        let raw = Connection::open(&db_path).unwrap();
        raw.execute_batch("PRAGMA user_version = 13;").unwrap();
    }

    let upgraded = Database::open(&db_path).unwrap();
    let conn = upgraded.lock();
    let ver: i64 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(ver, Database::CURRENT_SCHEMA_VERSION);

    let backfilled: Option<String> = conn
        .query_row(
            "SELECT evidence_expires_at FROM findings WHERE id = 'f-1'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(
        backfilled.is_some(),
        "v14 migration must backfill evidence_expires_at for existing pass findings"
    );

    // Because evidence was 48h old with max_age 24h, posture must immediately treat it as unknown.
    let (fws, _, pass) = compute_frameworks_summary(&conn, "o1", "e1").unwrap();
    assert_eq!(pass, 0);
    assert_eq!(fws[0].pass_count, 0);
    assert_eq!(fws[0].unknown_count, 1);
}

// ---------------------------------------------------------------------------
// Batch 2 tests: Scheduled Re-Evaluation & Resource Reconciliation
// ---------------------------------------------------------------------------

struct MockCollectorExecutor {
    next_batch: Mutex<Option<EvidenceBatch>>,
}

impl MockCollectorExecutor {
    fn new(batch: EvidenceBatch) -> Self {
        Self {
            next_batch: Mutex::new(Some(batch)),
        }
    }

    fn set_batch(&self, batch: EvidenceBatch) {
        *self.next_batch.lock().unwrap() = Some(batch);
    }
}

impl PluginExecutor for MockCollectorExecutor {
    fn health_check<'a>(
        &'a self,
        _plugin: &'a LoadedPlatformPlugin,
        _ctx: &'a CollectContext,
    ) -> Pin<Box<dyn Future<Output = Result<HealthCheckResult, String>> + Send + 'a>> {
        Box::pin(async {
            Ok(HealthCheckResult {
                ok: true,
                message: "ok".to_string(),
                details: MapValue::new(),
            })
        })
    }

    fn collect<'a>(
        &'a self,
        _plugin: &'a LoadedPlatformPlugin,
        _ctx: &'a CollectContext,
    ) -> Pin<Box<dyn Future<Output = Result<EvidenceBatch, String>> + Send + 'a>> {
        let batch = self.next_batch.lock().unwrap().clone();
        Box::pin(async move { batch.ok_or_else(|| "no mock batch configured".to_string()) })
    }

    fn evaluate_check<'a>(
        &'a self,
        _plugin: &'a LoadedCompliancePlugin,
        _ctx: &'a CheckContext,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<CheckResult>, String>> + Send + 'a>> {
        Box::pin(async { Ok(vec![]) })
    }
}

fn write_platform_plugin(plugins_dir: &Path, id: &str) {
    let dir = plugins_dir.join(id);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("manifest.yaml"),
        format!(
            r#"schema_version: "1.0.0"
id: "{id}"
name: "Mock Bucket Collector"
version: "0.1.0"
plugin_type: "platform"
sdk_version: ">=0.1.0,<0.2.0"
runtime: "node"
entrypoint: "index.js"
description: "Mock platform plugin for reconciliation tests."
provides_evidence_types:
  - "unit.bucket"
config_schema: []
permissions: []
"#
        ),
    )
    .unwrap();
    std::fs::write(dir.join("index.js"), "// mock\n").unwrap();
}

fn make_bucket_record(resource_id: &str, encrypted: bool) -> EvidenceRecord {
    EvidenceRecord {
        schema_version: V1_SCHEMA_VERSION.to_string(),
        evidence_type: "unit.bucket".to_string(),
        resource_id: resource_id.to_string(),
        resource_name: resource_id.to_string(),
        source_plugin_id: "unit.platform.buckets".to_string(),
        collection_status: CollectionStatus::Complete,
        collected_at: Utc::now(),
        raw: MapValue::new(),
        normalized: MapValue::from([("encrypted".to_string(), json!(encrypted))]),
        collection_error: None,
        content_hash: None,
    }
}

fn build_worker_ctx(state: &AppState) -> WorkerContext {
    WorkerContext {
        db: state.db.clone(),
        keyring: state.keyring.clone(),
        registry: state.registry.clone(),
        executor: state.executor.clone(),
        extensions: state.extensions.clone(),
        notify: Arc::new(Notify::new()),
        scheduler_enabled: true,
        metrics: state.metrics.clone(),
        retention: RetentionPolicy::default(),
    }
}

#[tokio::test]
async fn worker_scheduled_reevaluation_handles_expired_collected_manual_and_risk_decisions_idempotently()
 {
    let temp = tempfile::tempdir().unwrap();
    let (state, app, token, scope) = setup_app(temp.path()).await;
    let ctx = build_worker_ctx(&state);

    let now = Utc::now();
    // 1. Seed fresh collected evidence (1h old) + valid manual evidence (+30d), evaluate -> 2 passing.
    let fresh_ts = (now - Duration::hours(1)).to_rfc3339();
    {
        let conn = state.db.lock();
        conn.execute(
            "INSERT INTO evidence (id, org_id, entity_id, plugin_instance_id, schema_version, source_plugin_id, evidence_type, resource_id, resource_name, collection_status, raw, normalized, content_hash, collected_at, created_at)
             VALUES ('ev-w1', ?1, ?2, 'inst-w', '1.0.0', 'platform.unit', 'unit.bucket', 'bucket-w1', 'bucket-w1', 'complete', '{}', '{\"encrypted\":true}', 'h-w1', ?3, ?3)",
            params![&scope.org_id, &scope.entity_id, &fresh_ts],
        )
        .unwrap();
    }
    let future_exp = (now + Duration::days(30)).to_rfc3339();
    let (status, _) = call(
        &app,
        "POST",
        "/v1/evidence/manual",
        &token,
        Some(json!({
            "control_id": "EXPIRY-MAN-01",
            "framework": "EXPIRY",
            "title": "Worker Policy",
            "document_ref": "worker-policy.pdf",
            "file_type": "pdf",
            "attestation": "I attest this policy is valid and covers EXPIRY-MAN-01.",
            "expires_at": future_exp
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = call(&app, "POST", "/v1/findings/evaluate", &token, None).await;
    assert_eq!(status, StatusCode::OK);

    // Idle sweep: nothing expired yet -> 0 jobs enqueued.
    assert_eq!(enqueue_stale_reevaluations(&ctx, now), 0);

    // 2. Simulate both collected and manual evidence expiring in the DB.
    let expired_at = (now - Duration::hours(2)).to_rfc3339();
    let old_collected = (now - Duration::hours(48)).to_rfc3339();
    {
        let conn = state.db.lock();
        // Append a stale collected row with newer created_at? Better: advance `now` in sweep
        // OR set manual expires_at to past and collected finding evidence_expires_at to past.
        conn.execute(
            "UPDATE manual_evidence_uploads SET expires_at = ?1 WHERE org_id = ?2 AND entity_id = ?3",
            params![&expired_at, &scope.org_id, &scope.entity_id],
        )
        .unwrap();
        // Insert an older-collected evidence row for a second resource and point finding expiry to past;
        // for collected expiry, advance `now` by 30h on the finding so evaluate_controls_for_tenant sees
        // manual expired AND we also test collected expiry directly below.
        conn.execute(
            "UPDATE findings SET evidence_expires_at = ?1 WHERE org_id = ?2 AND entity_id = ?3 AND control_id = 'EXPIRY-MAN-01'",
            params![&expired_at, &scope.org_id, &scope.entity_id],
        )
        .unwrap();
        // Also insert an expired common_control_findings row for the tenant's org resource.
        let org_res = format!("org:{}", scope.entity_id);
        conn.execute(
            "INSERT OR REPLACE INTO common_control_findings (id, org_id, entity_id, common_control_id, title, resource_id, status, reason, evidence_ids, details, evidence_expires_at, stale_at, first_seen, last_seen, created_at, updated_at)
             VALUES ('ccf-w1', ?1, ?2, 'IAM-01', 'CC', ?3, 'pass', 'ok', '[]', '{}', ?4, NULL, ?4, ?4, ?4, ?4)",
            params![&scope.org_id, &scope.entity_id, &org_res, &expired_at],
        )
        .unwrap();
        // Also add a stale collected evidence row for a second resource (48h old) that was
        // previously persisted as `pass`.
        conn.execute(
            "INSERT INTO evidence (id, org_id, entity_id, plugin_instance_id, schema_version, source_plugin_id, evidence_type, resource_id, resource_name, collection_status, raw, normalized, content_hash, collected_at, created_at)
             VALUES ('ev-w-stale', ?1, ?2, 'inst-w', '1.0.0', 'platform.unit', 'unit.bucket', 'bucket-stale', 'bucket-stale', 'complete', '{}', '{\"encrypted\":true}', 'h-ws', ?3, ?3)",
            params![&scope.org_id, &scope.entity_id, &old_collected],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO findings (id, org_id, entity_id, framework, framework_version, control_id, control_title, severity, resource_id, status, reason, remediation, evidence_ids, details, evidence_expires_at, stale_at, first_seen, last_seen, created_at, updated_at)
             VALUES ('f-col-stale', ?1, ?2, 'EXPIRY', '1', 'EXPIRY-COL-01', 'Buckets enforce encryption', 'critical', 'bucket-stale', 'pass', 'was ok', 'Rem', '[\"ev-w-stale\"]', '{}', ?3, NULL, ?3, ?3, ?3, ?3)",
            params![&scope.org_id, &scope.entity_id, &expired_at],
        )
        .unwrap();
    }

    // Sweep detects expired manual + collected + common-control findings -> enqueues 1 deduplicated job.
    assert_eq!(enqueue_stale_reevaluations(&ctx, now), 1);
    // Repeated sweep while queued must NOT enqueue a duplicate job.
    assert_eq!(enqueue_stale_reevaluations(&ctx, now), 0);

    // Process the queued re-evaluation job.
    assert!(process_next_queued_job(&ctx).await);

    // Verify persisted findings transitioned to `unknown`, history recorded, and posture snapshot updated.
    {
        let conn = state.db.lock();
        let man_status: String = conn
            .query_row(
                "SELECT status FROM findings WHERE org_id = ?1 AND entity_id = ?2 AND control_id = 'EXPIRY-MAN-01'",
                params![&scope.org_id, &scope.entity_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(man_status, "unknown");

        let col_stale_status: String = conn
            .query_row(
                "SELECT status FROM findings WHERE id = 'f-col-stale'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(col_stale_status, "unknown");

        let hist_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM finding_history WHERE finding_id = 'f-col-stale' AND previous_status = 'pass' AND new_status = 'unknown' AND actor_id = 'system:worker'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(hist_count, 1);

        let snap_pass: i64 = conn
            .query_row(
                "SELECT pass_count FROM posture_snapshots WHERE org_id = ?1 AND entity_id = ?2 AND framework = 'EXPIRY' ORDER BY snapshot_date DESC LIMIT 1",
                params![&scope.org_id, &scope.entity_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            snap_pass, 0,
            "posture snapshot must reflect degraded controls"
        );
    }

    // Subsequent sweep after re-evaluation must NOT re-enqueue anything (no loop).
    assert_eq!(enqueue_stale_reevaluations(&ctx, now), 0);

    // 3. Expired risk decision triggers posture refresh once per UTC day and does not repeat.
    let yesterday = (now - Duration::days(1))
        .date_naive()
        .format("%Y-%m-%d")
        .to_string();
    {
        let conn = state.db.lock();
        conn.execute(
            "UPDATE findings SET remediation_status = 'accepted_risk', remediation_reason = 'Temp', decision_review_date = ?1
             WHERE org_id = ?2 AND entity_id = ?3 AND control_id = 'EXPIRY-MAN-01'",
            params![&yesterday, &scope.org_id, &scope.entity_id],
        )
        .unwrap();
    }
    assert_eq!(enqueue_stale_reevaluations(&ctx, now), 1);
    assert!(process_next_queued_job(&ctx).await);
    // Repeated sweep on the same UTC day must NOT re-enqueue.
    assert_eq!(enqueue_stale_reevaluations(&ctx, now), 0);
}

#[tokio::test]
async fn resource_reconciliation_soft_marks_missing_on_complete_ignores_partial_and_error_and_recovers_on_reappear()
 {
    let temp = tempfile::tempdir().unwrap();
    let plugins_dir = temp.path().join("plugins");
    write_test_pack(&plugins_dir);
    write_platform_plugin(&plugins_dir, "unit.platform.buckets");

    let mut settings = Settings::for_test(temp.path());
    settings.plugins_dir = plugins_dir;
    let state = AppState::initialize(settings, None).unwrap();
    let app = build_router(state.clone());

    let boot = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/bootstrap")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "org_name": "Recon Org",
                        "entity_name": "Recon Entity",
                        "industry": "SaaS",
                        "admin_email": "admin@recon.test",
                        "admin_name": "Recon Admin",
                        "admin_password": "StrongAdminPassword123!"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(boot.status(), StatusCode::CREATED);
    let payload = body_json(boot).await;
    let token = payload["access_token"].as_str().unwrap().to_string();
    let scope = TenantScope {
        org_id: payload["user"]["org_id"].as_str().unwrap().to_string(),
        entity_id: payload["user"]["default_entity_id"]
            .as_str()
            .unwrap()
            .to_string(),
    };

    // Register a plugin_instance row for our mock collector.
    let now_str = Utc::now().to_rfc3339();
    let inst_id = "inst-buckets-1";
    {
        let conn = state.db.lock();
        conn.execute(
            "INSERT INTO plugin_instances (id, org_id, entity_id, plugin_id, plugin_version, display_name, config, secret_refs, status, enabled, created_at, updated_at)
             VALUES (?1, ?2, ?3, 'unit.platform.buckets', '0.1.0', 'Buckets 1', '{}', '{}', 'configured', 1, ?4, ?4)",
            params![inst_id, &scope.org_id, &scope.entity_id, &now_str],
        )
        .unwrap();
    }

    let reg = state.registry.read().unwrap().clone();
    let mock_exec = MockCollectorExecutor::new(EvidenceBatch {
        status: CollectionStatus::Complete,
        records: vec![
            make_bucket_record("bucket-a", true),
            make_bucket_record("bucket-b", false),
        ],
        errors: vec![],
    });

    // 1. First Complete collection: bucket-a (pass) and bucket-b (fail).
    let out1 = collect_for_instance(
        &state.db,
        &scope,
        &state.keyring,
        &reg,
        &mock_exec,
        state.extensions.as_ref(),
        inst_id,
        "admin@recon.test",
        true,
    )
    .await
    .unwrap();
    assert_eq!(out1.records_stored, 2);

    // Add triage fields onto bucket-b so we can verify they survive stale-marking and recovery.
    let (_, list) = call(
        &app,
        "GET",
        "/v1/findings?control_id=EXPIRY-COL-01",
        &token,
        None,
    )
    .await;
    let bucket_b_id = list
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["resource_id"] == "bucket-b")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let review_date = (Utc::now() + Duration::days(60))
        .date_naive()
        .format("%Y-%m-%d")
        .to_string();
    let (st, _) = call(
        &app,
        "PATCH",
        &format!("/v1/findings/{bucket_b_id}"),
        &token,
        Some(json!({
            "triage_note": "Keep this note across disappearance",
            "due_date": review_date,
            "decision_review_date": review_date,
            "remediation_status": "accepted_risk",
            "remediation_reason": "Legacy bucket scheduled for decommission"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 2. Partial collection returning only bucket-a MUST NOT mark bucket-b stale.
    mock_exec.set_batch(EvidenceBatch {
        status: CollectionStatus::Partial,
        records: vec![make_bucket_record("bucket-a", true)],
        errors: vec!["throttled on page 2".to_string()],
    });
    let _ = collect_for_instance(
        &state.db,
        &scope,
        &state.keyring,
        &reg,
        &mock_exec,
        state.extensions.as_ref(),
        inst_id,
        "admin@recon.test",
        true,
    )
    .await
    .unwrap();
    let (_, after_partial) = call(
        &app,
        "GET",
        "/v1/findings?control_id=EXPIRY-COL-01",
        &token,
        None,
    )
    .await;
    assert_eq!(
        after_partial.as_array().unwrap().len(),
        2,
        "Partial collection must not mark bucket-b stale"
    );

    // 3. Error collection returning empty records MUST NOT mark bucket-b stale.
    mock_exec.set_batch(EvidenceBatch {
        status: CollectionStatus::Error,
        records: vec![],
        errors: vec!["upstream 503".to_string()],
    });
    let _ = collect_for_instance(
        &state.db,
        &scope,
        &state.keyring,
        &reg,
        &mock_exec,
        state.extensions.as_ref(),
        inst_id,
        "admin@recon.test",
        true,
    )
    .await
    .unwrap();
    let (_, after_error) = call(
        &app,
        "GET",
        "/v1/findings?control_id=EXPIRY-COL-01",
        &token,
        None,
    )
    .await;
    assert_eq!(
        after_error.as_array().unwrap().len(),
        2,
        "Error collection must not mark bucket-b stale"
    );

    // 4. Complete collection with only bucket-a -> bucket-b is soft-marked stale!
    mock_exec.set_batch(EvidenceBatch {
        status: CollectionStatus::Complete,
        records: vec![make_bucket_record("bucket-a", true)],
        errors: vec![],
    });
    let _ = collect_for_instance(
        &state.db,
        &scope,
        &state.keyring,
        &reg,
        &mock_exec,
        state.extensions.as_ref(),
        inst_id,
        "admin@recon.test",
        true,
    )
    .await
    .unwrap();

    // Default active findings list shows only bucket-a; include_stale=true still shows bucket-b.
    let (_, active_list) = call(
        &app,
        "GET",
        "/v1/findings?control_id=EXPIRY-COL-01",
        &token,
        None,
    )
    .await;
    assert_eq!(active_list.as_array().unwrap().len(), 1);
    assert_eq!(
        active_list.as_array().unwrap()[0]["resource_id"],
        "bucket-a"
    );

    let (_, with_stale) = call(
        &app,
        "GET",
        "/v1/findings?control_id=EXPIRY-COL-01&include_stale=true",
        &token,
        None,
    )
    .await;
    assert_eq!(with_stale.as_array().unwrap().len(), 2);

    // Verify bucket-b preserved its triage fields and recorded exactly ONE stale history entry.
    let (_, stale_detail) = call(
        &app,
        "GET",
        &format!("/v1/findings/{bucket_b_id}"),
        &token,
        None,
    )
    .await;
    assert!(stale_detail["stale_at"].is_string());
    assert_eq!(
        stale_detail["triage_note"],
        "Keep this note across disappearance"
    );
    assert_eq!(stale_detail["remediation_status"], "accepted_risk");
    assert_eq!(stale_detail["decision_review_date"], review_date);
    let stale_hist_count = stale_detail["history"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|h| h["new_status"] == "stale")
        .count();
    assert_eq!(stale_hist_count, 1);

    // Re-evaluating again must be idempotent (no duplicate stale history entries).
    evaluate_controls_for_tenant(
        &state.db,
        &scope,
        &reg,
        &mock_exec,
        state.extensions.as_ref(),
        "admin@recon.test",
        None,
        None,
    )
    .await
    .unwrap();
    let (_, stale_detail_2) = call(
        &app,
        "GET",
        &format!("/v1/findings/{bucket_b_id}"),
        &token,
        None,
    )
    .await;
    let stale_hist_count_2 = stale_detail_2["history"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|h| h["new_status"] == "stale")
        .count();
    assert_eq!(stale_hist_count_2, 1, "stale history must be idempotent");

    // 5. Resource reappears in a later Complete collection -> reactivates and clears stale_at.
    mock_exec.set_batch(EvidenceBatch {
        status: CollectionStatus::Complete,
        records: vec![
            make_bucket_record("bucket-a", true),
            make_bucket_record("bucket-b", true),
        ],
        errors: vec![],
    });
    let _ = collect_for_instance(
        &state.db,
        &scope,
        &state.keyring,
        &reg,
        &mock_exec,
        state.extensions.as_ref(),
        inst_id,
        "admin@recon.test",
        true,
    )
    .await
    .unwrap();

    let (_, recovered) = call(
        &app,
        "GET",
        &format!("/v1/findings/{bucket_b_id}"),
        &token,
        None,
    )
    .await;
    assert!(
        recovered["stale_at"].is_null(),
        "stale_at must clear on recovery"
    );
    assert_eq!(recovered["status"], "pass");
    assert_eq!(
        recovered["triage_note"],
        "Keep this note across disappearance"
    );
    assert_eq!(recovered["decision_review_date"], review_date);

    // Recovery with the SAME status (`pass` -> `stale` -> `pass`) must record
    // exactly one recovery history entry.
    let recovery_entries: Vec<&Value> = recovered["history"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|h| h["previous_status"] == "stale" && h["new_status"] == "pass")
        .collect();
    assert_eq!(
        recovery_entries.len(),
        1,
        "expected exactly one stale->pass recovery history entry: {:?}",
        recovered["history"]
    );
    assert!(
        recovery_entries[0]["reason"]
            .as_str()
            .unwrap_or("")
            .contains("recovered from stale")
    );

    // Repeated evaluation after recovery must NOT emit duplicate recovery entries.
    evaluate_controls_for_tenant(
        &state.db,
        &scope,
        &reg,
        &mock_exec,
        state.extensions.as_ref(),
        "admin@recon.test",
        None,
        None,
    )
    .await
    .unwrap();
    let (_, after_repeat_eval) = call(
        &app,
        "GET",
        &format!("/v1/findings/{bucket_b_id}"),
        &token,
        None,
    )
    .await;
    let recovery_entries_after = after_repeat_eval["history"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|h| h["previous_status"] == "stale" && h["new_status"] == "pass")
        .count();
    assert_eq!(
        recovery_entries_after, 1,
        "subsequent evaluations after recovery must not duplicate recovery history"
    );
}

#[test]
fn inventory_reconciliation_isolates_tenants_instances_and_evidence_types() {
    let temp = tempfile::tempdir().unwrap();
    let db = Database::open(&temp.path().join("iso.db")).unwrap();
    let conn = db.lock();
    let now = Utc::now().to_rfc3339();

    for (org, ent) in [("o1", "e1"), ("o2", "e2")] {
        conn.execute(
            "INSERT INTO organizations (id, name, slug, created_at, updated_at) VALUES (?1, ?1, ?1, ?2, ?2)",
            params![org, &now],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO entities (id, org_id, name, slug, created_at, updated_at) VALUES (?1, ?2, ?1, ?1, ?3, ?3)",
            params![ent, org, &now],
        )
        .unwrap();
    }

    let scope1 = TenantScope {
        org_id: "o1".to_string(),
        entity_id: "e1".to_string(),
    };
    let scope2 = TenantScope {
        org_id: "o2".to_string(),
        entity_id: "e2".to_string(),
    };
    let types = vec!["unit.bucket".to_string()];

    // Seed identical resource_id across tenant 1 (inst-1 and inst-2) and tenant 2 (inst-1).
    reconcile_collected_inventory(
        &conn,
        &scope1,
        "inst-1",
        &types,
        &[make_bucket_record("shared-res", true)],
        &now,
    )
    .unwrap();
    reconcile_collected_inventory(
        &conn,
        &scope1,
        "inst-2",
        &types,
        &[make_bucket_record("shared-res", true)],
        &now,
    )
    .unwrap();
    reconcile_collected_inventory(
        &conn,
        &scope2,
        "inst-1",
        &types,
        &[make_bucket_record("shared-res", true)],
        &now,
    )
    .unwrap();

    // Also seed a different evidence_type on (scope1, inst-1).
    let mut other_rec = make_bucket_record("shared-res", true);
    other_rec.evidence_type = "unit.other".to_string();
    reconcile_collected_inventory(
        &conn,
        &scope1,
        "inst-1",
        &["unit.other".to_string()],
        &[other_rec],
        &now,
    )
    .unwrap();

    // Now (scope1, inst-1) completes with zero unit.bucket records.
    let deactivated =
        reconcile_collected_inventory(&conn, &scope1, "inst-1", &types, &[], &now).unwrap();
    assert_eq!(deactivated, 1);

    let is_active = |org: &str, ent: &str, inst: &str, ev_type: &str| -> i64 {
        conn.query_row(
            "SELECT active FROM collected_resource_inventory
             WHERE org_id = ?1 AND entity_id = ?2 AND plugin_instance_id = ?3
               AND evidence_type = ?4 AND resource_id = 'shared-res'",
            params![org, ent, inst, ev_type],
            |r| r.get(0),
        )
        .unwrap()
    };

    assert_eq!(is_active("o1", "e1", "inst-1", "unit.bucket"), 0);
    assert_eq!(is_active("o1", "e1", "inst-2", "unit.bucket"), 1);
    assert_eq!(is_active("o2", "e2", "inst-1", "unit.bucket"), 1);
    assert_eq!(is_active("o1", "e1", "inst-1", "unit.other"), 1);
}

// ---------------------------------------------------------------------------
// Batch 3 tests: Export summary counts, CSV review date, PDF & JSON consistency
// ---------------------------------------------------------------------------

#[tokio::test]
async fn exports_report_active_risk_decisions_and_exclude_expired_or_stale_from_counts() {
    let temp = tempfile::tempdir().unwrap();
    let (state, app, token, scope) = setup_app(temp.path()).await;

    let (st, _) = call(&app, "POST", "/v1/findings/evaluate", &token, None).await;
    assert_eq!(st, StatusCode::OK);

    let (_, list) = call(&app, "GET", "/v1/findings?framework=EXPIRY", &token, None).await;
    let rows = list.as_array().unwrap();
    assert_eq!(rows.len(), 2);
    let f1_id = rows[0]["id"].as_str().unwrap().to_string();
    let f2_id = rows[1]["id"].as_str().unwrap().to_string();

    let valid_review = (Utc::now() + Duration::days(60))
        .date_naive()
        .format("%Y-%m-%d")
        .to_string();

    // Mark f1 as accepted_risk and f2 as false_positive with valid future review dates.
    let (st, _) = call(
        &app,
        "PATCH",
        &format!("/v1/findings/{f1_id}"),
        &token,
        Some(json!({
            "remediation_status": "accepted_risk",
            "remediation_reason": "Compensating control verified",
            "decision_review_date": valid_review
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _) = call(
        &app,
        "PATCH",
        &format!("/v1/findings/{f2_id}"),
        &token,
        Some(json!({
            "remediation_status": "false_positive",
            "remediation_reason": "Control not applicable to test bucket",
            "decision_review_date": valid_review
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 1. Export Preview API returns explicit active counts.
    let (st, preview_json) = call(
        &app,
        "POST",
        "/v1/exports/preview",
        &token,
        Some(json!({ "framework": "EXPIRY" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{preview_json}");
    assert_eq!(preview_json["accepted_risk_count"], 1);
    assert_eq!(preview_json["false_positive_count"], 1);
    assert_eq!(preview_json["excluded_control_count"], 2);

    // 2. JSON export carries the exact same summary metadata.
    let (st, created_json) = call(
        &app,
        "POST",
        "/v1/exports",
        &token,
        Some(json!({ "format": "json", "framework": "EXPIRY" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{created_json}");
    let json_id = created_json["id"].as_str().unwrap();
    let (st, downloaded_json) = call(
        &app,
        "GET",
        &format!("/v1/exports/{json_id}/download"),
        &token,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(downloaded_json["accepted_risk_count"], 1);
    assert_eq!(downloaded_json["false_positive_count"], 1);
    assert_eq!(downloaded_json["excluded_control_count"], 2);

    // 3. CSV includes `decision_review_date` column with the review date.
    {
        let conn = state.db.lock();
        let report =
            build_audit_report_data(&conn, &scope, "admin@expiry.test", Some("EXPIRY"), None)
                .unwrap();
        assert_eq!(report.accepted_risk_count, 1);
        assert_eq!(report.false_positive_count, 1);
        assert_eq!(report.excluded_control_count, 2);

        let csv = render_csv_report(&report).unwrap();
        let header = csv.lines().next().unwrap();
        assert!(
            header.ends_with(",decision_review_date"),
            "CSV header must include decision_review_date: {header}"
        );
        assert!(csv.contains(&valid_review));

        // 4. PDF renders without error and includes the active risk decisions bar.
        let pdf = sampati_core::core::pdf_report::render_pdf_report(&report, "rep-risk-1").unwrap();
        assert!(pdf.bytes.starts_with(b"%PDF-1.4"));
    }

    // 5. Expire f1's review date and soft-mark f2 stale -> active counts drop to 0,
    // and expired f1 returns to the posture denominator.
    let yesterday = (Utc::now() - Duration::days(1))
        .date_naive()
        .format("%Y-%m-%d")
        .to_string();
    let now_str = Utc::now().to_rfc3339();
    {
        let conn = state.db.lock();
        conn.execute(
            "UPDATE findings SET decision_review_date = ?1 WHERE id = ?2",
            params![&yesterday, &f1_id],
        )
        .unwrap();
        conn.execute(
            "UPDATE findings SET stale_at = ?1 WHERE id = ?2",
            params![&now_str, &f2_id],
        )
        .unwrap();
    }

    let (st, preview_after) = call(
        &app,
        "POST",
        "/v1/exports/preview",
        &token,
        Some(json!({ "framework": "EXPIRY" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(preview_after["accepted_risk_count"], 0);
    assert_eq!(preview_after["false_positive_count"], 0);
    assert_eq!(preview_after["excluded_control_count"], 0);
    assert_eq!(preview_after["total_controls"], 2);
}

#[tokio::test]
async fn worker_idempotency_allows_new_expiry_after_failed_job_without_retry_loops() {
    let temp = tempfile::tempdir().unwrap();
    let (state, _app, _token, scope) = setup_app(temp.path()).await;
    let ctx = build_worker_ctx(&state);

    let now = Utc::now();
    let t1_exp = (now - Duration::hours(2)).to_rfc3339();
    let t0_exp = (now - Duration::hours(5)).to_rfc3339();
    let old_collected = (now - Duration::hours(48)).to_rfc3339();

    // 1. Seed Finding A with expired collected evidence (`t1_exp = now - 2h`).
    {
        let conn = state.db.lock();
        conn.execute(
            "INSERT INTO evidence (id, org_id, entity_id, plugin_instance_id, schema_version, source_plugin_id, evidence_type, resource_id, resource_name, collection_status, raw, normalized, content_hash, collected_at, created_at)
             VALUES ('ev-fail-a', ?1, ?2, 'inst-f', '1.0.0', 'platform.unit', 'unit.bucket', 'bucket-fail-a', 'bucket-fail-a', 'complete', '{}', '{\"encrypted\":true}', 'h-fa', ?3, ?3)",
            params![&scope.org_id, &scope.entity_id, &old_collected],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO findings (id, org_id, entity_id, framework, framework_version, control_id, control_title, severity, resource_id, status, reason, remediation, evidence_ids, details, evidence_expires_at, stale_at, first_seen, last_seen, created_at, updated_at)
             VALUES ('f-fail-a', ?1, ?2, 'EXPIRY', '1', 'EXPIRY-COL-01', 'Buckets enforce encryption', 'critical', 'bucket-fail-a', 'pass', 'ok', 'Rem', '[\"ev-fail-a\"]', '{}', ?3, NULL, ?3, ?3, ?3, ?3)",
            params![&scope.org_id, &scope.entity_id, &t1_exp],
        )
        .unwrap();
    }

    // Sweep enqueues 1 job; duplicate sweep while queued enqueues 0.
    assert_eq!(enqueue_stale_reevaluations(&ctx, now), 1);
    assert_eq!(enqueue_stale_reevaluations(&ctx, now), 0);

    // 2. Simulate the queued job transitioning to `running` (still deduplicated) and then
    // failing permanently (`status = 'failed'`).
    {
        let conn = state.db.lock();
        conn.execute(
            "UPDATE job_runs SET status = 'running' WHERE job_type = 'reevaluate_stale'",
            [],
        )
        .unwrap();
    }
    assert_eq!(
        enqueue_stale_reevaluations(&ctx, now),
        0,
        "running job must prevent duplicate scheduling"
    );
    {
        let conn = state.db.lock();
        conn.execute(
            "UPDATE job_runs SET status = 'failed', error_message = 'simulated permanent failure' WHERE job_type = 'reevaluate_stale'",
            [],
        )
        .unwrap();
    }

    // With no new expiry, repeated sweeps must NOT create an endless retry loop.
    assert_eq!(
        enqueue_stale_reevaluations(&ctx, now),
        0,
        "failed job must not spin-loop when expired set is unchanged"
    );

    // 3. A second finding B expires with an EARLIER timestamp (`t0_exp < t1_exp`),
    // which previously left `MAX(evidence_expires_at)` unchanged.
    {
        let conn = state.db.lock();
        conn.execute(
            "INSERT INTO evidence (id, org_id, entity_id, plugin_instance_id, schema_version, source_plugin_id, evidence_type, resource_id, resource_name, collection_status, raw, normalized, content_hash, collected_at, created_at)
             VALUES ('ev-fail-b', ?1, ?2, 'inst-f', '1.0.0', 'platform.unit', 'unit.bucket', 'bucket-fail-b', 'bucket-fail-b', 'complete', '{}', '{\"encrypted\":true}', 'h-fb', ?3, ?3)",
            params![&scope.org_id, &scope.entity_id, &old_collected],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO findings (id, org_id, entity_id, framework, framework_version, control_id, control_title, severity, resource_id, status, reason, remediation, evidence_ids, details, evidence_expires_at, stale_at, first_seen, last_seen, created_at, updated_at)
             VALUES ('f-fail-b', ?1, ?2, 'EXPIRY', '1', 'EXPIRY-COL-01', 'Buckets enforce encryption', 'critical', 'bucket-fail-b', 'pass', 'ok', 'Rem', '[\"ev-fail-b\"]', '{}', ?3, NULL, ?3, ?3, ?3, ?3)",
            params![&scope.org_id, &scope.entity_id, &t0_exp],
        )
        .unwrap();
    }

    // The expired set fingerprint changed -> must enqueue 1 new job!
    assert_eq!(
        enqueue_stale_reevaluations(&ctx, now),
        1,
        "new expiry after failed job must enqueue a fresh re-evaluation job"
    );

    // Process the new job -> succeeds, degrades both expired findings to `unknown`.
    assert!(process_next_queued_job(&ctx).await);

    {
        let conn = state.db.lock();
        let st_a: String = conn
            .query_row(
                "SELECT status FROM findings WHERE id = 'f-fail-a'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let st_b: String = conn
            .query_row(
                "SELECT status FROM findings WHERE id = 'f-fail-b'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(st_a, "unknown");
        assert_eq!(st_b, "unknown");

        let succeeded_jobs: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM job_runs WHERE job_type = 'reevaluate_stale' AND status = 'succeeded'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(succeeded_jobs, 1);
    }

    // After successful evaluation, subsequent sweeps enqueue 0 jobs.
    assert_eq!(enqueue_stale_reevaluations(&ctx, now), 0);
}
