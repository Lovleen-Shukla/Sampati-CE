// SPDX-License-Identifier: AGPL-3.0-or-later
//! Issue #151: upgrade/migration safety, audit completeness and
//! tamper detection, and lawful erasure that keeps the audit hash
//! chain valid.

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use sampati_core::api::{AppState, build_router};
use sampati_core::config::Settings;
use sampati_core::core::audit::{append_audit_event, erase_user_personal_data, verify_audit_chain};
use sampati_core::db::Database;
use serde_json::{Value, json};
use tower::ServiceExt;

/// Session tokens are returned only in the HttpOnly cookie, never in
/// the response body. Like a real client, tests read the token from
/// Set-Cookie; it is surfaced as `access_token` purely so test call
/// sites can use it as a bearer token.
fn cookie_session_token(headers: &axum::http::HeaderMap) -> Option<String> {
    for cookie in headers.get_all(axum::http::header::SET_COOKIE) {
        let Ok(cookie) = cookie.to_str() else {
            continue;
        };
        let Some((name, rest)) = cookie.split_once('=') else {
            continue;
        };
        if name == "sampati_session" || name == "sampati_demo_session" {
            let token = rest.split(';').next().unwrap_or_default();
            if !token.is_empty() {
                return Some(token.to_string());
            }
        }
    }
    None
}

async fn body_json(resp: axum::response::Response) -> Value {
    let cookie_token = cookie_session_token(resp.headers());
    let bytes = to_bytes(resp.into_body(), 10 * 1024 * 1024).await.unwrap();
    let mut value: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    if let (Some(token), Some(obj)) = (cookie_token, value.as_object_mut()) {
        obj.entry("access_token".to_string())
            .or_insert(Value::String(token));
    }
    value
}

fn seed_org(db: &Database) {
    let conn = db.lock();
    conn.execute_batch(
        "INSERT INTO organizations (id, name, slug, created_at, updated_at)
         VALUES ('org-1', 'Acme', 'acme', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');
         INSERT INTO entities (id, org_id, name, slug, created_at, updated_at)
         VALUES ('ent-1', 'org-1', 'Acme India', 'acme-india', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');
         INSERT INTO users (id, org_id, default_entity_id, email, full_name, password_hash, role, is_active, created_at, updated_at)
         VALUES ('user-admin', 'org-1', 'ent-1', 'admin@acme.in', 'Asha Rao', 'hash', 'admin', 1, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');
         INSERT INTO users (id, org_id, default_entity_id, email, full_name, password_hash, role, is_active, created_at, updated_at)
         VALUES ('user-1', 'org-1', 'ent-1', 'ravi@acme.in', 'Ravi Kumar', 'hash', 'editor', 1, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');",
    )
    .unwrap();
}

#[test]
fn upgrade_takes_pre_migration_backup_and_records_status() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("sampati.db");
    {
        let db = Database::open(&path).unwrap();
        seed_org(&db);
        // Simulate an older installation.
        db.lock().execute_batch("PRAGMA user_version = 7;").unwrap();
    }
    let db = Database::open(&path).unwrap();
    let status = db.migration_status();
    assert!(status.migrated, "upgrade must be reported: {status:?}");
    assert_eq!(status.from_version, 7);
    assert_eq!(status.to_version, Database::CURRENT_SCHEMA_VERSION);
    let backup_name = status
        .pre_migration_backup
        .clone()
        .expect("pre-migration backup must be taken");
    let backup_path = temp.path().join(&backup_name);
    assert!(backup_path.is_file(), "backup file must exist beside db");
    // The backup holds the pre-upgrade data at the old version.
    let backup_db = Database::open(&backup_path).unwrap();
    let orgs: i64 = backup_db
        .lock()
        .query_row("SELECT COUNT(*) FROM organizations", [], |r| r.get(0))
        .unwrap();
    assert_eq!(orgs, 1);
    // Migration history recorded.
    let history: i64 = db
        .lock()
        .query_row(
            "SELECT COUNT(*) FROM migration_history WHERE from_version = 7",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(history, 1);
    // Reopening at the current version takes no new backup.
    drop(db);
    let db = Database::open(&path).unwrap();
    assert!(!db.migration_status().migrated);
    assert!(db.migration_status().pre_migration_backup.is_none());
}

#[test]
fn downgrade_refusal_leaves_data_untouched() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("sampati.db");
    {
        let db = Database::open(&path).unwrap();
        seed_org(&db);
        db.lock()
            .execute_batch("PRAGMA user_version = 99;")
            .unwrap();
    }
    let err = Database::open(&path).err().expect("downgrade must refuse");
    assert!(
        err.contains("refusing to downgrade"),
        "clear refusal: {err}"
    );
    assert!(err.contains("not touched"), "data-intact promise: {err}");
    // No backup/migration artefacts were created.
    let files: Vec<String> = std::fs::read_dir(temp.path())
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().to_string()))
        .collect();
    assert!(
        !files.iter().any(|f| f.contains("pre-migration")),
        "no migration attempted on downgrade: {files:?}"
    );
}

#[test]
fn audit_chain_detects_tampering() {
    let db = Database::open_in_memory().unwrap();
    seed_org(&db);
    let conn = db.lock();
    append_audit_event(
        &conn,
        "org-1",
        Some("ent-1"),
        "admin@acme.in",
        "auth.login",
        "user-admin",
        json!({"email": "admin@acme.in"}),
    )
    .unwrap();
    append_audit_event(
        &conn,
        "org-1",
        Some("ent-1"),
        "ravi@acme.in",
        "export.download",
        "exp-1",
        json!({"format": "pdf"}),
    )
    .unwrap();
    let report = verify_audit_chain(&conn, "org-1").unwrap();
    assert_eq!(report.events, 2);
    assert_eq!(report.redacted_events, 0);

    // A local attacker with DB write drops the trigger and edits
    // history: verification must still catch it.
    conn.execute_batch(
        "DROP TRIGGER trg_audit_events_no_update;
         UPDATE audit_events SET actor = 'mallory@evil.example' WHERE action = 'export.download';",
    )
    .unwrap();
    let err = verify_audit_chain(&conn, "org-1").err().unwrap();
    assert!(err.contains("commitment"), "tamper detected: {err}");
}

#[test]
fn erasure_scrubs_personal_data_and_chain_still_verifies() {
    let db = Database::open_in_memory().unwrap();
    seed_org(&db);
    let conn = db.lock();
    append_audit_event(
        &conn,
        "org-1",
        Some("ent-1"),
        "ravi@acme.in",
        "auth.login",
        "user-1",
        json!({"email": "ravi@acme.in", "name": "Ravi Kumar"}),
    )
    .unwrap();
    append_audit_event(
        &conn,
        "org-1",
        Some("ent-1"),
        "admin@acme.in",
        "users.update",
        "user-1",
        json!({"target_email": "ravi@acme.in"}),
    )
    .unwrap();
    conn.execute_batch(
        "INSERT INTO manual_evidence_uploads
            (id, org_id, entity_id, control_id, title, document_ref, file_type, summary, content_hash, submitted_by, expires_at, created_at)
         VALUES ('me-1', 'org-1', 'ent-1', 'DPDP-1', 'Policy', 'doc', 'pdf', 's', 'abc', 'ravi@acme.in', '2027-01-01T00:00:00Z', '2026-01-01T00:00:00Z');
         INSERT INTO exports (id, org_id, entity_id, format, created_by, checksum, created_at)
         VALUES ('exp-1', 'org-1', 'ent-1', 'pdf', 'ravi@acme.in', 'sum', '2026-01-01T00:00:00Z');",
    )
    .unwrap();

    let summary = erase_user_personal_data(&conn, "org-1", "user-1", "admin@acme.in").unwrap();
    assert_eq!(summary.audit_events_redacted, 2);
    assert_eq!(summary.manual_evidence_rows_scrubbed, 1);
    assert_eq!(summary.export_rows_scrubbed, 1);

    // No personal data left in account/attribution/audit content.
    let (email, name, active): (String, String, i64) = conn
        .query_row(
            "SELECT email, full_name, is_active FROM users WHERE id = 'user-1'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert!(email.ends_with("@erased.invalid"));
    assert_eq!(name, "Erased user");
    assert_eq!(active, 0);
    let leaks: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM audit_events
             WHERE actor LIKE '%ravi@acme.in%' OR metadata_json LIKE '%ravi@acme.in%'
                OR metadata_json LIKE '%Ravi Kumar%'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(leaks, 0, "audit content must not retain erased data");

    // Chain verifies, redactions are countable, erasure itself logged.
    let report = verify_audit_chain(&conn, "org-1").unwrap();
    assert_eq!(report.events, 3);
    assert_eq!(report.redacted_events, 2);
    let erasure_events: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM audit_events WHERE action = 'privacy.erasure'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(erasure_events, 1);

    // Second erasure and last-admin erasure are refused.
    assert!(erase_user_personal_data(&conn, "org-1", "user-1", "admin@acme.in").is_err());
    let err = erase_user_personal_data(&conn, "org-1", "user-admin", "local-operator")
        .err()
        .unwrap();
    assert!(err.contains("last active admin"), "{err}");
}

#[tokio::test]
async fn signin_failures_downloads_and_assistant_queries_are_audited() {
    let temp = tempfile::tempdir().unwrap();
    let settings = Settings::for_test(temp.path());
    let state = AppState::initialize(settings, None).unwrap();
    let app = build_router(state.clone());

    // Health surfaces version + schema + migration status.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let health = body_json(resp).await;
    assert!(health["version"].is_string(), "health: {health}");
    assert_eq!(
        health["schema_version"],
        json!(Database::CURRENT_SCHEMA_VERSION)
    );
    assert!(health["migration"].is_object());

    // Bootstrap admin.
    let boot = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/bootstrap")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "org_name": "Acme Corp India",
                        "entity_name": "Acme FinTech Pvt Ltd",
                        "industry": "FinTech",
                        "admin_email": "ciso@acme.in",
                        "admin_name": "Asha Rao",
                        "admin_password": "StrongAdminPassword123!"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(boot.status(), StatusCode::CREATED);
    let boot_json = body_json(boot).await;
    let token = boot_json["access_token"].as_str().unwrap().to_string();
    let auth = format!("Bearer {token}");

    // Failed sign-ins: known account and unknown account.
    for email in ["ciso@acme.in", "ghost@acme.in"] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/auth/login")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({"email": email, "password": "WrongPassword123!"}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    // Assistant query (redact preview needs no provider).
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/ai/redact-preview")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::from(
                    json!({"text": "Contact ravi@acme.in for the policy"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Manual evidence upload + download.
    let boundary = "----Sampati151Boundary";
    let expiry = (chrono::Utc::now() + chrono::Duration::days(180)).to_rfc3339();
    let multipart = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"common_control_id\"\r\n\r\nPRI-02\r\n\
         --{boundary}\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nPrivacy policy\r\n\
         --{boundary}\r\nContent-Disposition: form-data; name=\"summary\"\r\n\r\nApproved privacy policy\r\n\
         --{boundary}\r\nContent-Disposition: form-data; name=\"attestation\"\r\n\r\nI attest this is the approved privacy policy.\r\n\
         --{boundary}\r\nContent-Disposition: form-data; name=\"expires_at\"\r\n\r\n{expiry}\r\n\
         --{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"policy.txt\"\r\nContent-Type: text/plain\r\n\r\nApproved policy v1\r\n\
         --{boundary}--\r\n"
    );
    let create = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/evidence/manual/upload")
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={boundary}"),
                )
                .header(header::AUTHORIZATION, &auth)
                .body(Body::from(multipart))
                .unwrap(),
        )
        .await
        .unwrap();
    let create_status = create.status();
    let created = body_json(create).await;
    assert!(
        create_status == StatusCode::CREATED || create_status == StatusCode::OK,
        "manual evidence create: {create_status} {created}"
    );
    let evidence_id = created["id"].as_str().unwrap().to_string();
    let download = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/evidence/manual/{evidence_id}/download"))
                .header(header::AUTHORIZATION, &auth)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(download.status(), StatusCode::OK);

    // Audit log answers who did what, and the chain verifies via API.
    let conn = state.db.lock();
    for action in [
        "auth.login_failed",
        "ai.redact_preview",
        "evidence.manual.download",
    ] {
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM audit_events WHERE action = ?1",
                [action],
                |r| r.get(0),
            )
            .unwrap();
        assert!(count >= 1, "missing audit action {action}");
    }
    let failures: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM audit_events WHERE action = 'auth.login_failed'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(failures, 2, "known + unknown sign-in failures audited");
    // Raw assistant text is not stored in the audit log.
    let raw_leak: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM audit_events WHERE metadata_json LIKE '%ravi@acme.in for the policy%'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(raw_leak, 0);
    drop(conn);

    let verify = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/audit-events/verify")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(verify.status(), StatusCode::OK);
    let report = body_json(verify).await;
    assert_eq!(report["valid"], json!(true), "verify: {report}");
}
