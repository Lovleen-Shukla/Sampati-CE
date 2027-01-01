// SPDX-License-Identifier: AGPL-3.0-or-later
//! Issue #143: findings, controls and evidence workflow depth.
//!
//! Covers finding due dates and remediation decisions with history,
//! control status/counts, applicability answers driving the posture
//! denominator, orphan finding cleanup when a pack is disabled, and
//! the upload-limits contract the evidence form validates against.

use std::path::Path;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use sampati_core::api::{AppState, build_router};
use sampati_core::config::Settings;
use serde_json::{Value, json};
use tower::ServiceExt;

fn write_pack(plugins_dir: &Path, dir: &str, framework: &str, jurisdiction: &str) {
    let pack = plugins_dir.join(dir);
    std::fs::create_dir_all(pack.join("controls")).unwrap();
    std::fs::write(
        pack.join("manifest.yaml"),
        format!(
            r#"schema_version: "1.0.0"
id: "{dir}"
name: "{framework} Pack"
version: "0.1.0"
plugin_type: "compliance"
sdk_version: ">=0.1.0,<0.2.0"
runtime: "yaml"
entrypoint: "controls"
description: "Pack used to exercise the findings workflow."
framework: "{framework}"
framework_version: "1"
requires_evidence_types:
  - "unit.policy"
"#
        ),
    )
    .unwrap();
    std::fs::write(
        pack.join("controls").join("controls.yaml"),
        format!(
            r#"controls:
- schema_version: 1.0.0
  control_id: {framework}-01
  framework: {framework}
  framework_version: "1"
  title: A policy document is on file
  description: Manual control.
  category: governance
  severity: medium
  owner_role_hint: admin
  requires:
  - unit.policy
  max_evidence_age_hours: 720
  rule:
    engine: manual
  manual_evidence:
    guidance: Upload the policy.
    accepted_types:
    - pdf
    review_interval_days: 180
  citations:
  - source: Unit Standard
    clause: "1.1"
  remediation: Write and upload the policy.
"#
        ),
    )
    .unwrap();
    std::fs::write(
        pack.join("applicability.yaml"),
        format!(
            r#"schema_version: applicability-sidecar/1.0.0
pack: {dir}
pack_scope:
  basis: law
  jurisdictions:
  - {jurisdiction}
  entity_types:
  - any_organisation
  data_types:
  - personal_data
  size_threshold: none_stated
"#
        ),
    )
    .unwrap();
}

async fn body_json(resp: axum::response::Response) -> Value {
    // Session tokens travel only in the HttpOnly cookie (#146); surface
    // the cookie value as access_token so call sites can use a bearer.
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

#[tokio::test]
async fn finding_workflow_applicability_denominator_and_orphan_cleanup() {
    let temp = tempfile::tempdir().unwrap();
    let plugins_dir = temp.path().join("plugins");
    write_pack(&plugins_dir, "unit.scoped", "SCOPED", "XX");
    write_pack(&plugins_dir, "unit.other", "OTHER", "YY");

    let mut settings = Settings::for_test(temp.path());
    settings.plugins_dir = plugins_dir;
    let state = AppState::initialize(settings, None).unwrap();
    let app = build_router(state);

    let boot = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/bootstrap")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "org_name": "Workflow Org",
                        "entity_name": "Workflow Entity",
                        "industry": "SaaS",
                        "admin_email": "admin@example.com",
                        "admin_name": "Workflow Admin",
                        "admin_password": "StrongAdminPassword123!"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(boot.status(), StatusCode::CREATED);
    let token = body_json(boot).await["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    // Upload limits are served so the form can validate before upload.
    let (status, limits) = call(&app, "GET", "/v1/evidence/upload-limits", &token, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(limits["max_upload_bytes"].as_u64().unwrap() > 0);
    assert!(
        limits["allowed_extensions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e == "pdf")
    );

    let (status, _) = call(&app, "POST", "/v1/findings/evaluate", &token, None).await;
    assert_eq!(status, StatusCode::OK);

    let (status, findings) = call(&app, "GET", "/v1/findings?framework=SCOPED", &token, None).await;
    assert_eq!(status, StatusCode::OK);
    let finding = &findings.as_array().unwrap()[0];
    let finding_id = finding["id"].as_str().unwrap().to_string();
    assert_eq!(finding["remediation_status"], "open");
    assert!(finding["due_date"].is_null());

    // Accepted risk without a reason is rejected.
    let (status, _) = call(
        &app,
        "PATCH",
        &format!("/v1/findings/{finding_id}"),
        &token,
        Some(json!({ "remediation_status": "accepted_risk" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // A bad due date is rejected.
    let (status, _) = call(
        &app,
        "PATCH",
        &format!("/v1/findings/{finding_id}"),
        &token,
        Some(json!({ "due_date": "next Friday" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let review_date = (chrono::Utc::now() + chrono::Duration::days(90))
        .date_naive()
        .format("%Y-%m-%d")
        .to_string();
    let (status, updated) = call(
        &app,
        "PATCH",
        &format!("/v1/findings/{finding_id}"),
        &token,
        Some(json!({
            "triage_note": "Reviewed with the DPO",
            "due_date": "2027-03-31",
            "decision_review_date": review_date,
            "remediation_status": "accepted_risk",
            "remediation_reason": "Compensating control in place until Q2"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["due_date"], "2027-03-31");
    assert_eq!(updated["decision_review_date"], review_date);
    assert_eq!(updated["remediation_status"], "accepted_risk");
    assert_eq!(
        updated["remediation_reason"],
        "Compensating control in place until Q2"
    );

    // History records the note, reason, decision and due date.
    let (status, detail) = call(
        &app,
        "GET",
        &format!("/v1/findings/{finding_id}"),
        &token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let history = detail["history"].as_array().unwrap();
    let decision = history
        .iter()
        .find(|h| h["remediation_status"] == "accepted_risk")
        .expect("history must record the remediation decision");
    assert_eq!(decision["note"], "Reviewed with the DPO");
    assert_eq!(decision["due_date"], "2027-03-31");
    assert_eq!(decision["reason"], "Compensating control in place until Q2");

    // Filters and due-date sorting see the decision.
    let (status, filtered) = call(
        &app,
        "GET",
        "/v1/findings?remediation_status=accepted_risk&sort=due_date",
        &token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(filtered.as_array().unwrap().len(), 1);
    let (status, _) = call(
        &app,
        "GET",
        "/v1/findings?remediation_status=banana",
        &token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // The control itself shows the decision and its finding count.
    let (status, controls) = call(
        &app,
        "GET",
        "/v1/controls?framework=SCOPED&control_id=SCOPED-01",
        &token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let control = &controls.as_array().unwrap()[0];
    assert_eq!(control["status"], "accepted_risk");
    assert_eq!(control["findings_count"], 1);
    assert_eq!(control["evidence_count"], 0);

    // Re-evaluation must not overwrite the user's decision.
    let (status, _) = call(&app, "POST", "/v1/findings/evaluate", &token, None).await;
    assert_eq!(status, StatusCode::OK);
    let (_, detail) = call(
        &app,
        "GET",
        &format!("/v1/findings/{finding_id}"),
        &token,
        None,
    )
    .await;
    assert_eq!(detail["remediation_status"], "accepted_risk");
    assert_eq!(detail["due_date"], "2027-03-31");
    assert_eq!(detail["triage_note"], "Reviewed with the DPO");

    // Before answers are applied, both frameworks count; SCOPED's only
    // control is out of the denominator by the accepted-risk decision.
    let (_, overview) = call(&app, "GET", "/v1/overview", &token, None).await;
    assert_eq!(overview["total_controls"], 1, "{overview}");
    let scoped = overview["frameworks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["framework"] == "SCOPED")
        .unwrap()
        .clone();
    assert_eq!(scoped["catalog_control_count"], 1);
    assert_eq!(scoped["control_count"], 0);
    assert_eq!(scoped["excluded_control_count"], 1);
    assert_eq!(scoped["applicable"], true);

    // Incomplete answers cannot be applied.
    let (status, _) = call(
        &app,
        "PUT",
        "/v1/applicability/answers",
        &token,
        Some(json!({ "regions": ["XX"], "personalData": null, "wantsStandard": "no" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Applying answers for XX excludes OTHER (YY) from the denominator
    // while keeping it listed.
    let (status, applied) = call(
        &app,
        "PUT",
        "/v1/applicability/answers",
        &token,
        Some(json!({ "regions": ["XX"], "personalData": "yes", "wantsStandard": "no" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{applied}");
    assert_eq!(applied["excluded_frameworks"], json!(["OTHER"]));
    assert_eq!(applied["verdicts"]["SCOPED"], "recommended");
    assert_eq!(applied["verdicts"]["OTHER"], "unlikely");

    let (_, overview) = call(&app, "GET", "/v1/overview", &token, None).await;
    assert_eq!(overview["total_controls"], 0, "{overview}");
    let other = overview["frameworks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["framework"] == "OTHER")
        .expect("excluded framework stays listed")
        .clone();
    assert_eq!(other["applicable"], false);

    // Framework filter options still include the excluded framework.
    let (_, frameworks) = call(&app, "GET", "/v1/frameworks", &token, None).await;
    assert!(
        frameworks
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["framework"] == "OTHER")
    );

    // Clearing restores the denominator.
    let (status, _) = call(&app, "DELETE", "/v1/applicability/answers", &token, None).await;
    assert_eq!(status, StatusCode::OK);
    let (_, overview) = call(&app, "GET", "/v1/overview", &token, None).await;
    assert_eq!(overview["total_controls"], 1);

    // Disabling a pack cleans up its orphan findings.
    let (_, other_findings) = call(&app, "GET", "/v1/findings?framework=OTHER", &token, None).await;
    assert_eq!(other_findings.as_array().unwrap().len(), 1);
    let (status, disabled) = call(
        &app,
        "PATCH",
        "/v1/plugins/catalog/unit.other",
        &token,
        Some(json!({ "enabled": false })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{disabled}");
    assert_eq!(disabled["pruned_controls"], 1);
    assert_eq!(disabled["pruned_findings"], 1);
    let (_, other_findings) = call(&app, "GET", "/v1/findings?framework=OTHER", &token, None).await;
    assert_eq!(other_findings.as_array().unwrap().len(), 0);
    // The surviving pack's finding is untouched.
    let (_, scoped_findings) =
        call(&app, "GET", "/v1/findings?framework=SCOPED", &token, None).await;
    assert_eq!(scoped_findings.as_array().unwrap().len(), 1);
}
