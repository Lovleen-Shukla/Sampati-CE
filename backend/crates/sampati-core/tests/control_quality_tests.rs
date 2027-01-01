//! Control quality (#135): multi-evidence controls check every clause
//! against every required evidence type, the quantifier is honoured,
//! contract fields an engine would ignore are definition errors, and
//! manual-evidence specs (accepted types, review interval) are enforced
//! by the evaluator instead of only shown as guidance.

use std::collections::HashMap;

use chrono::{Duration, Utc};
use sampati_core::contracts::{
    ControlDefinition, EvaluationStatus, ManualEvidenceSpec, RuleClause, RuleEngine, RuleSpec,
    Severity, validate_control,
};
use sampati_core::core::plugin_loader::SubprocessPluginExecutor;
use sampati_core::core::rule_evaluator::evaluate_control;
use sampati_core::db::{EvidenceRow, ManualEvidenceRow, TenantScope};
use serde_json::{Value, json};

fn clause(field: &str, op: &str, value: Value) -> RuleClause {
    RuleClause {
        field: field.to_string(),
        op: op.to_string(),
        value: Some(value),
        description: None,
    }
}

fn control(rule: RuleSpec, requires: Vec<&str>) -> ControlDefinition {
    ControlDefinition {
        schema_version: "1.0.0".to_string(),
        control_id: "CQ-1".to_string(),
        framework: "UNIT".to_string(),
        framework_version: "1".to_string(),
        title: "Control quality".to_string(),
        description: "Control quality test control.".to_string(),
        category: "governance".to_string(),
        severity: Severity::Medium,
        requires: requires.iter().map(|s| s.to_string()).collect(),
        max_evidence_age_hours: 720,
        rule,
        manual_evidence: None,
        citations: vec![],
        remediation: "Fix it.".to_string(),
        owner_role_hint: "admin".to_string(),
    }
}

fn yaml_rule(quantifier: &str, all_of: Vec<RuleClause>) -> RuleSpec {
    RuleSpec {
        engine: RuleEngine::Yaml,
        quantifier: quantifier.to_string(),
        all_of,
        any_of: vec![],
        none_of: vec![],
        check_function: None,
        params: Default::default(),
    }
}

fn row(id: &str, evidence_type: &str, resource_id: &str, normalized: Value) -> EvidenceRow {
    EvidenceRow {
        id: id.to_string(),
        org_id: "org-1".to_string(),
        entity_id: "ent-1".to_string(),
        plugin_instance_id: None,
        schema_version: "1.0.0".to_string(),
        source_plugin_id: "unit.platform".to_string(),
        evidence_type: evidence_type.to_string(),
        resource_id: resource_id.to_string(),
        resource_name: resource_id.to_string(),
        collection_status: "complete".to_string(),
        collection_error: None,
        raw: json!({}),
        normalized,
        content_hash: "hash".to_string(),
        supersedes_id: None,
        collected_at: Utc::now(),
    }
}

fn scope() -> TenantScope {
    TenantScope {
        org_id: "org-1".to_string(),
        entity_id: "ent-1".to_string(),
    }
}

#[tokio::test]
async fn multi_evidence_control_checks_clauses_on_every_required_type() {
    let executor = SubprocessPluginExecutor::default();
    let now = Utc::now();
    // Clause 1 lives on the identity evidence, clause 2 only on the
    // logging evidence. Checking only the first required type would
    // leave clause 2 unevaluated (unknown) or, worse, pass on a
    // same-named field in the wrong evidence.
    let ctrl = control(
        yaml_rule(
            "all",
            vec![
                clause("mfa_enabled", "eq", json!(true)),
                clause("log_retention_days", "gte", json!(180)),
            ],
        ),
        vec!["unit.identity", "unit.logging"],
    );
    let evidence = HashMap::from([
        (
            "unit.identity".to_string(),
            vec![row(
                "ev-1",
                "unit.identity",
                "res-1",
                json!({"mfa_enabled": true}),
            )],
        ),
        (
            "unit.logging".to_string(),
            vec![row(
                "ev-2",
                "unit.logging",
                "res-1",
                json!({"log_retention_days": 90}),
            )],
        ),
    ]);
    let res = evaluate_control(&ctrl, &scope(), &evidence, &[], None, &executor, now).await;
    assert_eq!(res.len(), 1);
    assert_eq!(
        res[0].status,
        EvaluationStatus::Fail,
        "second evidence type must be checked: {}",
        res[0].reason
    );
    assert_eq!(res[0].evidence_ids.len(), 2);

    // Same shape with the logging clause satisfied passes.
    let evidence = HashMap::from([
        (
            "unit.identity".to_string(),
            vec![row(
                "ev-1",
                "unit.identity",
                "res-1",
                json!({"mfa_enabled": true}),
            )],
        ),
        (
            "unit.logging".to_string(),
            vec![row(
                "ev-2",
                "unit.logging",
                "res-1",
                json!({"log_retention_days": 365}),
            )],
        ),
    ]);
    let res = evaluate_control(&ctrl, &scope(), &evidence, &[], None, &executor, now).await;
    assert_eq!(res[0].status, EvaluationStatus::Pass, "{}", res[0].reason);
}

#[tokio::test]
async fn multi_evidence_resource_missing_a_type_is_unknown_not_pass() {
    let executor = SubprocessPluginExecutor::default();
    let now = Utc::now();
    let ctrl = control(
        yaml_rule("all", vec![clause("mfa_enabled", "eq", json!(true))]),
        vec!["unit.identity", "unit.logging"],
    );
    // Logging evidence exists, but for a different resource: res-1 has
    // no logging evidence, so it cannot pass on identity alone, and
    // res-2 cannot pass on logging alone.
    let evidence = HashMap::from([
        (
            "unit.identity".to_string(),
            vec![row(
                "ev-1",
                "unit.identity",
                "res-1",
                json!({"mfa_enabled": true}),
            )],
        ),
        (
            "unit.logging".to_string(),
            vec![row(
                "ev-2",
                "unit.logging",
                "res-2",
                json!({"mfa_enabled": true}),
            )],
        ),
    ]);
    let res = evaluate_control(&ctrl, &scope(), &evidence, &[], None, &executor, now).await;
    assert_eq!(res.len(), 2);
    assert!(
        res.iter().all(|r| r.status == EvaluationStatus::Unknown),
        "{res:?}"
    );
    assert!(
        res.iter()
            .all(|r| r.reason.contains("Missing required evidence type")),
        "{res:?}"
    );
}

#[tokio::test]
async fn quantifier_any_passes_when_one_resource_passes() {
    let executor = SubprocessPluginExecutor::default();
    let now = Utc::now();
    let evidence = HashMap::from([(
        "unit.backup".to_string(),
        vec![
            row(
                "ev-1",
                "unit.backup",
                "vault-1",
                json!({"restore_tested": false}),
            ),
            row(
                "ev-2",
                "unit.backup",
                "vault-2",
                json!({"restore_tested": true}),
            ),
        ],
    )]);

    let any_ctrl = control(
        yaml_rule("any", vec![clause("restore_tested", "eq", json!(true))]),
        vec!["unit.backup"],
    );
    let res = evaluate_control(&any_ctrl, &scope(), &evidence, &[], None, &executor, now).await;
    assert_eq!(res.len(), 1, "any collapses to one org-level result");
    assert_eq!(res[0].status, EvaluationStatus::Pass, "{}", res[0].reason);
    assert_eq!(res[0].details["quantifier"], json!("any"));

    // The same evidence under the default quantifier keeps one result
    // per resource, including the failing vault.
    let all_ctrl = control(
        yaml_rule("all", vec![clause("restore_tested", "eq", json!(true))]),
        vec!["unit.backup"],
    );
    let res = evaluate_control(&all_ctrl, &scope(), &evidence, &[], None, &executor, now).await;
    assert_eq!(res.len(), 2);
    assert!(res.iter().any(|r| r.status == EvaluationStatus::Fail));
    assert!(res.iter().any(|r| r.status == EvaluationStatus::Pass));

    // `any` with every resource failing is a fail, not unknown.
    let failing = HashMap::from([(
        "unit.backup".to_string(),
        vec![row(
            "ev-1",
            "unit.backup",
            "vault-1",
            json!({"restore_tested": false}),
        )],
    )]);
    let res = evaluate_control(&any_ctrl, &scope(), &failing, &[], None, &executor, now).await;
    assert_eq!(res[0].status, EvaluationStatus::Fail, "{}", res[0].reason);
}

#[tokio::test]
async fn fields_an_engine_would_ignore_are_definition_errors() {
    let executor = SubprocessPluginExecutor::default();
    let now = Utc::now();
    let evidence = HashMap::from([(
        "unit.identity".to_string(),
        vec![row(
            "ev-1",
            "unit.identity",
            "res-1",
            json!({"mfa_enabled": true}),
        )],
    )]);

    // check_function on a yaml rule, params on a yaml rule, an unknown
    // quantifier, clauses on a manual rule, quantifier any on a manual
    // rule, and a subprocess rule with no check_function: none of these
    // may silently pass or be ignored.
    let mut cases: Vec<(&str, RuleSpec)> = vec![];
    let mut rule = yaml_rule("all", vec![clause("mfa_enabled", "eq", json!(true))]);
    rule.check_function = Some("checkMfa".to_string());
    cases.push(("yaml check_function", rule));
    let mut rule = yaml_rule("all", vec![clause("mfa_enabled", "eq", json!(true))]);
    rule.params.insert("min_days".to_string(), json!(180));
    cases.push(("yaml params", rule));
    cases.push((
        "unknown quantifier",
        yaml_rule("most", vec![clause("mfa_enabled", "eq", json!(true))]),
    ));
    let mut rule = yaml_rule("all", vec![clause("mfa_enabled", "eq", json!(true))]);
    rule.engine = RuleEngine::Manual;
    cases.push(("manual clauses", rule));
    let mut rule = yaml_rule("any", vec![]);
    rule.engine = RuleEngine::Manual;
    cases.push(("manual quantifier any", rule));
    let mut rule = yaml_rule("all", vec![]);
    rule.engine = RuleEngine::Subprocess;
    cases.push(("subprocess without check_function", rule));

    for (label, rule) in cases {
        let ctrl = control(rule, vec!["unit.identity"]);
        let res = evaluate_control(&ctrl, &scope(), &evidence, &[], None, &executor, now).await;
        assert_eq!(res[0].status, EvaluationStatus::Unknown, "{label}");
        assert_eq!(res[0].details["rule_error"], json!(true), "{label}");
    }

    // The same checks run at pack load time, so a bad pack is rejected
    // with the reason instead of loading and misleading its author.
    let bad = json!({
        "schema_version": "1.0.0",
        "control_id": "CQ-BAD",
        "framework": "UNIT",
        "framework_version": "1",
        "title": "Bad rule",
        "description": "Sets a check function on a yaml rule.",
        "requires": ["unit.identity"],
        "rule": {
            "engine": "yaml",
            "quantifier": "all",
            "check_function": "checkMfa",
            "all_of": [{"field": "mfa_enabled", "op": "eq", "value": true}]
        },
        "remediation": "Fix the rule."
    });
    let err = validate_control(&bad).expect_err("yaml check_function must be rejected");
    assert!(err.contains("check_function"), "{err}");

    // An unknown schema version is rejected instead of being read as v1.
    let mut future = bad.clone();
    future["schema_version"] = json!("2.0.0");
    future["rule"] = json!({
        "engine": "yaml",
        "quantifier": "all",
        "all_of": [{"field": "mfa_enabled", "op": "eq", "value": true}]
    });
    let err = validate_control(&future).expect_err("unknown schema_version must be rejected");
    assert!(err.contains("schema_version"), "{err}");
}

fn manual_upload(
    file_type: &str,
    created_days_ago: i64,
    expires_in_days: i64,
) -> ManualEvidenceRow {
    let now = Utc::now();
    ManualEvidenceRow {
        id: "m1".to_string(),
        control_id: "CQ-1".to_string(),
        common_control_id: None,
        title: "Policy".to_string(),
        document_ref: "doc://policy".to_string(),
        file_type: file_type.to_string(),
        summary: "v1".to_string(),
        attestation: "I attest this document is current.".to_string(),
        content_hash: "abc".to_string(),
        submitted_by: "admin@acme.in".to_string(),
        expires_at: Some(now + Duration::days(expires_in_days)),
        storage_key: None,
        original_filename: None,
        mime_type: None,
        size_bytes: None,
        created_at: now - Duration::days(created_days_ago),
    }
}

#[tokio::test]
async fn manual_spec_accepted_types_and_review_interval_are_enforced() {
    let executor = SubprocessPluginExecutor::default();
    let now = Utc::now();
    let mut ctrl = control(
        RuleSpec {
            engine: RuleEngine::Manual,
            quantifier: "all".to_string(),
            all_of: vec![],
            any_of: vec![],
            none_of: vec![],
            check_function: None,
            params: Default::default(),
        },
        vec![],
    );
    ctrl.manual_evidence = Some(ManualEvidenceSpec {
        accepted_types: vec!["xlsx".to_string()],
        guidance: "Upload the register as a spreadsheet.".to_string(),
        review_interval_days: 90,
    });

    // Wrong document type: unknown with the accepted types named.
    let upload = manual_upload("pdf", 1, 300);
    let res = evaluate_control(
        &ctrl,
        &scope(),
        &HashMap::new(),
        std::slice::from_ref(&upload),
        None,
        &executor,
        now,
    )
    .await;
    assert_eq!(res[0].status, EvaluationStatus::Unknown);
    assert!(res[0].reason.contains("xlsx"), "{}", res[0].reason);

    // Right type but attested 100 days ago against a 90-day review
    // interval: the later uploader expiry does not extend the pass.
    let upload = manual_upload("xlsx", 100, 300);
    let res = evaluate_control(
        &ctrl,
        &scope(),
        &HashMap::new(),
        std::slice::from_ref(&upload),
        None,
        &executor,
        now,
    )
    .await;
    assert_eq!(res[0].status, EvaluationStatus::Unknown);
    assert!(
        res[0].reason.contains("review interval"),
        "{}",
        res[0].reason
    );

    // Right type, inside the review interval: passes.
    let upload = manual_upload("xlsx", 10, 300);
    let res = evaluate_control(
        &ctrl,
        &scope(),
        &HashMap::new(),
        std::slice::from_ref(&upload),
        None,
        &executor,
        now,
    )
    .await;
    assert_eq!(res[0].status, EvaluationStatus::Pass, "{}", res[0].reason);
    assert_eq!(res[0].details["review_interval_days"], json!(90));
}
