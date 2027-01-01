use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Duration, Utc};
use regex::Regex;
use serde_json::{Value, json};

use crate::contracts::{
    CheckContext, CheckResult, CollectionStatus, ControlDefinition, EvaluationStatus,
    EvidenceRecord, MapValue, RuleClause, RuleEngine, RuleSpec, V1_SCHEMA_VERSION,
    validate_rule_spec,
};
use crate::core::plugin_loader::{LoadedCompliancePlugin, PluginExecutor};
use crate::db::{EvidenceRow, ManualEvidenceRow, TenantScope};

pub fn evidence_row_to_record(row: &EvidenceRow) -> EvidenceRecord {
    let raw: MapValue = row
        .raw
        .as_object()
        .map(|o| o.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
        .unwrap_or_default();
    let normalized: MapValue = row
        .normalized
        .as_object()
        .map(|o| o.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
        .unwrap_or_default();

    EvidenceRecord {
        schema_version: row.schema_version.clone(),
        evidence_type: row.evidence_type.clone(),
        resource_id: row.resource_id.clone(),
        resource_name: row.resource_name.clone(),
        source_plugin_id: row.source_plugin_id.clone(),
        collection_status: CollectionStatus::from_str_lossy(&row.collection_status),
        collected_at: row.collected_at,
        raw,
        normalized,
        collection_error: row.collection_error.clone(),
        content_hash: Some(row.content_hash.clone()),
    }
}

fn extract_field<'a>(row: &'a EvidenceRow, field: &str) -> Option<Value> {
    match field {
        "resource_id" => return Some(Value::String(row.resource_id.clone())),
        "resource_name" => return Some(Value::String(row.resource_name.clone())),
        "evidence_type" => return Some(Value::String(row.evidence_type.clone())),
        "collection_status" => return Some(Value::String(row.collection_status.clone())),
        _ => {}
    }

    let stripped = field
        .strip_prefix("normalized.")
        .map(|s| ("normalized", s))
        .or_else(|| field.strip_prefix("raw.").map(|s| ("raw", s)));

    let lookup_path = |root: &'a Value, path: &str| -> Option<Value> {
        let mut curr = root;
        for part in path.split('.') {
            curr = curr.get(part)?;
        }
        Some(curr.clone())
    };

    match stripped {
        Some(("normalized", path)) => lookup_path(&row.normalized, path),
        Some(("raw", path)) => lookup_path(&row.raw, path),
        _ => lookup_path(&row.normalized, field).or_else(|| lookup_path(&row.raw, field)),
    }
}

fn to_f64(val: &Value) -> Option<f64> {
    match val {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse::<f64>().ok(),
        _ => None,
    }
}

fn values_equal(left: &Value, right: &Value) -> bool {
    if left == right {
        return true;
    }
    if let (Some(a), Some(b)) = (to_f64(left), to_f64(right)) {
        return (a - b).abs() < 1e-9;
    }
    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClauseOutcome {
    Pass,
    Fail,
    /// The evidence does not contain the field, so this clause cannot
    /// be evaluated. Unevaluated is `unknown`, never `fail` (#123).
    Missing,
}

pub fn eval_clause(row: &EvidenceRow, clause: &RuleClause) -> (bool, String) {
    let (outcome, msg) = eval_clause_detailed(row, clause);
    (outcome == ClauseOutcome::Pass, msg)
}

fn eval_clause_detailed(row: &EvidenceRow, clause: &RuleClause) -> (ClauseOutcome, String) {
    let field_val = extract_field(row, &clause.field);
    let op = clause.op.as_str();

    let passed = match op {
        "exists" => field_val.as_ref().is_some_and(|v| !v.is_null()),
        "not_exists" => field_val.as_ref().is_none_or(Value::is_null),
        _ => {
            let Some(actual) = field_val.as_ref() else {
                return (
                    ClauseOutcome::Missing,
                    format!(
                        "field '{}' missing (op='{}'): not evaluated",
                        clause.field, op
                    ),
                );
            };
            let target = clause.value.as_ref().unwrap_or(&Value::Null);
            match op {
                "eq" => values_equal(actual, target),
                "neq" => !values_equal(actual, target),
                "gt" => match (to_f64(actual), to_f64(target)) {
                    (Some(a), Some(b)) => a > b,
                    _ => false,
                },
                "gte" => match (to_f64(actual), to_f64(target)) {
                    (Some(a), Some(b)) => a >= b,
                    _ => false,
                },
                "lt" => match (to_f64(actual), to_f64(target)) {
                    (Some(a), Some(b)) => a < b,
                    _ => false,
                },
                "lte" => match (to_f64(actual), to_f64(target)) {
                    (Some(a), Some(b)) => a <= b,
                    _ => false,
                },
                "in" => target
                    .as_array()
                    .is_some_and(|arr| arr.iter().any(|item| values_equal(actual, item))),
                "not_in" => target
                    .as_array()
                    .is_some_and(|arr| arr.iter().all(|item| !values_equal(actual, item))),
                "contains" => match (actual, target) {
                    (Value::String(s), Value::String(sub)) => s.contains(sub.as_str()),
                    (Value::Array(arr), item) => arr.iter().any(|x| values_equal(x, item)),
                    _ => false,
                },
                "not_contains" => match (actual, target) {
                    (Value::String(s), Value::String(sub)) => !s.contains(sub.as_str()),
                    (Value::Array(arr), item) => arr.iter().all(|x| !values_equal(x, item)),
                    _ => false,
                },
                "regex" => match (actual.as_str(), target.as_str()) {
                    (Some(s), Some(pat)) => Regex::new(pat).is_ok_and(|re| re.is_match(s)),
                    _ => false,
                },
                _ => false,
            }
        }
    };

    let outcome = if passed {
        ClauseOutcome::Pass
    } else {
        ClauseOutcome::Fail
    };
    let msg = format!(
        "{} {} {:?} => {} ({})",
        clause.field,
        op,
        clause.value.as_ref().unwrap_or(&Value::Null),
        if passed { "ok" } else { "failed" },
        field_val
            .map(|v| v.to_string())
            .unwrap_or_else(|| "missing".to_string())
    );
    (outcome, msg)
}

/// Evaluate one clause against every evidence row contributing to a
/// resource. A multi-evidence control must check every clause against
/// all of its required evidence types, not only the first type (#135):
/// a clause holds only when it holds on every contributing row that
/// carries the field, and at least one row carries it. A field carried
/// by no row is unevaluated (`Missing`), never a pass.
fn eval_clause_on_rows(rows: &[&EvidenceRow], clause: &RuleClause) -> (ClauseOutcome, String) {
    // `evidence_type` names the contributing types themselves: the
    // clause holds when the required type is among them.
    if clause.field == "evidence_type" {
        let types: Vec<&str> = rows.iter().map(|r| r.evidence_type.as_str()).collect();
        let target = clause.value.as_ref().unwrap_or(&Value::Null);
        let passed = match clause.op.as_str() {
            "exists" => !types.is_empty(),
            "not_exists" => types.is_empty(),
            "eq" => target.as_str().is_some_and(|t| types.contains(&t)),
            "neq" => target
                .as_str()
                .is_some_and(|t| types.iter().all(|x| *x != t)),
            "in" => target.as_array().is_some_and(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .any(|t| types.contains(&t))
            }),
            "not_in" => target.as_array().is_some_and(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .all(|t| types.iter().all(|x| *x != t))
            }),
            _ => false,
        };
        let outcome = if passed {
            ClauseOutcome::Pass
        } else {
            ClauseOutcome::Fail
        };
        return (
            outcome,
            format!(
                "evidence_type {} {:?} => {} (contributing types: {})",
                clause.op,
                target,
                if passed { "ok" } else { "failed" },
                types.join(", ")
            ),
        );
    }
    // Resource identity fields are the same on every contributing row.
    if matches!(
        clause.field.as_str(),
        "resource_id" | "resource_name" | "collection_status"
    ) {
        return match rows.first() {
            Some(row) => eval_clause_detailed(row, clause),
            None => (
                ClauseOutcome::Missing,
                format!("field '{}' missing: no evidence rows", clause.field),
            ),
        };
    }
    let carrying: Vec<&&EvidenceRow> = rows
        .iter()
        .filter(|row| extract_field(row, &clause.field).is_some())
        .collect();
    if carrying.is_empty() {
        // `exists`/`not_exists` assert presence itself, so absence is a
        // definite outcome; any other operator is unevaluated.
        return match clause.op.as_str() {
            "exists" => (
                ClauseOutcome::Fail,
                format!(
                    "{} exists => failed (missing in every required evidence type)",
                    clause.field
                ),
            ),
            "not_exists" => (
                ClauseOutcome::Pass,
                format!("{} not_exists => ok (absent everywhere)", clause.field),
            ),
            _ => (
                ClauseOutcome::Missing,
                format!(
                    "field '{}' missing (op='{}') in every required evidence type: not evaluated",
                    clause.field, clause.op
                ),
            ),
        };
    }
    let mut outcome = ClauseOutcome::Pass;
    let mut msgs = Vec::new();
    for row in carrying {
        let (row_outcome, msg) = eval_clause_detailed(row, clause);
        if row_outcome == ClauseOutcome::Fail {
            outcome = ClauseOutcome::Fail;
        }
        msgs.push(format!("[{}] {msg}", row.evidence_type));
    }
    (outcome, msgs.join("; "))
}

fn evaluate_rule_on_rows(
    rows: &[&EvidenceRow],
    rule: &RuleSpec,
) -> (EvaluationStatus, String, MapValue) {
    // A clause whose field is absent from the evidence is unevaluated:
    // the control is `unknown` for it, never `fail`. Only a present
    // field with a wrong value fails a control (#123).
    let mut all_msgs = Vec::new();
    let mut all_state = ClauseOutcome::Pass;
    for clause in &rule.all_of {
        let (outcome, msg) = eval_clause_on_rows(rows, clause);
        match outcome {
            ClauseOutcome::Fail => all_state = ClauseOutcome::Fail,
            ClauseOutcome::Missing if all_state == ClauseOutcome::Pass => {
                all_state = ClauseOutcome::Missing;
            }
            _ => {}
        }
        all_msgs.push(msg);
    }

    let mut any_msgs = Vec::new();
    let mut any_state = ClauseOutcome::Pass;
    if !rule.any_of.is_empty() {
        any_state = ClauseOutcome::Fail;
        for clause in &rule.any_of {
            let (outcome, msg) = eval_clause_on_rows(rows, clause);
            match outcome {
                ClauseOutcome::Pass => any_state = ClauseOutcome::Pass,
                ClauseOutcome::Missing if any_state == ClauseOutcome::Fail => {
                    any_state = ClauseOutcome::Missing;
                }
                _ => {}
            }
            any_msgs.push(msg);
        }
    }

    let mut none_msgs = Vec::new();
    let mut none_state = ClauseOutcome::Pass;
    for clause in &rule.none_of {
        let (outcome, msg) = eval_clause_on_rows(rows, clause);
        match outcome {
            // Forbidden condition present.
            ClauseOutcome::Pass => none_state = ClauseOutcome::Fail,
            ClauseOutcome::Missing if none_state == ClauseOutcome::Pass => {
                none_state = ClauseOutcome::Missing;
            }
            _ => {}
        }
        none_msgs.push(msg);
    }

    let states = [all_state, any_state, none_state];
    let status = if states.contains(&ClauseOutcome::Fail) {
        EvaluationStatus::Fail
    } else if states.contains(&ClauseOutcome::Missing) {
        EvaluationStatus::Unknown
    } else {
        EvaluationStatus::Pass
    };

    let mut combined = Vec::new();
    combined.extend(all_msgs.clone());
    combined.extend(any_msgs.clone());
    combined.extend(none_msgs.clone());

    let reason = match status {
        EvaluationStatus::Pass => format!(
            "All rule clauses satisfied ({})",
            if combined.is_empty() {
                "no failing clauses".to_string()
            } else {
                combined.join("; ")
            }
        ),
        EvaluationStatus::Unknown => format!(
            "Not evaluated: evidence does not contain every required field yet ({})",
            combined.join("; ")
        ),
        _ => format!("Rule evaluation failed: {}", combined.join("; ")),
    };

    let mut evidence_types: Vec<String> = rows.iter().map(|r| r.evidence_type.clone()).collect();
    evidence_types.sort();
    evidence_types.dedup();
    let mut details = MapValue::new();
    details.insert("all_of".to_string(), json!(all_msgs));
    details.insert("any_of".to_string(), json!(any_msgs));
    details.insert("none_of".to_string(), json!(none_msgs));
    details.insert(
        "evidence_type".to_string(),
        json!(rows.first().map(|r| r.evidence_type.clone())),
    );
    details.insert("evidence_types".to_string(), json!(evidence_types));
    (status, reason, details)
}

fn check_evidence_fresh_and_complete(
    rows: &[&EvidenceRow],
    max_age_hours: u32,
    now: DateTime<Utc>,
) -> Option<String> {
    if rows.is_empty() {
        return Some("No evidence available for required evidence type".to_string());
    }
    let max_age = Duration::hours(i64::from(max_age_hours));
    for row in rows {
        if row.collection_status != "complete" {
            let err_suffix = row
                .collection_error
                .as_deref()
                .map(|e| format!(": {e}"))
                .unwrap_or_default();
            return Some(format!(
                "Evidence '{}' for '{}' has collection_status='{}'{}",
                row.id, row.resource_id, row.collection_status, err_suffix
            ));
        }
        let age = now.signed_duration_since(row.collected_at);
        if age > max_age {
            return Some(format!(
                "Evidence '{}' for '{}' is stale ({}h old; max allowed {}h)",
                row.id,
                row.resource_id,
                age.num_hours(),
                max_age_hours
            ));
        }
    }
    None
}

pub fn evaluate_manual_control(
    control: &ControlDefinition,
    scope: &TenantScope,
    uploads: &[&ManualEvidenceRow],
    now: DateTime<Utc>,
) -> Vec<CheckResult> {
    let resource_id = format!("org:{}", scope.entity_id);
    let unknown = |reason: String, evidence_ids: Vec<String>, extra: Vec<(String, Value)>| {
        let mut details = MapValue::from([
            ("mode".to_string(), json!("manual")),
            ("evidence_kind".to_string(), json!("manual_upload")),
            ("pass_basis".to_string(), json!("none")),
        ]);
        details.extend(extra);
        vec![CheckResult {
            control_id: control.control_id.clone(),
            resource_id: resource_id.clone(),
            status: EvaluationStatus::Unknown,
            reason,
            evidence_ids,
            details,
            evidence_expires_at: None,
        }]
    };
    if uploads.is_empty() {
        return unknown(
            "No manual evidence has been uploaded for this control".to_string(),
            vec![],
            vec![],
        );
    }

    let mut sorted = uploads.to_vec();
    sorted.sort_by_key(|a| std::cmp::Reverse(a.created_at));

    // The pack's manual-evidence spec is enforced here, not just shown
    // as guidance (#135): the upload must be of an accepted type, and
    // the review interval caps how long one attestation can pass the
    // control even when the uploader set a later expiry.
    let spec = control.manual_evidence.as_ref();
    let accepted_types: Vec<String> = spec
        .map(|m| {
            m.accepted_types
                .iter()
                .map(|t| t.trim().trim_start_matches('.').to_ascii_lowercase())
                .filter(|t| !t.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let type_accepted = |u: &ManualEvidenceRow| {
        if accepted_types.is_empty() {
            return true;
        }
        let extension = |name: &str| {
            name.rsplit('.')
                .next()
                .filter(|ext| *ext != name && ext.len() <= 10)
                .map(|ext| ext.trim().to_ascii_lowercase())
        };
        let mut candidates = vec![
            u.file_type
                .trim()
                .trim_start_matches('.')
                .to_ascii_lowercase(),
        ];
        if let Some(name) = &u.original_filename
            && let Some(ext) = extension(name)
        {
            candidates.push(ext);
        }
        if let Some(ext) = extension(u.document_ref.split(['?', '#']).next().unwrap_or_default()) {
            candidates.push(ext);
        }
        candidates.iter().any(|c| accepted_types.contains(c))
    };
    let effective_expiry = |u: &ManualEvidenceRow| {
        let expires = u.expires_at?;
        Some(match spec {
            Some(m) if m.review_interval_days > 0 => {
                expires.min(u.created_at + Duration::days(i64::from(m.review_interval_days)))
            }
            _ => expires,
        })
    };

    // A manual pass needs all of: a document of an accepted type, an
    // attestation from the uploader, and an unexpired effective expiry.
    // Upload alone never passes, and legacy rows without
    // attestation/expiry stay unknown.
    let valid = sorted.iter().find(|u| {
        !u.attestation.trim().is_empty()
            && type_accepted(u)
            && effective_expiry(u).is_some_and(|exp| exp > now)
    });
    let Some(latest) = valid else {
        let newest = sorted[0];
        let reason = if newest.attestation.trim().is_empty() {
            format!(
                "Manual evidence '{}' has no attestation statement, so it cannot pass this control; re-submit it with an attestation and expiry date",
                newest.title
            )
        } else if newest.expires_at.is_none() {
            format!(
                "Manual evidence '{}' has no expiry date, so it cannot pass this control; re-submit it with an expiry date",
                newest.title
            )
        } else if !type_accepted(newest) {
            format!(
                "Manual evidence '{}' is a '{}' upload, but this control accepts only: {}; re-submit it in an accepted format",
                newest.title,
                newest.file_type,
                accepted_types.join(", ")
            )
        } else if effective_expiry(newest) != newest.expires_at {
            format!(
                "Manual evidence '{}' passed its {}-day review interval at {} and requires re-attestation; the control is unknown until fresh evidence is attested",
                newest.title,
                spec.map(|m| m.review_interval_days).unwrap_or_default(),
                effective_expiry(newest)
                    .expect("expiry checked above")
                    .to_rfc3339()
            )
        } else {
            format!(
                "Manual evidence '{}' expired at {} and requires renewal; the control is unknown until fresh evidence is attested",
                newest.title,
                newest.expires_at.expect("checked above").to_rfc3339()
            )
        };
        return unknown(
            reason,
            vec![format!("manual:{}", newest.id)],
            vec![
                (
                    "expired_at".to_string(),
                    json!(newest.expires_at.map(|e| e.to_rfc3339())),
                ),
                (
                    "attestation_present".to_string(),
                    json!(!newest.attestation.trim().is_empty()),
                ),
            ],
        );
    };

    let expires_at = effective_expiry(latest).expect("valid upload has expiry");
    let days_left = (expires_at - now).num_days();
    vec![CheckResult {
        control_id: control.control_id.clone(),
        resource_id,
        status: EvaluationStatus::Pass,
        reason: format!(
            "Passing on manual evidence '{}' (ref: {}) attested by {} until {} — uploaded document, not independently collected evidence{}",
            latest.title,
            latest.document_ref,
            latest.submitted_by,
            expires_at.format("%Y-%m-%d"),
            if days_left <= 30 {
                format!("; expires in {days_left} day(s), renew soon")
            } else {
                String::new()
            }
        ),
        evidence_ids: vec![format!("manual:{}", latest.id)],
        details: MapValue::from([
            ("mode".to_string(), json!("manual")),
            ("evidence_kind".to_string(), json!("manual_upload")),
            ("pass_basis".to_string(), json!("manual_attestation")),
            ("document_ref".to_string(), json!(latest.document_ref)),
            ("content_hash".to_string(), json!(latest.content_hash)),
            ("attestation".to_string(), json!(latest.attestation)),
            ("submitted_by".to_string(), json!(latest.submitted_by)),
            ("expires_at".to_string(), json!(expires_at.to_rfc3339())),
            ("accepted_types".to_string(), json!(accepted_types)),
            (
                "review_interval_days".to_string(),
                json!(spec.map(|m| m.review_interval_days)),
            ),
            ("days_until_expiry".to_string(), json!(days_left)),
            ("expiring_soon".to_string(), json!(days_left <= 30)),
        ]),
        evidence_expires_at: Some(expires_at),
    }]
}

/// Empty, malformed or engine-mismatched rules must never pass: a rule
/// with no clauses, a clause without a field, an unknown operator, a
/// missing comparison value, an invalid regex, an unsupported
/// quantifier, or a contract field the selected engine would silently
/// ignore is a definition error, reported as unknown rather than
/// silently satisfied (#135).
fn rule_definition_error(control: &ControlDefinition) -> Option<String> {
    if control.schema_version != V1_SCHEMA_VERSION {
        return Some(format!(
            "Control '{}' declares schema_version '{}', but this build only understands '{}'; it cannot pass until the pack is updated",
            control.control_id, control.schema_version, V1_SCHEMA_VERSION
        ));
    }
    validate_rule_spec(&control.rule).err()
}

pub async fn evaluate_control(
    control: &ControlDefinition,
    scope: &TenantScope,
    evidence_by_type: &HashMap<String, Vec<EvidenceRow>>,
    manual_uploads: &[ManualEvidenceRow],
    compliance_plugin: Option<&LoadedCompliancePlugin>,
    executor: &dyn PluginExecutor,
    now: DateTime<Utc>,
) -> Vec<CheckResult> {
    // A malformed or engine-mismatched definition is unknown for every
    // engine, before any evidence is looked at (#135).
    if let Some(err) = rule_definition_error(control) {
        return vec![CheckResult {
            control_id: control.control_id.clone(),
            resource_id: format!("org:{}", scope.entity_id),
            status: EvaluationStatus::Unknown,
            reason: err,
            evidence_ids: vec![],
            details: MapValue::from([("rule_error".to_string(), json!(true))]),
            evidence_expires_at: None,
        }];
    }
    if control.rule.engine == RuleEngine::Manual {
        let matching: Vec<&ManualEvidenceRow> = manual_uploads
            .iter()
            .filter(|m| m.control_id == control.control_id)
            .collect();
        return evaluate_manual_control(control, scope, &matching, now);
    }

    let missing_types: Vec<&String> = control
        .requires
        .iter()
        .filter(|t| evidence_by_type.get(*t).is_none_or(|rows| rows.is_empty()))
        .collect();

    if !missing_types.is_empty() {
        let joined = missing_types
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        return vec![CheckResult {
            control_id: control.control_id.clone(),
            resource_id: format!("org:{}", scope.entity_id),
            status: EvaluationStatus::Unknown,
            reason: format!("Missing required evidence type(s): {joined}"),
            evidence_ids: vec![],
            details: MapValue::from([("missing_evidence_types".to_string(), json!(missing_types))]),
            evidence_expires_at: None,
        }];
    }

    if control.rule.engine == RuleEngine::Subprocess {
        let Some(plugin) = compliance_plugin else {
            return vec![CheckResult {
                control_id: control.control_id.clone(),
                resource_id: format!("org:{}", scope.entity_id),
                status: EvaluationStatus::Unknown,
                reason: format!(
                    "Compliance plugin providing control '{}' is not loaded",
                    control.control_id
                ),
                evidence_ids: vec![],
                details: MapValue::new(),
                evidence_expires_at: None,
            }];
        };

        let mut scoped_records: HashMap<String, Vec<EvidenceRecord>> = HashMap::new();
        let mut stale_or_incomplete_reasons: HashMap<String, String> = HashMap::new();
        let mut all_row_refs = Vec::new();

        for req_type in &control.requires {
            if let Some(rows) = evidence_by_type.get(req_type) {
                let recs: Vec<EvidenceRecord> = rows.iter().map(evidence_row_to_record).collect();
                for r in rows {
                    all_row_refs.push(r);
                    if let Some(bad) =
                        check_evidence_fresh_and_complete(&[r], control.max_evidence_age_hours, now)
                    {
                        stale_or_incomplete_reasons.insert(r.resource_id.clone(), bad);
                    }
                }
                scoped_records.insert(req_type.clone(), recs);
            }
        }

        let ctx = CheckContext {
            control: control.clone(),
            evidence_by_type: scoped_records,
            params: control.rule.params.clone(),
        };

        match executor.evaluate_check(plugin, &ctx).await {
            Ok(mut results) => {
                if results.is_empty() {
                    return vec![CheckResult {
                        control_id: control.control_id.clone(),
                        resource_id: format!("org:{}", scope.entity_id),
                        status: EvaluationStatus::Unknown,
                        reason: "Subprocess check returned zero CheckResult entries".to_string(),
                        evidence_ids: vec![],
                        details: MapValue::new(),
                        evidence_expires_at: None,
                    }];
                }
                let max_age = Duration::hours(i64::from(control.max_evidence_age_hours));
                for res in &mut results {
                    res.control_id = control.control_id.clone();
                    if let Some(bad_reason) = stale_or_incomplete_reasons.get(&res.resource_id) {
                        res.status = EvaluationStatus::Unknown;
                        res.reason = bad_reason.clone();
                        res.evidence_expires_at = None;
                    } else if res.status == EvaluationStatus::Pass {
                        let matching_expiry = all_row_refs
                            .iter()
                            .filter(|r| {
                                r.resource_id == res.resource_id
                                    || res.evidence_ids.iter().any(|id| id == &r.id)
                            })
                            .map(|r| r.collected_at + max_age)
                            .min()
                            .or_else(|| {
                                all_row_refs.iter().map(|r| r.collected_at + max_age).min()
                            });
                        res.evidence_expires_at = matching_expiry;
                    } else {
                        res.evidence_expires_at = None;
                    }
                }
                return results;
            }
            Err(err) => {
                return vec![CheckResult {
                    control_id: control.control_id.clone(),
                    resource_id: format!("org:{}", scope.entity_id),
                    status: EvaluationStatus::Unknown,
                    reason: format!("Subprocess check error (never defaulting to pass): {err}"),
                    evidence_ids: vec![],
                    details: MapValue::new(),
                    evidence_expires_at: None,
                }];
            }
        }
    }

    // RuleEngine::Yaml deterministic evaluation. Every required
    // evidence type contributes rows per resource, and every clause is
    // checked against all of them (#135): a resource missing one of the
    // required types is unknown, not a pass on the types it has.
    if control.requires.is_empty() {
        return vec![CheckResult {
            control_id: control.control_id.clone(),
            resource_id: format!("org:{}", scope.entity_id),
            status: EvaluationStatus::Unknown,
            reason: "YAML control does not specify any required evidence_type".to_string(),
            evidence_ids: vec![],
            details: MapValue::new(),
            evidence_expires_at: None,
        }];
    }

    // Results keep first-seen resource order (primary evidence type
    // first), matching the order evidence was collected in.
    let mut rows_by_resource: Vec<(String, Vec<&EvidenceRow>)> = Vec::new();
    let mut resource_index: HashMap<&str, usize> = HashMap::new();
    for req_type in &control.requires {
        if let Some(rows) = evidence_by_type.get(req_type) {
            for row in rows {
                match resource_index.get(row.resource_id.as_str()) {
                    Some(&idx) => rows_by_resource[idx].1.push(row),
                    None => {
                        resource_index.insert(row.resource_id.as_str(), rows_by_resource.len());
                        rows_by_resource.push((row.resource_id.clone(), vec![row]));
                    }
                }
            }
        }
    }

    let mut out = Vec::with_capacity(rows_by_resource.len());
    for (resource_id, contributing) in &rows_by_resource {
        let evidence_ids: Vec<String> = contributing.iter().map(|r| r.id.clone()).collect();
        let present_types: HashSet<&str> = contributing
            .iter()
            .map(|r| r.evidence_type.as_str())
            .collect();
        let missing_for_resource: Vec<&String> = control
            .requires
            .iter()
            .filter(|t| !present_types.contains(t.as_str()))
            .collect();
        if !missing_for_resource.is_empty() {
            let joined = missing_for_resource
                .iter()
                .map(|t| t.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            out.push(CheckResult {
                control_id: control.control_id.clone(),
                resource_id: resource_id.clone(),
                status: EvaluationStatus::Unknown,
                reason: format!("Missing required evidence type(s) for this resource: {joined}"),
                evidence_ids,
                details: MapValue::from([(
                    "missing_evidence_types".to_string(),
                    json!(missing_for_resource),
                )]),
                evidence_expires_at: None,
            });
            continue;
        }
        if let Some(bad_reason) =
            check_evidence_fresh_and_complete(contributing, control.max_evidence_age_hours, now)
        {
            out.push(CheckResult {
                control_id: control.control_id.clone(),
                resource_id: resource_id.clone(),
                status: EvaluationStatus::Unknown,
                reason: bad_reason,
                evidence_ids,
                details: MapValue::from([
                    (
                        "evidence_type".to_string(),
                        json!(contributing.first().map(|r| r.evidence_type.clone())),
                    ),
                    (
                        "collection_status".to_string(),
                        json!(contributing.first().map(|r| r.collection_status.clone())),
                    ),
                ]),
                evidence_expires_at: None,
            });
            continue;
        }
        let (status, reason, details) = evaluate_rule_on_rows(contributing, &control.rule);
        let max_age = Duration::hours(i64::from(control.max_evidence_age_hours));
        let evidence_expires_at = if status == EvaluationStatus::Pass {
            contributing.iter().map(|r| r.collected_at + max_age).min()
        } else {
            None
        };
        out.push(CheckResult {
            control_id: control.control_id.clone(),
            resource_id: resource_id.clone(),
            status,
            reason,
            evidence_ids,
            details,
            evidence_expires_at,
        });
    }

    // `quantifier: any` asks whether at least one resource satisfies
    // the rule, so the per-resource results collapse into a single
    // org-level result (#135). `all` (the default) keeps one result
    // per resource, and every resource must pass for the control to
    // pass overall.
    if control.rule.quantifier == "any" {
        let passing: Vec<&str> = out
            .iter()
            .filter(|r| r.status == EvaluationStatus::Pass)
            .map(|r| r.resource_id.as_str())
            .collect();
        let failing: Vec<&str> = out
            .iter()
            .filter(|r| r.status == EvaluationStatus::Fail)
            .map(|r| r.resource_id.as_str())
            .collect();
        let unknown: Vec<&str> = out
            .iter()
            .filter(|r| r.status == EvaluationStatus::Unknown)
            .map(|r| r.resource_id.as_str())
            .collect();
        let (status, reason) = if !passing.is_empty() {
            (
                EvaluationStatus::Pass,
                format!(
                    "Quantifier 'any': {} of {} resource(s) satisfy the rule ({})",
                    passing.len(),
                    out.len(),
                    passing.join(", ")
                ),
            )
        } else if !unknown.is_empty() || out.is_empty() {
            (
                EvaluationStatus::Unknown,
                format!(
                    "Quantifier 'any': no resource satisfies the rule yet and {} resource(s) are unevaluated ({})",
                    unknown.len(),
                    unknown.join(", ")
                ),
            )
        } else {
            (
                EvaluationStatus::Fail,
                format!(
                    "Quantifier 'any': no resource satisfies the rule ({} failing: {})",
                    failing.len(),
                    failing.join(", ")
                ),
            )
        };
        let mut evidence_ids: Vec<String> =
            out.iter().flat_map(|r| r.evidence_ids.clone()).collect();
        evidence_ids.sort();
        evidence_ids.dedup();
        let resource_statuses: Vec<Value> = out
            .iter()
            .map(|r| {
                json!({
                    "resource_id": r.resource_id,
                    "status": r.status.as_str(),
                    "reason": r.reason,
                })
            })
            .collect();
        // For `quantifier: any`, the control continues passing as long as at
        // least one passing resource's evidence remains unexpired, so the
        // aggregate expiry is the latest expiry among passing resources.
        let any_expires_at = if status == EvaluationStatus::Pass {
            out.iter()
                .filter(|r| r.status == EvaluationStatus::Pass)
                .filter_map(|r| r.evidence_expires_at)
                .max()
        } else {
            None
        };
        return vec![CheckResult {
            control_id: control.control_id.clone(),
            resource_id: format!("org:{}", scope.entity_id),
            status,
            reason,
            evidence_ids,
            details: MapValue::from([
                ("quantifier".to_string(), json!("any")),
                ("resource_statuses".to_string(), json!(resource_statuses)),
            ]),
            evidence_expires_at: any_expires_at,
        }];
    }

    out
}
