use std::collections::{HashMap, HashSet};

use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::contracts::{
    CheckResult, CollectContext, CollectionStatus, ControlDefinition, EvaluationStatus,
    EvidenceRecord, HealthCheckResult, MapValue, MappingType, RuleEngine, RuleSpec, Severity,
    redact_secrets_value,
};
use crate::core::audit::append_audit_event;
use crate::core::common_controls::{
    CommonControl, CommonControlFinding, FrameworkMapping, MappingEvaluation, derive_row_status,
    evaluate_common_controls, load_from_db as load_common_controls_from_db, sync_bundle,
    worst_status,
};
use crate::core::crypto::{KeyRing, decrypt_instance_secrets};
use crate::core::extensions::AppExtensionHooks;
use crate::core::marketplace::is_version_revoked;
use crate::core::normalizer::normalize_evidence_record;
use crate::core::plugin_installer::verify_plugin_integrity;
use crate::core::plugin_lifecycle::{redact_connector_error, validate_evidence_batch};
use crate::core::plugin_loader::{LoadedCompliancePlugin, PluginExecutor, PluginRegistry};
use crate::core::posture::record_posture_snapshot_filtered;
use crate::core::rule_evaluator::evaluate_control;
use crate::db::{
    Database, EvidenceRow, FindingRow, ManualEvidenceRow, PluginInstanceRow, TenantScope, now_iso,
    parse_dt, parse_opt_dt,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectionOutcome {
    pub instance_id: String,
    pub plugin_id: String,
    pub status: String,
    pub records_stored: usize,
    pub errors: Vec<String>,
    pub evaluation: Option<EvaluationSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvaluationSummary {
    pub evaluated_controls: usize,
    /// Common controls evaluated from evidence in this run.
    #[serde(default)]
    pub common_controls_evaluated: usize,
    /// Framework findings whose status was derived from common controls.
    #[serde(default)]
    pub derived_findings: usize,
    pub pass_count: usize,
    pub fail_count: usize,
    pub partial_count: usize,
    pub unknown_count: usize,
    pub total_findings: usize,
}

pub fn load_plugin_instance_row(
    conn: &Connection,
    scope: &TenantScope,
    instance_id: &str,
) -> Result<PluginInstanceRow, String> {
    conn.query_row(
        "SELECT id, org_id, entity_id, plugin_id, plugin_version, display_name, config, secret_refs, schedule_cron, status, last_error, last_health_check_at, last_collected_at, enabled, created_at, updated_at
         FROM plugin_instances
         WHERE id = ?1 AND org_id = ?2 AND entity_id = ?3",
        params![instance_id, &scope.org_id, &scope.entity_id],
        |r| {
            let cfg_str: String = r.get(6)?;
            let sec_str: String = r.get(7)?;
            let config: Value = serde_json::from_str(&cfg_str).unwrap_or_else(|_| json!({}));
            let secret_refs: HashMap<String, String> =
                serde_json::from_str(&sec_str).unwrap_or_default();
            Ok(PluginInstanceRow {
                id: r.get(0)?,
                org_id: r.get(1)?,
                entity_id: r.get(2)?,
                plugin_id: r.get(3)?,
                plugin_version: r.get(4)?,
                display_name: r.get(5)?,
                config,
                secret_refs,
                schedule_cron: r.get(8)?,
                status: r.get(9)?,
                last_error: r.get(10)?,
                last_health_check_at: parse_opt_dt(r.get(11)?),
                last_collected_at: parse_opt_dt(r.get(12)?),
                enabled: r.get::<_, i64>(13)? != 0,
                created_at: parse_dt(&r.get::<_, String>(14)?),
                updated_at: parse_dt(&r.get::<_, String>(15)?),
            })
        },
    )
    .optional()
    .map_err(|e| format!("Failed loading plugin instance: {e}"))?
    .ok_or_else(|| format!("Plugin instance '{instance_id}' not found"))
}

fn json_to_map(v: &Value) -> MapValue {
    v.as_object()
        .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
        .unwrap_or_default()
}

/// A version revoked in the marketplace registry stops running: collection
/// and health checks refuse before any secret is decrypted or plugin code
/// executes, even if the version was installed before it was revoked.
fn ensure_not_revoked(conn: &Connection, instance: &PluginInstanceRow) -> Result<(), String> {
    let installed_version: Option<String> = conn
        .query_row(
            "SELECT version FROM installed_plugins WHERE plugin_id = ?1",
            params![&instance.plugin_id],
            |r| r.get(0),
        )
        .optional()
        .unwrap_or(None);
    for version in
        std::iter::once(instance.plugin_version.as_str()).chain(installed_version.as_deref())
    {
        if is_version_revoked(conn, &instance.plugin_id, version)? {
            return Err(format!(
                "Plugin '{}' version {} has been revoked in the marketplace registry and will not run. Update to a non-revoked version or uninstall it.",
                instance.plugin_id, version
            ));
        }
    }
    Ok(())
}

/// Tests connector credentials against the plugin's health check without
/// persisting anything. Creation, configuration edits and secret rotation
/// run this first: "connected" must mean the credentials were actually
/// tested, and a failed test saves nothing.
pub async fn test_connector_credentials(
    registry: &PluginRegistry,
    executor: &dyn PluginExecutor,
    plugin_id: &str,
    config: &serde_json::Map<String, Value>,
    secrets: &HashMap<String, String>,
) -> Result<HealthCheckResult, String> {
    let plugin = registry.platform_plugins.get(plugin_id).ok_or_else(|| {
        format!("Platform plugin '{plugin_id}' is not currently loaded in registry")
    })?;
    let known_secret_strings: Vec<String> = secrets.values().cloned().collect();
    let known_secret_refs: Vec<&str> = known_secret_strings.iter().map(String::as_str).collect();
    let ctx = CollectContext {
        instance_id: "credential-test".to_string(),
        org_id: String::new(),
        entity_id: String::new(),
        config: config.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
        secrets: secrets.clone(),
    };
    let result = match executor.health_check(plugin, &ctx).await {
        Ok(res) => res,
        Err(err) => HealthCheckResult {
            ok: false,
            message: err,
            details: MapValue::new(),
        },
    };
    Ok(HealthCheckResult {
        ok: result.ok,
        message: redact_connector_error(&result.message, &known_secret_refs),
        details: match redact_secrets_value(
            &Value::Object(
                result
                    .details
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
            ),
            &known_secret_refs,
        ) {
            Value::Object(map) => map.into_iter().collect(),
            _ => MapValue::new(),
        },
    })
}

pub async fn test_instance_connection(
    db: &Database,
    scope: &TenantScope,
    keyring: &KeyRing,
    registry: &PluginRegistry,
    executor: &dyn PluginExecutor,
    instance_id: &str,
    actor: &str,
) -> Result<HealthCheckResult, String> {
    let (instance, secrets) = {
        let conn = db.lock();
        let instance = load_plugin_instance_row(&conn, scope, instance_id)?;
        let plugin_enabled: Option<i64> = conn
            .query_row(
                "SELECT enabled FROM installed_plugins WHERE plugin_id = ?1",
                params![&instance.plugin_id],
                |r| r.get(0),
            )
            .optional()
            .unwrap_or(None);
        if !instance.enabled || plugin_enabled == Some(0) {
            return Err(format!(
                "Plugin instance '{}' or plugin '{}' is disabled",
                instance.display_name, instance.plugin_id
            ));
        }
        ensure_not_revoked(&conn, &instance)?;
        let secrets = decrypt_instance_secrets(&conn, scope, &instance.secret_refs, keyring)?;
        (instance, secrets)
    };

    let plugin = registry
        .platform_plugins
        .get(&instance.plugin_id)
        .ok_or_else(|| {
            format!(
                "Platform plugin '{}' is not currently loaded in registry",
                instance.plugin_id
            )
        })?;
    {
        let conn = db.lock();
        verify_plugin_integrity(&conn, &instance.plugin_id, &plugin.plugin_dir)?;
    }

    let known_secret_strings: Vec<String> = secrets.values().cloned().collect();
    let known_secret_refs: Vec<&str> = known_secret_strings.iter().map(String::as_str).collect();
    let ctx = CollectContext {
        instance_id: instance.id.clone(),
        org_id: scope.org_id.clone(),
        entity_id: scope.entity_id.clone(),
        config: json_to_map(&instance.config),
        secrets,
    };

    let raw_result = match executor.health_check(plugin, &ctx).await {
        Ok(res) => res,
        Err(err) => HealthCheckResult {
            ok: false,
            message: err,
            details: MapValue::new(),
        },
    };
    let result = HealthCheckResult {
        ok: raw_result.ok,
        message: redact_connector_error(&raw_result.message, &known_secret_refs),
        details: match redact_secrets_value(
            &Value::Object(
                raw_result
                    .details
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
            ),
            &known_secret_refs,
        ) {
            Value::Object(map) => map.into_iter().collect(),
            _ => MapValue::new(),
        },
    };

    let now = now_iso();
    let new_status = if result.ok { "healthy" } else { "error" };
    let last_err = if result.ok {
        None
    } else {
        Some(result.message.clone())
    };

    let conn = db.lock();
    conn.execute(
        "UPDATE plugin_instances SET status = ?1, last_error = ?2, last_health_check_at = ?3, updated_at = ?4 WHERE id = ?5 AND org_id = ?6 AND entity_id = ?7",
        params![new_status, &last_err, &now, &now, &instance.id, &scope.org_id, &scope.entity_id],
    )
    .map_err(|e| format!("Failed updating instance health status: {e}"))?;

    append_audit_event(
        &conn,
        &scope.org_id,
        Some(&scope.entity_id),
        actor,
        "plugin.health_check",
        &instance.id,
        json!({"ok": result.ok, "plugin_id": instance.plugin_id, "message": result.message}),
    )?;

    Ok(result)
}

pub(crate) fn persist_evidence_record(
    conn: &Connection,
    scope: &TenantScope,
    instance_id: &str,
    record: &EvidenceRecord,
) -> Result<String, String> {
    let prev_id: Option<String> = conn
        .query_row(
            "SELECT id FROM evidence
             WHERE org_id = ?1 AND entity_id = ?2 AND evidence_type = ?3 AND resource_id = ?4
             ORDER BY collected_at DESC, created_at DESC LIMIT 1",
            params![
                &scope.org_id,
                &scope.entity_id,
                &record.evidence_type,
                &record.resource_id
            ],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| format!("Failed checking prior evidence: {e}"))?;

    let id = Uuid::new_v4().to_string();
    let raw_json = serde_json::to_string(&record.raw).unwrap_or_else(|_| "{}".to_string());
    let norm_json = serde_json::to_string(&record.normalized).unwrap_or_else(|_| "{}".to_string());
    let collected_at = record.collected_at.to_rfc3339();
    let created_at = now_iso();
    let content_hash = record
        .content_hash
        .clone()
        .unwrap_or_else(|| "missing-hash".to_string());

    conn.execute(
        "INSERT INTO evidence (id, org_id, entity_id, plugin_instance_id, schema_version, source_plugin_id, evidence_type, resource_id, resource_name, collection_status, collection_error, raw, normalized, content_hash, supersedes_id, collected_at, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
        params![
            &id,
            &scope.org_id,
            &scope.entity_id,
            instance_id,
            &record.schema_version,
            &record.source_plugin_id,
            &record.evidence_type,
            &record.resource_id,
            &record.resource_name,
            record.collection_status.as_str(),
            &record.collection_error,
            &raw_json,
            &norm_json,
            &content_hash,
            &prev_id,
            &collected_at,
            &created_at
        ],
    )
    .map_err(|e| format!("Failed persisting immutable evidence: {e}"))?;

    Ok(id)
}

/// Update `collected_resource_inventory` for a single `(org_id, entity_id,
/// plugin_instance_id)` after a **Complete** collection with zero dropped
/// records (issue #216). Never called on `Partial` or `Error` runs, and never
/// mutates the immutable `evidence` table.
///
/// Resources present in `records` are marked `active = 1` (reactivating any
/// previously disappeared resource). Previously active resources for the
/// plugin's `evidence_types` absent from `records` are marked `active = 0`.
pub fn reconcile_collected_inventory(
    conn: &Connection,
    scope: &TenantScope,
    plugin_instance_id: &str,
    declared_evidence_types: &[String],
    records: &[EvidenceRecord],
    now: &str,
) -> Result<usize, String> {
    let mut seen_by_type: HashMap<String, HashSet<String>> = HashMap::new();
    for ev_type in declared_evidence_types {
        if !ev_type.trim().is_empty() {
            seen_by_type.entry(ev_type.clone()).or_default();
        }
    }
    for rec in records {
        seen_by_type
            .entry(rec.evidence_type.clone())
            .or_default()
            .insert(rec.resource_id.clone());
    }

    let mut deactivated = 0usize;
    for (ev_type, seen_resources) in &seen_by_type {
        for resource_id in seen_resources {
            conn.execute(
                "INSERT INTO collected_resource_inventory (org_id, entity_id, plugin_instance_id, evidence_type, resource_id, last_seen_at, active)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1)
                 ON CONFLICT(org_id, entity_id, plugin_instance_id, evidence_type, resource_id) DO UPDATE SET
                   last_seen_at = excluded.last_seen_at,
                   active = 1",
                params![
                    &scope.org_id,
                    &scope.entity_id,
                    plugin_instance_id,
                    ev_type,
                    resource_id,
                    now
                ],
            )
            .map_err(|e| format!("Failed upserting resource inventory: {e}"))?;
        }

        // Load currently active resources for this exact (tenant, instance, evidence_type)
        // and deactivate only those missing from this Complete batch.
        let mut stmt = conn
            .prepare(
                "SELECT resource_id FROM collected_resource_inventory
                 WHERE org_id = ?1 AND entity_id = ?2
                   AND plugin_instance_id = ?3 AND evidence_type = ?4 AND active = 1",
            )
            .map_err(|e| format!("Failed querying active resource inventory: {e}"))?;
        let active_ids: Vec<String> = stmt
            .query_map(
                params![&scope.org_id, &scope.entity_id, plugin_instance_id, ev_type],
                |r| r.get(0),
            )
            .map_err(|e| format!("Failed reading active resource inventory: {e}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("Failed collecting active resource inventory: {e}"))?;
        drop(stmt);

        for resource_id in active_ids {
            if !seen_resources.contains(&resource_id) {
                let updated = conn
                    .execute(
                        "UPDATE collected_resource_inventory SET active = 0
                         WHERE org_id = ?1 AND entity_id = ?2
                           AND plugin_instance_id = ?3 AND evidence_type = ?4
                           AND resource_id = ?5 AND active = 1",
                        params![
                            &scope.org_id,
                            &scope.entity_id,
                            plugin_instance_id,
                            ev_type,
                            &resource_id
                        ],
                    )
                    .map_err(|e| format!("Failed marking resource inactive: {e}"))?;
                deactivated += updated;
            }
        }
    }
    Ok(deactivated)
}

#[allow(clippy::too_many_arguments)]
pub async fn collect_for_instance(
    db: &Database,
    scope: &TenantScope,
    keyring: &KeyRing,
    registry: &PluginRegistry,
    executor: &dyn PluginExecutor,
    extensions: &dyn AppExtensionHooks,
    instance_id: &str,
    actor: &str,
    evaluate_after: bool,
) -> Result<CollectionOutcome, String> {
    let (instance, secrets) = {
        let conn = db.lock();
        let instance = load_plugin_instance_row(&conn, scope, instance_id)?;
        let plugin_enabled: Option<i64> = conn
            .query_row(
                "SELECT enabled FROM installed_plugins WHERE plugin_id = ?1",
                params![&instance.plugin_id],
                |r| r.get(0),
            )
            .optional()
            .unwrap_or(None);
        if !instance.enabled || plugin_enabled == Some(0) {
            return Err(format!(
                "Plugin instance '{}' or plugin '{}' is disabled",
                instance.display_name, instance.plugin_id
            ));
        }
        ensure_not_revoked(&conn, &instance)?;
        let secrets = decrypt_instance_secrets(&conn, scope, &instance.secret_refs, keyring)?;
        (instance, secrets)
    };

    let plugin = registry
        .platform_plugins
        .get(&instance.plugin_id)
        .ok_or_else(|| {
            format!(
                "Platform plugin '{}' is not currently loaded in registry",
                instance.plugin_id
            )
        })?;

    {
        let conn = db.lock();
        verify_plugin_integrity(&conn, &instance.plugin_id, &plugin.plugin_dir)?;
    }

    let known_secret_strings: Vec<String> = secrets.values().cloned().collect();
    let known_secret_refs: Vec<&str> = known_secret_strings.iter().map(String::as_str).collect();

    let ctx = CollectContext {
        instance_id: instance.id.clone(),
        org_id: scope.org_id.clone(),
        entity_id: scope.entity_id.clone(),
        config: json_to_map(&instance.config),
        secrets,
    };

    let batch_res = executor.collect(plugin, &ctx).await;
    let now = now_iso();

    let (status_str, records_stored, errors) = match batch_res {
        Ok(batch) => {
            // Declared evidence types only, sane timestamps, size limits,
            // secret-redacted errors. Invalid records are dropped and
            // reported, never stored.
            let batch_status = batch.status.clone();
            let validated =
                validate_evidence_batch(&plugin.manifest, batch, Utc::now(), &known_secret_refs);
            let conn = db.lock();
            let st = if validated.dropped > 0 && validated.records.is_empty() {
                "error"
            } else if validated.dropped > 0 {
                "partial"
            } else {
                match batch_status {
                    CollectionStatus::Complete => "healthy",
                    CollectionStatus::Partial => "partial",
                    CollectionStatus::Error => "error",
                }
            };
            let is_complete_clean =
                matches!(batch_status, CollectionStatus::Complete) && validated.dropped == 0;
            let batch = crate::contracts::EvidenceBatch {
                status: batch_status,
                records: validated.records,
                errors: validated.errors,
            };
            conn.execute_batch("BEGIN IMMEDIATE")
                .map_err(|e| e.to_string())?;
            let result = (|| -> Result<usize, String> {
                let mut stored = 0usize;
                let mut normalized_records = Vec::with_capacity(batch.records.len());
                for rec in batch.records {
                    let normalized =
                        normalize_evidence_record(rec, &instance.plugin_id, &known_secret_refs);
                    persist_evidence_record(&conn, scope, &instance.id, &normalized)?;
                    normalized_records.push(normalized);
                    stored += 1;
                }
                if is_complete_clean {
                    reconcile_collected_inventory(
                        &conn,
                        scope,
                        &instance.id,
                        &plugin.manifest.provides_evidence_types,
                        &normalized_records,
                        &now,
                    )?;
                }
                let err_msg = if batch.errors.is_empty() {
                    None
                } else {
                    Some(batch.errors.join("; "))
                };
                conn.execute(
                "UPDATE plugin_instances SET status = ?1, last_error = ?2, last_collected_at = ?3, updated_at = ?4 WHERE id = ?5 AND org_id = ?6 AND entity_id = ?7",
                params![st, &err_msg, &now, &now, &instance.id, &scope.org_id, &scope.entity_id],
            )
            .map_err(|e| format!("Failed updating plugin instance status: {e}"))?;

                Ok(stored)
            })();
            let stored = match result {
                Ok(count) => {
                    conn.execute_batch("COMMIT").map_err(|e| e.to_string())?;
                    count
                }
                Err(err) => {
                    let _ = conn.execute_batch("ROLLBACK");
                    return Err(err);
                }
            };
            append_audit_event(
                &conn,
                &scope.org_id,
                Some(&scope.entity_id),
                actor,
                "plugin.collect",
                &instance.id,
                json!({
                    "plugin_id": instance.plugin_id,
                    "status": st,
                    "records_stored": stored,
                    "errors": &batch.errors,
                }),
            )?;
            (st.to_string(), stored, batch.errors)
        }
        Err(err) => {
            let err = redact_connector_error(&err, &known_secret_refs);
            let conn = db.lock();
            conn.execute(
                "UPDATE plugin_instances SET status = 'error', last_error = ?1, updated_at = ?2 WHERE id = ?3 AND org_id = ?4 AND entity_id = ?5",
                params![&err, &now, &instance.id, &scope.org_id, &scope.entity_id],
            )
            .map_err(|e| format!("Failed marking plugin error: {e}"))?;
            append_audit_event(
                &conn,
                &scope.org_id,
                Some(&scope.entity_id),
                actor,
                "plugin.collect.error",
                &instance.id,
                json!({"plugin_id": instance.plugin_id, "error": err}),
            )?;
            return Err(err);
        }
    };

    let evaluation = if evaluate_after {
        Some(
            evaluate_controls_for_tenant(
                db, scope, registry, executor, extensions, actor, None, None,
            )
            .await?,
        )
    } else {
        None
    };

    Ok(CollectionOutcome {
        instance_id: instance.id,
        plugin_id: instance.plugin_id,
        status: status_str,
        records_stored,
        errors,
        evaluation,
    })
}

fn load_controls_from_db(
    conn: &Connection,
    framework_filter: Option<&str>,
    control_ids_filter: Option<&[String]>,
) -> Result<Vec<(String, ControlDefinition)>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT plugin_id, control_id, framework, framework_version, title, description, category, severity, requires, max_evidence_age_hours, rule, manual_evidence, citations, remediation, owner_role_hint
             FROM controls ORDER BY framework, control_id",
        )
        .map_err(|e| format!("Failed preparing controls query: {e}"))?;

    let rows = stmt
        .query_map([], |r| {
            let plugin_id: String = r.get(0)?;
            let control_id: String = r.get(1)?;
            let framework: String = r.get(2)?;
            let framework_version: String = r.get(3)?;
            let title: String = r.get(4)?;
            let description: String = r.get(5)?;
            let category: String = r.get(6)?;
            let severity_str: String = r.get(7)?;
            let req_str: String = r.get(8)?;
            let max_age: i64 = r.get(9)?;
            let rule_str: String = r.get(10)?;
            let manual_str: Option<String> = r.get(11)?;
            let cite_str: String = r.get(12)?;
            let remediation: String = r.get(13)?;
            let owner_role_hint: String = r.get(14)?;

            let severity = match severity_str.as_str() {
                "critical" => Severity::Critical,
                "high" => Severity::High,
                "low" => Severity::Low,
                _ => Severity::Medium,
            };
            let requires: Vec<String> = serde_json::from_str(&req_str).unwrap_or_default();
            let rule: RuleSpec = serde_json::from_str(&rule_str).unwrap_or(RuleSpec {
                engine: crate::contracts::RuleEngine::Yaml,
                quantifier: "all".to_string(),
                all_of: vec![],
                any_of: vec![],
                none_of: vec![],
                check_function: None,
                params: MapValue::new(),
            });
            let manual_evidence = manual_str.and_then(|s| serde_json::from_str(&s).ok());
            let citations = serde_json::from_str(&cite_str).unwrap_or_default();

            Ok((
                plugin_id,
                ControlDefinition {
                    schema_version: crate::contracts::V1_SCHEMA_VERSION.to_string(),
                    control_id,
                    framework,
                    framework_version,
                    title,
                    description,
                    category,
                    severity,
                    requires,
                    max_evidence_age_hours: u32::try_from(max_age.max(1)).unwrap_or(168),
                    rule,
                    manual_evidence,
                    citations,
                    remediation,
                    owner_role_hint,
                },
            ))
        })
        .map_err(|e| format!("Failed mapping controls: {e}"))?;

    let mut out = Vec::new();
    for item in rows {
        let (plugin_id, ctrl) = item.map_err(|e| format!("Control row error: {e}"))?;
        if let Some(fw) = framework_filter
            && ctrl.framework != fw
        {
            continue;
        }
        if let Some(ids) = control_ids_filter
            && !ids.iter().any(|c| c == &ctrl.control_id)
        {
            continue;
        }
        out.push((plugin_id, ctrl));
    }
    Ok(out)
}

/// Latest evidence per (evidence_type, resource_id) for evaluation.
///
/// The database does the deduplication (#145): a NOT EXISTS probe on
/// ix_evidence_tenant_type_resource_latest keeps only the newest row
/// per type/resource, so evaluation cost stays flat as collected
/// history grows instead of loading and discarding the whole history
/// in memory on every run.
fn load_latest_evidence_by_type(
    conn: &Connection,
    scope: &TenantScope,
) -> Result<HashMap<String, Vec<EvidenceRow>>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT id, org_id, entity_id, plugin_instance_id, schema_version, source_plugin_id, evidence_type, resource_id, resource_name, collection_status, collection_error, raw, normalized, content_hash, supersedes_id, collected_at
             FROM evidence AS e
             WHERE e.org_id = ?1 AND e.entity_id = ?2
               AND NOT EXISTS (
                   SELECT 1 FROM collected_resource_inventory AS inv
                   WHERE inv.org_id = e.org_id
                     AND inv.entity_id = e.entity_id
                     AND inv.plugin_instance_id = e.plugin_instance_id
                     AND inv.evidence_type = e.evidence_type
                     AND inv.resource_id = e.resource_id
                     AND inv.active = 0
               )
               AND NOT EXISTS (
                   SELECT 1 FROM evidence AS newer
                   WHERE newer.org_id = e.org_id
                     AND newer.entity_id = e.entity_id
                     AND newer.evidence_type = e.evidence_type
                     AND newer.resource_id = e.resource_id
                     AND NOT EXISTS (
                         SELECT 1 FROM collected_resource_inventory AS inv2
                         WHERE inv2.org_id = newer.org_id
                           AND inv2.entity_id = newer.entity_id
                           AND inv2.plugin_instance_id = newer.plugin_instance_id
                           AND inv2.evidence_type = newer.evidence_type
                           AND inv2.resource_id = newer.resource_id
                           AND inv2.active = 0
                     )
                     AND (newer.collected_at > e.collected_at
                          OR (newer.collected_at = e.collected_at
                              AND newer.created_at > e.created_at)
                          OR (newer.collected_at = e.collected_at
                              AND newer.created_at = e.created_at
                              AND newer.id > e.id))
               )
             ORDER BY e.evidence_type, e.resource_id",
        )
        .map_err(|e| format!("Failed querying latest evidence: {e}"))?;

    let rows = stmt
        .query_map(params![&scope.org_id, &scope.entity_id], |r| {
            let raw_str: String = r.get(11)?;
            let norm_str: String = r.get(12)?;
            Ok(EvidenceRow {
                id: r.get(0)?,
                org_id: r.get(1)?,
                entity_id: r.get(2)?,
                plugin_instance_id: r.get(3)?,
                schema_version: r.get(4)?,
                source_plugin_id: r.get(5)?,
                evidence_type: r.get(6)?,
                resource_id: r.get(7)?,
                resource_name: r.get(8)?,
                collection_status: r.get(9)?,
                collection_error: r.get(10)?,
                raw: serde_json::from_str(&raw_str).unwrap_or_else(|_| json!({})),
                normalized: serde_json::from_str(&norm_str).unwrap_or_else(|_| json!({})),
                content_hash: r.get(13)?,
                supersedes_id: r.get(14)?,
                collected_at: parse_dt(&r.get::<_, String>(15)?),
            })
        })
        .map_err(|e| format!("Failed reading evidence rows: {e}"))?;

    let mut by_type: HashMap<String, Vec<EvidenceRow>> = HashMap::new();
    for item in rows {
        let row = item.map_err(|e| format!("Evidence row decode error: {e}"))?;
        by_type
            .entry(row.evidence_type.clone())
            .or_default()
            .push(row);
    }
    Ok(by_type)
}

/// Manual uploads evaluation can actually use (#145).
///
/// The manual evaluator only ever looks at the newest upload for a
/// control and the newest *valid* one (attested and unexpired), so
/// loading every historical upload was pure waste. A window function
/// keeps at most two rows per (control_id, common_control_id): the
/// newest valid and the newest invalid upload. That preserves the
/// evaluator's semantics exactly — a valid upload passes, otherwise
/// the newest upload explains why not.
fn load_manual_evidence(
    conn: &Connection,
    scope: &TenantScope,
) -> Result<Vec<ManualEvidenceRow>, String> {
    let now = now_iso();
    let mut stmt = conn
        .prepare(
            "SELECT id, control_id, title, document_ref, file_type, summary, content_hash, submitted_by, expires_at, storage_key, original_filename, mime_type, size_bytes, created_at, common_control_id, attestation
             FROM (
                 SELECT *,
                        ROW_NUMBER() OVER (
                            PARTITION BY control_id, COALESCE(common_control_id, ''),
                                         (TRIM(attestation) <> '' AND expires_at IS NOT NULL AND expires_at > ?3)
                            ORDER BY created_at DESC, id DESC
                        ) AS rn
                 FROM manual_evidence_uploads
                 WHERE org_id = ?1 AND entity_id = ?2
             )
             WHERE rn = 1
             ORDER BY created_at DESC, id DESC",
        )
        .map_err(|e| format!("Failed querying manual evidence: {e}"))?;
    let rows = stmt
        .query_map(params![&scope.org_id, &scope.entity_id, &now], |r| {
            Ok(ManualEvidenceRow {
                id: r.get(0)?,
                control_id: r.get(1)?,
                title: r.get(2)?,
                document_ref: r.get(3)?,
                file_type: r.get(4)?,
                summary: r.get(5)?,
                content_hash: r.get(6)?,
                submitted_by: r.get(7)?,
                expires_at: parse_opt_dt(r.get(8)?),
                storage_key: r.get(9)?,
                original_filename: r.get(10)?,
                mime_type: r.get(11)?,
                size_bytes: r.get(12)?,
                created_at: parse_dt(&r.get::<_, String>(13)?),
                common_control_id: r.get(14)?,
                attestation: r.get(15)?,
            })
        })
        .map_err(|e| format!("Failed mapping manual evidence: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("Failed collecting manual evidence: {e}"))?;
    Ok(rows)
}

fn upsert_finding_and_history(
    conn: &Connection,
    scope: &TenantScope,
    control: &ControlDefinition,
    res: &CheckResult,
    actor: &str,
) -> Result<FindingRow, String> {
    let now = now_iso();
    let evidence_json =
        serde_json::to_string(&res.evidence_ids).unwrap_or_else(|_| "[]".to_string());
    let details_json = serde_json::to_string(&res.details).unwrap_or_else(|_| "{}".to_string());
    let status_str = res.status.as_str().to_string();

    // Triage fields (owner, note, due date, decision review date,
    // remediation status and its reason) belong to the user, not the
    // evaluator: re-evaluation reads them back unchanged instead of
    // resetting an accepted risk.
    type ExistingFinding = (
        String,
        String,
        Option<String>,
        String,
        String,
        Option<String>,
        Option<String>,
        String,
        String,
        Option<String>,
    );
    let existing: Option<ExistingFinding> = conn
        .query_row(
            "SELECT id, status, owner_user_id, triage_note, first_seen, due_date, decision_review_date, remediation_status, remediation_reason, stale_at FROM findings
             WHERE org_id = ?1 AND entity_id = ?2 AND framework = ?3 AND control_id = ?4 AND resource_id = ?5",
            params![
                &scope.org_id,
                &scope.entity_id,
                &control.framework,
                &control.control_id,
                &res.resource_id
            ],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                    r.get(9)?,
                ))
            },
        )
        .optional()
        .map_err(|e| format!("Failed querying existing finding: {e}"))?;

    let evidence_expires_at = if res.status == EvaluationStatus::Pass {
        res.evidence_expires_at
    } else {
        None
    };
    let evidence_expires_iso = evidence_expires_at.map(|dt| dt.to_rfc3339());

    let (
        finding_id,
        previous_status,
        was_stale,
        owner_user_id,
        triage_note,
        first_seen,
        due_date,
        decision_review_date,
        remediation_status,
        remediation_reason,
    ) = match existing {
        Some((
            id,
            prev_status,
            owner,
            note,
            first,
            due,
            review_date,
            rem_status,
            rem_reason,
            prev_stale_at,
        )) => {
            conn.execute(
                "UPDATE findings SET
                    framework_version = ?1,
                    control_title = ?2,
                    severity = ?3,
                    status = ?4,
                    reason = ?5,
                    remediation = ?6,
                    evidence_ids = ?7,
                    details = ?8,
                    evidence_expires_at = ?9,
                    stale_at = NULL,
                    last_seen = ?10,
                    updated_at = ?10
                 WHERE id = ?11",
                params![
                    &control.framework_version,
                    &control.title,
                    control.severity.as_str(),
                    &status_str,
                    &res.reason,
                    &control.remediation,
                    &evidence_json,
                    &details_json,
                    &evidence_expires_iso,
                    &now,
                    &id
                ],
            )
            .map_err(|e| format!("Failed updating finding '{id}': {e}"))?;
            (
                id,
                Some(prev_status),
                prev_stale_at.is_some(),
                owner,
                note,
                first,
                due,
                review_date,
                rem_status,
                rem_reason,
            )
        }
        None => {
            let id = Uuid::new_v4().to_string();
            conn.execute(
                "INSERT INTO findings (id, org_id, entity_id, framework, framework_version, control_id, control_title, severity, resource_id, status, reason, remediation, evidence_ids, details, owner_user_id, triage_note, evidence_expires_at, stale_at, first_seen, last_seen, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, NULL, '', ?15, NULL, ?16, ?16, ?16, ?16)",
                params![
                    &id,
                    &scope.org_id,
                    &scope.entity_id,
                    &control.framework,
                    &control.framework_version,
                    &control.control_id,
                    &control.title,
                    control.severity.as_str(),
                    &res.resource_id,
                    &status_str,
                    &res.reason,
                    &control.remediation,
                    &evidence_json,
                    &details_json,
                    &evidence_expires_iso,
                    &now
                ],
            )
            .map_err(|e| format!("Failed inserting finding: {e}"))?;
            (
                id,
                None,
                false,
                None,
                String::new(),
                now.clone(),
                None,
                None,
                "open".to_string(),
                String::new(),
            )
        }
    };

    if was_stale || previous_status.as_deref() != Some(&status_str) {
        let hist_id = Uuid::new_v4().to_string();
        let (hist_prev, hist_reason) = if was_stale {
            let trimmed = res.reason.trim();
            let msg = if trimmed.is_empty() {
                "Resource reappeared in latest collection (recovered from stale).".to_string()
            } else {
                format!(
                    "Resource reappeared in latest collection (recovered from stale). {trimmed}"
                )
            };
            (Some("stale".to_string()), msg)
        } else {
            (previous_status, res.reason.clone())
        };
        conn.execute(
            "INSERT INTO finding_history (id, org_id, entity_id, finding_id, previous_status, new_status, reason, evidence_ids, actor_id, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                &hist_id,
                &scope.org_id,
                &scope.entity_id,
                &finding_id,
                &hist_prev,
                &status_str,
                &hist_reason,
                &evidence_json,
                actor,
                &now
            ],
        )
        .map_err(|e| format!("Failed inserting finding history: {e}"))?;
    }

    let details_val = Value::Object(
        res.details
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
    );

    Ok(FindingRow {
        id: finding_id,
        org_id: scope.org_id.clone(),
        entity_id: scope.entity_id.clone(),
        framework: control.framework.clone(),
        framework_version: control.framework_version.clone(),
        control_id: control.control_id.clone(),
        control_title: control.title.clone(),
        severity: control.severity.as_str().to_string(),
        resource_id: res.resource_id.clone(),
        status: status_str,
        reason: res.reason.clone(),
        remediation: control.remediation.clone(),
        evidence_ids: res.evidence_ids.clone(),
        details: details_val,
        owner_user_id,
        triage_note,
        due_date,
        decision_review_date,
        remediation_status,
        remediation_reason,
        evidence_expires_at,
        stale_at: None,
        first_seen: parse_dt(&first_seen),
        last_seen: parse_dt(&now),
    })
}

fn upsert_common_control_finding(
    conn: &Connection,
    scope: &TenantScope,
    finding: &CommonControlFinding,
) -> Result<(), String> {
    let now = now_iso();
    let evidence_json =
        serde_json::to_string(&finding.evidence_ids).unwrap_or_else(|_| "[]".to_string());
    let details_value = Value::Object(
        finding
            .details
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
    );
    let details_json = serde_json::to_string(&details_value).unwrap_or_else(|_| "{}".to_string());
    let evidence_expires_iso = if finding.status == EvaluationStatus::Pass {
        finding.evidence_expires_at.map(|dt| dt.to_rfc3339())
    } else {
        None
    };
    conn.execute(
        "INSERT INTO common_control_findings (id, org_id, entity_id, common_control_id, title, resource_id, status, reason, evidence_ids, details, evidence_expires_at, stale_at, first_seen, last_seen, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, NULL, ?12, ?12, ?12, ?12)
         ON CONFLICT(org_id, entity_id, common_control_id, resource_id) DO UPDATE SET
           title = excluded.title, status = excluded.status, reason = excluded.reason,
           evidence_ids = excluded.evidence_ids, details = excluded.details,
           evidence_expires_at = excluded.evidence_expires_at,
           stale_at = NULL,
           last_seen = excluded.last_seen, updated_at = excluded.updated_at",
        params![
            Uuid::new_v4().to_string(),
            &scope.org_id,
            &scope.entity_id,
            &finding.common_control_id,
            &finding.title,
            &finding.resource_id,
            finding.status.as_str(),
            &finding.reason,
            &evidence_json,
            &details_json,
            &evidence_expires_iso,
            &now,
        ],
    )
    .map_err(|e| {
        format!(
            "Failed upserting common control finding '{}': {e}",
            finding.common_control_id
        )
    })?;
    Ok(())
}

/// Common-control status for one framework result: exact resource match
/// first, then the organisation-scoped finding (manual uploads), then the
/// weakest finding for that control.
fn common_control_status_for(
    findings: &[CommonControlFinding],
    common_control_id: &str,
    resource_id: &str,
    org_resource_id: &str,
) -> (EvaluationStatus, Vec<String>, Option<chrono::DateTime<Utc>>) {
    let mine: Vec<&CommonControlFinding> = findings
        .iter()
        .filter(|f| f.common_control_id == common_control_id)
        .collect();
    if mine.is_empty() {
        return (EvaluationStatus::Unknown, vec![], None);
    }
    for wanted in [resource_id, org_resource_id] {
        if let Some(found) = mine.iter().find(|f| f.resource_id == wanted) {
            return (
                found.status.clone(),
                found.evidence_ids.clone(),
                found.evidence_expires_at,
            );
        }
    }
    let status = worst_status(mine.iter().map(|f| &f.status));
    let evidence_ids = mine
        .iter()
        .flat_map(|f| f.evidence_ids.iter().cloned())
        .collect();
    let expires_at = if status == EvaluationStatus::Pass {
        mine.iter().filter_map(|f| f.evidence_expires_at).min()
    } else {
        None
    };
    (status, evidence_ids, expires_at)
}

/// Delta status for a superset mapping. `direct_row` deltas are the
/// requirement's own direct evaluation; a delta carrying its own rule or
/// manual spec is evaluated separately with the same rule evaluator.
#[allow(clippy::too_many_arguments)]
async fn delta_status_for(
    mapping: &FrameworkMapping,
    control: &ControlDefinition,
    direct: &EvaluationStatus,
    direct_expires_at: Option<chrono::DateTime<Utc>>,
    scope: &TenantScope,
    evidence_by_type: &HashMap<String, Vec<EvidenceRow>>,
    manual_uploads: &[ManualEvidenceRow],
    executor: &dyn PluginExecutor,
    now: chrono::DateTime<Utc>,
) -> (EvaluationStatus, Option<chrono::DateTime<Utc>>) {
    let Some(delta) = &mapping.delta else {
        return (direct.clone(), direct_expires_at);
    };
    if delta.test.is_none() && delta.manual_evidence.is_none() {
        return (direct.clone(), direct_expires_at);
    }
    let rule = delta.test.clone().unwrap_or(RuleSpec {
        engine: RuleEngine::Manual,
        quantifier: "all".to_string(),
        all_of: vec![],
        any_of: vec![],
        none_of: vec![],
        check_function: None,
        params: MapValue::new(),
    });
    let synthetic = ControlDefinition {
        control_id: control.control_id.clone(),
        rule,
        manual_evidence: delta.manual_evidence.clone(),
        ..control.clone()
    };
    let results = evaluate_control(
        &synthetic,
        scope,
        evidence_by_type,
        manual_uploads,
        None,
        executor,
        now,
    )
    .await;
    let st = worst_status(results.iter().map(|r| &r.status));
    let exp = if st == EvaluationStatus::Pass {
        results.iter().filter_map(|r| r.evidence_expires_at).min()
    } else {
        None
    };
    (st, exp)
}

/// Returns true when `resource_id` has been marked inactive (`active = 0`) in
/// `collected_resource_inventory` for at least one of `evidence_types` within
/// `scope` AND no other plugin instance still reports it `active = 1` for that
/// evidence type.
fn is_resource_confirmed_missing(
    conn: &Connection,
    scope: &TenantScope,
    evidence_types: &[String],
    resource_id: &str,
) -> Result<bool, String> {
    for ev_type in evidence_types {
        let has_inactive: bool = conn
            .query_row(
                "SELECT EXISTS(
                     SELECT 1 FROM collected_resource_inventory
                     WHERE org_id = ?1 AND entity_id = ?2
                       AND evidence_type = ?3 AND resource_id = ?4 AND active = 0
                 )",
                params![&scope.org_id, &scope.entity_id, ev_type, resource_id],
                |r| r.get::<_, i64>(0),
            )
            .map(|v| v != 0)
            .map_err(|e| format!("Failed checking inactive resource inventory: {e}"))?;
        if !has_inactive {
            continue;
        }
        let still_active_elsewhere: bool = conn
            .query_row(
                "SELECT EXISTS(
                     SELECT 1 FROM collected_resource_inventory
                     WHERE org_id = ?1 AND entity_id = ?2
                       AND evidence_type = ?3 AND resource_id = ?4 AND active = 1
                 )",
                params![&scope.org_id, &scope.entity_id, ev_type, resource_id],
                |r| r.get::<_, i64>(0),
            )
            .map(|v| v != 0)
            .map_err(|e| format!("Failed checking active resource inventory: {e}"))?;
        if !still_active_elsewhere {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Soft-mark active findings and common-control findings whose backing
/// resource disappeared from the latest complete collection (`stale_at`).
/// Preserves finding history and all user triage fields, and is idempotent
/// (guarded by `stale_at IS NULL`).
#[allow(clippy::too_many_arguments)]
fn reconcile_stale_findings(
    conn: &Connection,
    scope: &TenantScope,
    org_resource_id: &str,
    control_specs: &[(String, String, Vec<String>, HashSet<String>)],
    cc_specs: &[(String, Vec<String>, HashSet<String>)],
    actor: &str,
    now_iso_str: &str,
) -> Result<usize, String> {
    let mut marked = 0usize;
    let stale_reason =
        "Resource no longer present in latest complete collection; finding marked stale.";

    for (framework, control_id, required_types, active_resources) in control_specs {
        let mut stmt = conn
            .prepare(
                "SELECT id, resource_id, status, evidence_ids FROM findings
                 WHERE org_id = ?1 AND entity_id = ?2
                   AND framework = ?3 AND control_id = ?4
                   AND stale_at IS NULL AND resource_id != ?5",
            )
            .map_err(|e| format!("Failed querying active findings for reconciliation: {e}"))?;
        let existing: Vec<(String, String, String, String)> = stmt
            .query_map(
                params![
                    &scope.org_id,
                    &scope.entity_id,
                    framework,
                    control_id,
                    org_resource_id
                ],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .map_err(|e| format!("Failed reading active findings for reconciliation: {e}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("Failed collecting active findings for reconciliation: {e}"))?;
        drop(stmt);

        for (finding_id, resource_id, prev_status, evidence_json) in existing {
            if active_resources.contains(&resource_id) {
                continue;
            }
            if !is_resource_confirmed_missing(conn, scope, required_types, &resource_id)? {
                continue;
            }
            let updated = conn
                .execute(
                    "UPDATE findings SET stale_at = ?1, updated_at = ?1
                     WHERE id = ?2 AND stale_at IS NULL",
                    params![now_iso_str, &finding_id],
                )
                .map_err(|e| format!("Failed marking finding '{finding_id}' stale: {e}"))?;
            if updated > 0 {
                conn.execute(
                    "INSERT INTO finding_history (id, org_id, entity_id, finding_id, previous_status, new_status, reason, evidence_ids, actor_id, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, 'stale', ?6, ?7, ?8, ?9)",
                    params![
                        Uuid::new_v4().to_string(),
                        &scope.org_id,
                        &scope.entity_id,
                        &finding_id,
                        &prev_status,
                        stale_reason,
                        &evidence_json,
                        actor,
                        now_iso_str
                    ],
                )
                .map_err(|e| format!("Failed recording stale finding history: {e}"))?;
                marked += 1;
            }
        }
    }

    for (cc_id, evidence_types, active_resources) in cc_specs {
        let mut stmt = conn
            .prepare(
                "SELECT id, resource_id FROM common_control_findings
                 WHERE org_id = ?1 AND entity_id = ?2
                   AND common_control_id = ?3
                   AND stale_at IS NULL AND resource_id != ?4",
            )
            .map_err(|e| {
                format!("Failed querying common control findings for reconciliation: {e}")
            })?;
        let existing: Vec<(String, String)> = stmt
            .query_map(
                params![&scope.org_id, &scope.entity_id, cc_id, org_resource_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|e| format!("Failed reading common control findings for reconciliation: {e}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| {
                format!("Failed collecting common control findings for reconciliation: {e}")
            })?;
        drop(stmt);

        for (ccf_id, resource_id) in existing {
            if active_resources.contains(&resource_id) {
                continue;
            }
            if !is_resource_confirmed_missing(conn, scope, evidence_types, &resource_id)? {
                continue;
            }
            let _ = conn
                .execute(
                    "UPDATE common_control_findings SET stale_at = ?1, updated_at = ?1
                     WHERE id = ?2 AND stale_at IS NULL",
                    params![now_iso_str, &ccf_id],
                )
                .map_err(|e| {
                    format!("Failed marking common control finding '{ccf_id}' stale: {e}")
                })?;
        }
    }

    Ok(marked)
}

#[allow(clippy::too_many_arguments)]
pub async fn evaluate_controls_for_tenant(
    db: &Database,
    scope: &TenantScope,
    registry: &PluginRegistry,
    executor: &dyn PluginExecutor,
    extensions: &dyn AppExtensionHooks,
    actor: &str,
    framework_filter: Option<&str>,
    control_ids_filter: Option<&[String]>,
) -> Result<EvaluationSummary, String> {
    // Enterprise per-client frameworks: evaluating a client only
    // creates findings for frameworks assigned to that client, so a
    // client never accumulates another client's findings.
    let assigned_frameworks = {
        let conn = db.lock();
        extensions.entity_framework_filter(&conn, &scope.entity_id)
    };
    let (controls, evidence_by_type, manual_uploads, common_controls) = {
        let conn = db.lock();
        // Reference data first: definitions/mappings synced from the bundle
        // so derivation below always sees the shipped mapping set.
        sync_bundle(&conn)?;
        let common_controls = load_common_controls_from_db(&conn)?;
        // A filter may name framework requirements or common controls (a
        // manual upload against a common control rechecks every mapped
        // requirement), so load broadly and filter with mappings in hand.
        let mut controls = load_controls_from_db(&conn, framework_filter, None)?;
        if let Some(allowed) = &assigned_frameworks {
            controls.retain(|(_, c)| allowed.iter().any(|a| a == &c.framework));
        }
        if let Some(ids) = control_ids_filter {
            let mapped_control_ids: HashSet<String> = common_controls
                .iter()
                .filter(|cc| ids.iter().any(|id| id == &cc.id))
                .flat_map(|cc| cc.mappings.iter().map(|m| m.control_id.clone()))
                .collect();
            controls.retain(|(_, c)| {
                ids.iter().any(|id| id == &c.control_id)
                    || mapped_control_ids.contains(&c.control_id)
            });
        }
        let ev = load_latest_evidence_by_type(&conn, scope)?;
        let man = load_manual_evidence(&conn, scope)?;
        (controls, ev, man, common_controls)
    };

    let now = Utc::now();

    // Mappings per framework requirement, and the common controls this run
    // must evaluate: every control mapped to an evaluated requirement, plus
    // any explicitly named in the filter, plus all of them on a full run.
    let evaluated_keys: HashSet<(String, String)> = controls
        .iter()
        .map(|(_, c)| (c.framework.clone(), c.control_id.clone()))
        .collect();
    let mut mappings_by_control: HashMap<(String, String), Vec<FrameworkMapping>> = HashMap::new();
    let mut controls_to_evaluate: Vec<CommonControl> = Vec::new();
    for cc in &common_controls {
        let mut relevant = framework_filter.is_none() && control_ids_filter.is_none();
        if let Some(ids) = control_ids_filter
            && ids.iter().any(|id| id == &cc.id)
        {
            relevant = true;
        }
        for mapping in &cc.mappings {
            if evaluated_keys.contains(&(mapping.framework.clone(), mapping.control_id.clone())) {
                relevant = true;
                mappings_by_control
                    .entry((mapping.framework.clone(), mapping.control_id.clone()))
                    .or_default()
                    .push(mapping.clone());
            }
        }
        if relevant {
            controls_to_evaluate.push(cc.clone());
        }
    }
    let common_control_findings = evaluate_common_controls(
        &controls_to_evaluate,
        scope,
        &evidence_by_type,
        &manual_uploads,
        executor,
        now,
    )
    .await;
    let common_controls_evaluated = controls_to_evaluate.len();
    let org_resource_id = format!("org:{}", scope.entity_id);

    let mut evaluated_controls = 0usize;
    let mut pass_count = 0usize;
    let mut fail_count = 0usize;
    let mut partial_count = 0usize;
    let mut unknown_count = 0usize;
    let mut total_findings = 0usize;
    let mut derived_findings = 0usize;

    let mut pending_writes: Vec<(ControlDefinition, CheckResult)> = Vec::new();
    let mut evaluated_control_specs: Vec<(String, String, Vec<String>, HashSet<String>)> =
        Vec::new();
    for (plugin_id, control) in controls {
        let comp_plugin: Option<&LoadedCompliancePlugin> =
            registry.compliance_plugins.get(&plugin_id);
        let results = evaluate_control(
            &control,
            scope,
            &evidence_by_type,
            &manual_uploads,
            comp_plugin,
            executor,
            now,
        )
        .await;
        evaluated_controls += 1;
        let mut active_resources_for_control: HashSet<String> = HashSet::new();
        let mappings = mappings_by_control
            .get(&(control.framework.clone(), control.control_id.clone()))
            .cloned()
            .unwrap_or_default();
        for mut res in results {
            active_resources_for_control.insert(res.resource_id.clone());
            if !mappings.is_empty() {
                let direct_status = res.status.clone();
                let direct_expires_at = res.evidence_expires_at;
                let mut evaluations = Vec::new();
                let mut derivation_detail = Vec::new();
                let mut derived_expiry: Option<chrono::DateTime<Utc>> = None;
                for mapping in &mappings {
                    let (cc_status, cc_evidence_ids, cc_expires_at) = common_control_status_for(
                        &common_control_findings,
                        &mapping.common_control_id,
                        &res.resource_id,
                        &org_resource_id,
                    );
                    let (delta_status, delta_expires_at) =
                        if mapping.mapping_type == MappingType::Superset {
                            let (ds, de) = delta_status_for(
                                mapping,
                                &control,
                                &direct_status,
                                direct_expires_at,
                                scope,
                                &evidence_by_type,
                                &manual_uploads,
                                executor,
                                now,
                            )
                            .await;
                            (Some(ds), de)
                        } else {
                            (None, None)
                        };
                    if mapping.mapping_type != MappingType::Related {
                        for evidence_id in cc_evidence_ids {
                            if !res.evidence_ids.contains(&evidence_id) {
                                res.evidence_ids.push(evidence_id);
                            }
                        }
                        for exp in [cc_expires_at, delta_expires_at].into_iter().flatten() {
                            derived_expiry = Some(match derived_expiry {
                                Some(cur) => cur.min(exp),
                                None => exp,
                            });
                        }
                    }
                    derivation_detail.push(json!({
                        "common_control_id": mapping.common_control_id,
                        "mapping_type": mapping.mapping_type.as_str(),
                        "common_control_status": cc_status.as_str(),
                        "delta_status": delta_status.as_ref().map(EvaluationStatus::as_str),
                        "confidence": mapping.confidence,
                    }));
                    evaluations.push(MappingEvaluation {
                        common_control_id: mapping.common_control_id.clone(),
                        mapping_type: mapping.mapping_type,
                        common_control_status: cc_status,
                        delta_status,
                    });
                }
                let derived = derive_row_status(direct_status.clone(), &evaluations);
                res.details
                    .insert("direct_status".to_string(), json!(direct_status.as_str()));
                res.details.insert(
                    "derived_from_common_controls".to_string(),
                    json!(derivation_detail),
                );
                if derived.derived {
                    derived_findings += 1;
                    res.reason = format!(
                        "Derived from common control(s): {}. Direct evaluation: {}",
                        derived.reasons.join("; "),
                        res.reason
                    );
                }
                res.status = derived.status;
                if res.status == EvaluationStatus::Pass {
                    res.evidence_expires_at = if derived.derived {
                        derived_expiry.or(direct_expires_at)
                    } else {
                        direct_expires_at.or(derived_expiry)
                    };
                } else {
                    res.evidence_expires_at = None;
                }
            }
            match res.status {
                EvaluationStatus::Pass => pass_count += 1,
                EvaluationStatus::Fail => fail_count += 1,
                EvaluationStatus::Partial => partial_count += 1,
                EvaluationStatus::Unknown => unknown_count += 1,
            }
            total_findings += 1;
            pending_writes.push((control.clone(), res));
        }
        if control.rule.engine != RuleEngine::Manual && !control.requires.is_empty() {
            evaluated_control_specs.push((
                control.framework.clone(),
                control.control_id.clone(),
                control.requires.clone(),
                active_resources_for_control,
            ));
        }
    }

    let cc_specs: Vec<(String, Vec<String>, HashSet<String>)> = controls_to_evaluate
        .iter()
        .filter(|cc| cc.test.engine != RuleEngine::Manual && !cc.evidence_types.is_empty())
        .map(|cc| {
            let active_res: HashSet<String> = common_control_findings
                .iter()
                .filter(|f| f.common_control_id == cc.id)
                .map(|f| f.resource_id.clone())
                .collect();
            (cc.id.clone(), cc.evidence_types.clone(), active_res)
        })
        .collect();

    let conn = db.lock();
    conn.execute_batch("BEGIN IMMEDIATE")
        .map_err(|e| e.to_string())?;
    let result = (|| -> Result<Vec<(ControlDefinition, FindingRow)>, String> {
        for finding in &common_control_findings {
            upsert_common_control_finding(&conn, scope, finding)?;
        }
        let mut recorded = Vec::new();
        for (control, res) in pending_writes {
            let finding = upsert_finding_and_history(&conn, scope, &control, &res, actor)?;
            recorded.push((control, finding));
        }
        // Soft-mark findings whose resource disappeared from the latest
        // Complete collection (issue #216). Preserves finding_history and
        // all user triage fields; idempotent via `stale_at IS NULL`.
        let stale_ts = now.to_rfc3339();
        reconcile_stale_findings(
            &conn,
            scope,
            &org_resource_id,
            &evaluated_control_specs,
            &cc_specs,
            actor,
            &stale_ts,
        )?;
        record_posture_snapshot_filtered(&conn, scope, now, assigned_frameworks.as_deref())?;
        Ok(recorded)
    })();
    let recorded = match result {
        Ok(rows) => {
            conn.execute_batch("COMMIT").map_err(|e| e.to_string())?;
            rows
        }
        Err(err) => {
            let _ = conn.execute_batch("ROLLBACK");
            return Err(err);
        }
    };
    drop(conn);
    for (control, finding) in recorded {
        extensions.on_finding_recorded(&control, &finding);
    }

    let conn = db.lock();
    append_audit_event(
        &conn,
        &scope.org_id,
        Some(&scope.entity_id),
        actor,
        "findings.evaluate",
        scope.entity_id.as_str(),
        json!({
            "evaluated_controls": evaluated_controls,
            "common_controls_evaluated": common_controls_evaluated,
            "derived_findings": derived_findings,
            "pass": pass_count,
            "fail": fail_count,
            "partial": partial_count,
            "unknown": unknown_count,
        }),
    )?;

    Ok(EvaluationSummary {
        evaluated_controls,
        common_controls_evaluated,
        derived_findings,
        pass_count,
        fail_count,
        partial_count,
        unknown_count,
        total_findings,
    })
}
