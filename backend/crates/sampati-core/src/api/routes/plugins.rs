use std::collections::{BTreeMap, HashMap};

use axum::Json;
use axum::extract::{Multipart, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use chrono::DateTime;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::api::AppState;
use crate::api::auth::{authenticate, rate_limit_user, require_min_role};
use crate::api::error::ApiError;
use crate::contracts::{PluginManifest, redact_secrets_value};
use crate::core::audit::append_audit_event;
use crate::core::crypto::{decrypt_instance_secrets, store_encrypted_secret};
use crate::core::marketplace::{
    MarketplaceInstallApproval, MarketplaceTrustConfig, fetch_marketplace_index,
    install_from_marketplace, marketplace_cache_path, sync_revoked_versions,
};

fn marketplace_trust_config(settings: &crate::config::Settings) -> MarketplaceTrustConfig {
    MarketplaceTrustConfig {
        public_keys: settings.marketplace_registry_public_keys.clone(),
        require_signature: settings.marketplace_require_signature,
    }
}
use crate::core::pipeline::{
    collect_for_instance, load_plugin_instance_row, test_connector_credentials,
    test_instance_connection,
};
use crate::core::plugin_installer::{
    install_plugin_archive, install_yaml_compliance_pack, set_plugin_enabled,
    sync_installed_plugins_table, uninstall_plugin,
};
use crate::core::plugin_lifecycle::{is_secret_field, validate_instance_config};
use crate::core::plugin_loader::{discover_plugins, reconcile_compliance_plugins};
use crate::core::plugin_sandbox::sandbox_status;
use crate::core::security::Role;
use crate::db::{PluginInstanceRow, now_iso};
use crate::worker::enqueue_collect_job;

#[derive(Debug, Serialize)]
pub struct PluginInstanceOut {
    pub id: String,
    pub org_id: String,
    pub entity_id: String,
    pub plugin_id: String,
    pub plugin_version: String,
    pub display_name: String,
    pub config: Value,
    pub configured_secret_fields: Vec<String>,
    pub schedule_cron: Option<String>,
    pub status: String,
    pub last_error: Option<String>,
    pub last_health_check_at: Option<DateTime<chrono::Utc>>,
    pub last_collected_at: Option<DateTime<chrono::Utc>>,
    pub enabled: bool,
    pub created_at: DateTime<chrono::Utc>,
    pub updated_at: DateTime<chrono::Utc>,
}

fn instance_row_to_out(row: PluginInstanceRow) -> PluginInstanceOut {
    let mut configured_secret_fields: Vec<String> = row.secret_refs.keys().cloned().collect();
    configured_secret_fields.sort();
    PluginInstanceOut {
        id: row.id,
        org_id: row.org_id,
        entity_id: row.entity_id,
        plugin_id: row.plugin_id,
        plugin_version: row.plugin_version,
        display_name: row.display_name,
        config: redact_secrets_value(&row.config, &[]),
        configured_secret_fields,
        schedule_cron: row.schedule_cron,
        status: row.status,
        last_error: row.last_error,
        last_health_check_at: row.last_health_check_at,
        last_collected_at: row.last_collected_at,
        enabled: row.enabled,
        created_at: row.created_at,
        updated_at: row.updated_at,
    }
}

#[derive(Deserialize)]
pub struct CreatePluginInstanceRequest {
    pub plugin_id: String,
    pub display_name: String,
    #[serde(default)]
    pub config: Map<String, Value>,
    #[serde(default)]
    pub secrets: HashMap<String, String>,
    pub schedule_cron: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpdatePluginInstanceRequest {
    pub display_name: Option<String>,
    pub config: Option<Map<String, Value>>,
    pub schedule_cron: Option<Option<String>>,
    pub enabled: Option<bool>,
}

#[derive(Deserialize)]
pub struct RotateSecretRequest {
    pub field_name: String,
    pub new_value: String,
}

// Secret-bearing request bodies must never appear in debug output.
impl std::fmt::Debug for CreatePluginInstanceRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut secret_fields: Vec<&String> = self.secrets.keys().collect();
        secret_fields.sort();
        f.debug_struct("CreatePluginInstanceRequest")
            .field("plugin_id", &self.plugin_id)
            .field("display_name", &self.display_name)
            .field("config", &self.config)
            .field("secret_fields", &secret_fields)
            .field("schedule_cron", &self.schedule_cron)
            .finish()
    }
}

impl std::fmt::Debug for RotateSecretRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RotateSecretRequest")
            .field("field_name", &self.field_name)
            .field("new_value", &"[redacted]")
            .finish()
    }
}

#[derive(Debug, Deserialize)]
pub struct CollectQuery {
    #[serde(default = "default_collect_mode")]
    pub mode: String,
}

fn default_collect_mode() -> String {
    "auto".to_string()
}

fn load_errors_to_vec(map: &HashMap<String, String>) -> Vec<BTreeMap<String, String>> {
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort();
    keys.into_iter()
        .map(|k| {
            BTreeMap::from([
                ("plugin".to_string(), k.clone()),
                ("error".to_string(), map[k].clone()),
            ])
        })
        .collect()
}

#[derive(Debug, Deserialize)]
pub struct InstallYamlPluginRequest {
    pub manifest_yaml: String,
    pub controls_yaml: String,
    #[serde(default)]
    pub laws: Vec<LawFileInput>,
    /// Set after the admin reviews permission/configuration changes an
    /// update would apply (see UPDATE_CHANGES_REQUIRE_ACK errors).
    #[serde(default)]
    pub acknowledge_changes: bool,
    /// Set only after the local-edits warning, to replace pack files
    /// that were modified on disk since they were installed.
    #[serde(default)]
    pub confirm_overwrite_local_edits: bool,
}

#[derive(Debug, Deserialize)]
pub struct LawFileInput {
    pub filename: String,
    pub content: String,
}

#[derive(Debug, Deserialize)]
pub struct TogglePluginRequest {
    pub enabled: bool,
}

#[derive(Debug, Deserialize)]
pub struct InstallMarketplacePluginRequest {
    pub plugin_id: String,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub allow_unverified: bool,
    #[serde(default)]
    pub acknowledge_changes: bool,
    #[serde(default)]
    pub confirm_overwrite_local_edits: bool,
    /// Archive SHA-256 the user saw and approved; install refuses if the
    /// registry entry changed in between.
    #[serde(default)]
    pub expected_artifact_sha256: Option<String>,
    /// Commit SHA the user saw and approved, pinned the same way.
    #[serde(default)]
    pub expected_commit_sha: Option<String>,
    /// Explicit acknowledgement for installing from a remote registry whose
    /// signature could not be verified.
    #[serde(default)]
    pub allow_unsigned_registry: bool,
}

pub async fn marketplace_index(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let user = authenticate(&state, &headers)?;
    rate_limit_user(&state, &user, "marketplace-fetch", 30, 60)?;
    let cache_path = marketplace_cache_path(&state.settings);
    let res = fetch_marketplace_index(
        state.settings.marketplace_enabled,
        &state.settings.marketplace_index_url,
        &state.settings.env,
        Some(&cache_path),
        &marketplace_trust_config(&state.settings),
    )
    .await;
    // Persist revocations from every successful live registry fetch so
    // installed revoked versions stop collecting. A failed fetch (including
    // an offline cache fallback) keeps the last known revocations in place
    // instead of rewriting them from a stale index (fail closed).
    if res.fetch_error.is_none() && !res.cached {
        let conn = state.db.lock();
        sync_revoked_versions(&conn, &res.plugins).map_err(ApiError::internal)?;
    }
    Ok(Json(serde_json::to_value(&res).map_err(|e| {
        ApiError::internal(format!("Failed serializing marketplace index: {e}"))
    })?))
}

pub async fn marketplace_install(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<InstallMarketplacePluginRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let user = authenticate(&state, &headers)?;
    require_min_role(&user, Role::Admin)?;
    rate_limit_user(&state, &user, "plugin-install", 10, 300)?;
    if req.plugin_id.trim().is_empty() {
        return Err(ApiError::bad_request("plugin_id is required"));
    }

    let approval = MarketplaceInstallApproval {
        expected_artifact_sha256: req.expected_artifact_sha256.clone(),
        expected_commit_sha: req.expected_commit_sha.clone(),
        allow_unsigned_registry: req.allow_unsigned_registry,
    };
    let (new_reg, record) = install_from_marketplace(
        &state.settings.plugins_dir,
        &state.db,
        state.settings.marketplace_enabled,
        &state.settings.marketplace_index_url,
        &state.settings.env,
        req.plugin_id.trim(),
        req.version.as_deref(),
        req.allow_unverified,
        req.acknowledge_changes,
        req.confirm_overwrite_local_edits,
        &approval,
        &marketplace_trust_config(&state.settings),
        &user.email,
        &user.org_id,
        &user.entity_id,
    )
    .await
    .map_err(ApiError::bad_request)?;
    *crate::sync_util::write_recovering(&state.registry) = new_reg;

    Ok((StatusCode::CREATED, Json(json!({ "installed": record }))))
}

pub async fn catalog(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _user = authenticate(&state, &headers)?;
    let reg = crate::sync_util::read_recovering(&state.registry).clone();
    let mut plugins: Vec<PluginManifest> = reg
        .platform_plugins
        .values()
        .map(|p| p.manifest.clone())
        .chain(reg.compliance_plugins.values().map(|p| p.manifest.clone()))
        .collect();
    plugins.sort_by(|a, b| a.id.cmp(&b.id));
    let load_errors = load_errors_to_vec(&reg.load_errors);
    let installed = {
        let conn = state.db.lock();
        sync_installed_plugins_table(&state.settings.plugins_dir, &conn, &reg)
            .map_err(ApiError::internal)?
    };
    Ok(Json(json!({
        "plugins": plugins,
        "load_errors": load_errors,
        "installed": installed,
        "plugin_sandbox": sandbox_status(),
    })))
}

/// Pack-declared scope data for the applicability wizard. Read-only pass-through
/// of each installed compliance pack's `applicability.yaml` `pack_scope` block.
pub async fn applicability_packs(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _user = authenticate(&state, &headers)?;
    let reg = crate::sync_util::read_recovering(&state.registry).clone();
    let packs = crate::core::applicability::list_pack_applicability(&reg);
    Ok(Json(json!({ "packs": packs })))
}

/// Answers the workspace has applied to posture, if any. Until the
/// user explicitly applies them, applicability answers stay in the
/// browser and posture counts every installed framework.
pub async fn applicability_answers(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let conn = state.db.lock();
    let row: Option<(String, String, String, String, String)> = conn
        .query_row(
            "SELECT answers_json, verdicts_json, excluded_frameworks_json, updated_by, updated_at
             FROM applicability_answers WHERE org_id = ?1 AND entity_id = ?2",
            params![&user.org_id, &user.entity_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()
        .map_err(|e| ApiError::internal(format!("Failed reading applicability answers: {e}")))?;
    match row {
        Some((answers, verdicts, excluded, updated_by, updated_at)) => Ok(Json(json!({
            "applied": true,
            "answers": serde_json::from_str::<Value>(&answers).unwrap_or(Value::Null),
            "verdicts": serde_json::from_str::<Value>(&verdicts).unwrap_or_else(|_| json!({})),
            "excluded_frameworks": serde_json::from_str::<Value>(&excluded)
                .unwrap_or_else(|_| json!([])),
            "updated_by": updated_by,
            "updated_at": updated_at,
        }))),
        None => Ok(Json(json!({
            "applied": false,
            "answers": null,
            "verdicts": {},
            "excluded_frameworks": [],
            "updated_by": null,
            "updated_at": null,
        }))),
    }
}

/// Apply applicability answers to the posture denominator: packs the
/// answers judge unlikely to apply stop counting toward overall
/// posture, while staying listed everywhere else. The verdicts are
/// recomputed server-side from each pack's declared scope, so the
/// client cannot exclude a framework by assertion alone.
pub async fn apply_applicability_answers(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<crate::core::applicability::ApplicabilityAnswers>,
) -> Result<Json<Value>, ApiError> {
    let user = authenticate(&state, &headers)?;
    require_min_role(&user, Role::Editor)?;
    let answers = req.validated().map_err(ApiError::bad_request)?;
    if !answers.is_complete() {
        return Err(ApiError::bad_request(
            "Answer every applicability question before applying them to posture",
        ));
    }
    let reg = crate::sync_util::read_recovering(&state.registry).clone();
    let packs = crate::core::applicability::list_pack_applicability(&reg);
    let (verdicts, excluded) = crate::core::applicability::assess_packs(&packs, &answers);
    let now = now_iso();
    let conn = state.db.lock();
    conn.execute(
        "INSERT INTO applicability_answers (org_id, entity_id, answers_json, verdicts_json, excluded_frameworks_json, updated_by, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(org_id, entity_id) DO UPDATE SET
           answers_json = excluded.answers_json,
           verdicts_json = excluded.verdicts_json,
           excluded_frameworks_json = excluded.excluded_frameworks_json,
           updated_by = excluded.updated_by,
           updated_at = excluded.updated_at",
        params![
            &user.org_id,
            &user.entity_id,
            serde_json::to_string(&answers).unwrap_or_else(|_| "{}".to_string()),
            serde_json::to_string(&verdicts).unwrap_or_else(|_| "{}".to_string()),
            serde_json::to_string(&excluded).unwrap_or_else(|_| "[]".to_string()),
            &user.email,
            &now
        ],
    )
    .map_err(|e| ApiError::internal(format!("Failed saving applicability answers: {e}")))?;
    // Refresh today's snapshot so the trend denominator matches at once.
    let _ = crate::core::posture::record_posture_snapshot(&conn, &user.scope(), chrono::Utc::now());
    append_audit_event(
        &conn,
        &user.org_id,
        Some(&user.entity_id),
        &user.email,
        "applicability.apply",
        "posture",
        json!({ "excluded_frameworks": excluded }),
    )
    .map_err(ApiError::internal)?;
    Ok(Json(json!({
        "applied": true,
        "answers": answers,
        "verdicts": verdicts,
        "excluded_frameworks": excluded,
        "updated_by": user.email,
        "updated_at": now,
    })))
}

/// Stop applying applicability answers: every installed framework
/// counts toward posture again.
pub async fn clear_applicability_answers(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let user = authenticate(&state, &headers)?;
    require_min_role(&user, Role::Editor)?;
    let conn = state.db.lock();
    conn.execute(
        "DELETE FROM applicability_answers WHERE org_id = ?1 AND entity_id = ?2",
        params![&user.org_id, &user.entity_id],
    )
    .map_err(|e| ApiError::internal(format!("Failed clearing applicability answers: {e}")))?;
    let _ = crate::core::posture::record_posture_snapshot(&conn, &user.scope(), chrono::Utc::now());
    append_audit_event(
        &conn,
        &user.org_id,
        Some(&user.entity_id),
        &user.email,
        "applicability.clear",
        "posture",
        json!({}),
    )
    .map_err(ApiError::internal)?;
    Ok(Json(json!({
        "applied": false,
        "answers": null,
        "verdicts": {},
        "excluded_frameworks": [],
        "updated_by": null,
        "updated_at": null,
    })))
}

pub async fn list_installed(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _user = authenticate(&state, &headers)?;
    let reg = crate::sync_util::read_recovering(&state.registry).clone();
    let conn = state.db.lock();
    let installed = sync_installed_plugins_table(&state.settings.plugins_dir, &conn, &reg)
        .map_err(ApiError::internal)?;
    Ok(Json(json!(installed)))
}

pub async fn install_archive(
    State(state): State<AppState>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let user = authenticate(&state, &headers)?;
    require_min_role(&user, Role::Admin)?;
    rate_limit_user(&state, &user, "plugin-install", 10, 300)?;

    let mut filename = String::new();
    let mut archive_bytes: Option<Vec<u8>> = None;
    let mut acknowledge_changes = false;
    let mut confirm_overwrite_local_edits = false;

    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| ApiError::new(e.status(), format!("Invalid multipart payload: {e}")))?
    {
        if field.name() == Some("file") {
            filename = field.file_name().unwrap_or("plugin.tgz").to_string();
            let data = field.bytes().await.map_err(|e| {
                ApiError::new(e.status(), format!("Failed reading plugin archive: {e}"))
            })?;
            archive_bytes = Some(data.to_vec());
        } else if field.name() == Some("acknowledge_changes") {
            let text = field.text().await.unwrap_or_default();
            acknowledge_changes = matches!(text.trim(), "true" | "1" | "yes");
        } else if field.name() == Some("confirm_overwrite_local_edits") {
            let text = field.text().await.unwrap_or_default();
            confirm_overwrite_local_edits = matches!(text.trim(), "true" | "1" | "yes");
        }
    }

    let bytes = archive_bytes
        .ok_or_else(|| ApiError::bad_request("Missing uploaded archive field 'file'"))?;

    let (new_reg, record) = {
        let conn = state.db.lock();
        install_plugin_archive(
            &state.settings.plugins_dir,
            &conn,
            &filename,
            &bytes,
            &user.email,
            Some(&user.org_id),
            Some(&user.entity_id),
            acknowledge_changes,
            confirm_overwrite_local_edits,
        )
        .map_err(ApiError::bad_request)?
    };
    *crate::sync_util::write_recovering(&state.registry) = new_reg;

    Ok((StatusCode::CREATED, Json(json!({ "installed": record }))))
}

pub async fn install_yaml(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<InstallYamlPluginRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let user = authenticate(&state, &headers)?;
    require_min_role(&user, Role::Admin)?;
    rate_limit_user(&state, &user, "plugin-install", 10, 300)?;

    let laws: Vec<(String, String)> = req
        .laws
        .into_iter()
        .map(|l| (l.filename, l.content))
        .collect();

    let (new_reg, record) = {
        let conn = state.db.lock();
        install_yaml_compliance_pack(
            &state.settings.plugins_dir,
            &conn,
            &req.manifest_yaml,
            &req.controls_yaml,
            &laws,
            &user.email,
            Some(&user.org_id),
            Some(&user.entity_id),
            req.acknowledge_changes,
            req.confirm_overwrite_local_edits,
        )
        .map_err(ApiError::bad_request)?
    };
    *crate::sync_util::write_recovering(&state.registry) = new_reg;

    Ok((StatusCode::CREATED, Json(json!({ "installed": record }))))
}

pub async fn toggle_installed_plugin(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(plugin_id): Path<String>,
    Json(req): Json<TogglePluginRequest>,
) -> Result<Json<Value>, ApiError> {
    let user = authenticate(&state, &headers)?;
    require_min_role(&user, Role::Admin)?;
    rate_limit_user(&state, &user, "plugin-action", 60, 60)?;
    let reg = crate::sync_util::read_recovering(&state.registry).clone();

    let (summary, paused_instances) = {
        let conn = state.db.lock();
        set_plugin_enabled(
            &state.settings.plugins_dir,
            &conn,
            &reg,
            &plugin_id,
            req.enabled,
            &user.email,
            &user.org_id,
            &user.entity_id,
        )
        .map_err(ApiError::bad_request)?
    };

    Ok(Json(json!({
        "plugin_id": plugin_id,
        "enabled": req.enabled,
        "synced_controls": summary.synced_controls,
        "pruned_controls": summary.pruned_controls,
        "pruned_findings": summary.pruned_findings,
        "paused_instances": paused_instances,
    })))
}

pub async fn uninstall_installed_plugin(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(plugin_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let user = authenticate(&state, &headers)?;
    require_min_role(&user, Role::Admin)?;
    rate_limit_user(&state, &user, "plugin-action", 60, 60)?;
    let current_reg = crate::sync_util::read_recovering(&state.registry).clone();

    let outcome = {
        let conn = state.db.lock();
        uninstall_plugin(
            &state.settings.plugins_dir,
            &conn,
            &current_reg,
            &plugin_id,
            &user.email,
            &user.org_id,
            &user.entity_id,
        )
        .map_err(ApiError::bad_request)?
    };
    *crate::sync_util::write_recovering(&state.registry) = outcome.registry;

    Ok(Json(json!({
        "uninstalled": plugin_id,
        "pruned_controls": outcome.summary.pruned_controls,
        "pruned_findings": outcome.summary.pruned_findings,
        "pruned_chunks": outcome.summary.pruned_chunks,
        "deleted_instances": outcome.deleted_instances,
        "deleted_secrets": outcome.deleted_secrets,
    })))
}

pub async fn sync(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let user = authenticate(&state, &headers)?;
    require_min_role(&user, Role::Admin)?;
    rate_limit_user(&state, &user, "plugin-sync", 10, 60)?;

    // Pack discovery + reconcile is long blocking work: run it on a
    // blocking thread, off the async request path. It holds one
    // pooled connection, so dashboard reads proceed on the others
    // while it runs (issue #130).
    let plugins_dir = state.settings.plugins_dir.clone();
    let db = state.db.clone();
    let org_id = user.org_id.clone();
    let entity_id = user.entity_id.clone();
    let actor = user.email.clone();
    let (new_registry, summary, integrity_mismatches) = tokio::task::spawn_blocking(move || {
        let new_registry = discover_plugins(&plugins_dir);
        let conn = db.lock();
        let records = sync_installed_plugins_table(&plugins_dir, &conn, &new_registry)?;
        let integrity_mismatches: Vec<String> = records
            .iter()
            .filter(|r| r.integrity_status == "mismatch")
            .map(|r| r.plugin_id.clone())
            .collect();
        let s = reconcile_compliance_plugins(&conn, &new_registry)?;
        append_audit_event(
            &conn,
            &org_id,
            Some(&entity_id),
            &actor,
            "plugins.sync",
            "registry",
            json!({
                "synced_controls": s.synced_controls,
                "pruned_controls": s.pruned_controls,
                "pruned_findings": s.pruned_findings,
                "pruned_chunks": s.pruned_chunks,
            }),
        )?;
        Ok::<_, String>((new_registry, s, integrity_mismatches))
    })
    .await
    .map_err(|e| ApiError::internal(format!("Plugin sync task failed: {e}")))?
    .map_err(ApiError::internal)?;

    let mut platform_ids: Vec<String> = new_registry.platform_plugins.keys().cloned().collect();
    platform_ids.sort();
    let mut compliance_ids: Vec<String> = new_registry.compliance_plugins.keys().cloned().collect();
    compliance_ids.sort();
    let load_errors = load_errors_to_vec(&summary.load_errors);

    *crate::sync_util::write_recovering(&state.registry) = new_registry;

    Ok(Json(json!({
        "synced_controls": summary.synced_controls,
        "pruned_controls": summary.pruned_controls,
        "pruned_findings": summary.pruned_findings,
        "pruned_chunks": summary.pruned_chunks,
        "platform_plugins": platform_ids,
        "compliance_plugins": compliance_ids,
        "load_errors": load_errors,
        "integrity_mismatches": integrity_mismatches,
    })))
}

pub async fn list_instances(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<PluginInstanceOut>>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let scope = user.scope();
    let conn = state.db.lock();
    let mut stmt = conn
        .prepare(
            "SELECT id FROM plugin_instances WHERE org_id = ?1 AND entity_id = ?2 ORDER BY created_at DESC",
        )
        .map_err(|e| ApiError::internal(format!("Failed preparing instances query: {e}")))?;
    let ids: Vec<String> = stmt
        .query_map(params![&scope.org_id, &scope.entity_id], |r| r.get(0))
        .map_err(|e| ApiError::internal(format!("Failed mapping instance IDs: {e}")))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| ApiError::internal(format!("Failed collecting instance IDs: {e}")))?;
    drop(stmt);

    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        let row = load_plugin_instance_row(&conn, &scope, &id).map_err(ApiError::internal)?;
        out.push(instance_row_to_out(row));
    }
    Ok(Json(out))
}

const FIXED_SCHEDULE_CRON: &str = "0 */6 * * *";

fn validate_schedule_cron(raw: Option<&str>) -> Result<Option<String>, ApiError> {
    match raw.map(str::trim) {
        None | Some("") => Ok(None),
        Some(v) if v == FIXED_SCHEDULE_CRON => Ok(Some(v.to_string())),
        Some(other) => Err(ApiError::bad_request(format!(
            "Unsupported schedule_cron '{other}'. Only '{FIXED_SCHEDULE_CRON}' (or null to disable automatic collection) is supported in this release."
        ))),
    }
}

pub async fn create_instance(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreatePluginInstanceRequest>,
) -> Result<(StatusCode, Json<PluginInstanceOut>), ApiError> {
    let user = authenticate(&state, &headers)?;
    require_min_role(&user, Role::Admin)?;
    rate_limit_user(&state, &user, "plugin-action", 60, 60)?;
    let scope = user.scope();

    if req.display_name.trim().is_empty() {
        return Err(ApiError::bad_request("display_name is required"));
    }

    let (manifest, registry) = {
        let reg = crate::sync_util::read_recovering(&state.registry);
        let manifest = reg
            .platform_plugins
            .get(&req.plugin_id)
            .map(|p| p.manifest.clone())
            .ok_or_else(|| {
                ApiError::bad_request(format!(
                    "Platform plugin '{}' is not available in catalog",
                    req.plugin_id
                ))
            })?;
        (manifest, reg.clone())
    };

    // Strict validation: unknown fields, secret fields in plain config,
    // undeclared secrets, wrong types and missing required values are
    // rejected instead of silently dropped or stored.
    let secrets: HashMap<String, String> = req
        .secrets
        .iter()
        .filter(|(_, v)| !v.trim().is_empty())
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let sanitized_config = validate_instance_config(&manifest, &req.config, &secrets)
        .map_err(ApiError::bad_request)?;

    {
        let conn = state.db.lock();
        let disabled: Option<i64> = conn
            .query_row(
                "SELECT enabled FROM installed_plugins WHERE plugin_id = ?1",
                params![&manifest.id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| {
                ApiError::internal(format!("Failed checking plugin enabled state: {e}"))
            })?;
        if disabled == Some(0) {
            return Err(ApiError::bad_request(format!(
                "Plugin '{}' is currently disabled in catalog; enable it before creating connections",
                manifest.id
            )));
        }
    }

    // Credentials are tested before anything is saved: a failed test
    // stores no instance and no secret, and "connected" only ever means
    // the health check actually passed.
    let health = test_connector_credentials(
        &registry,
        state.executor.as_ref(),
        &manifest.id,
        &sanitized_config,
        &secrets,
    )
    .await
    .map_err(ApiError::bad_request)?;
    if !health.ok {
        return Err(ApiError::bad_request(format!(
            "Connector credentials test failed; nothing was saved. {}",
            health.message
        )));
    }

    let id = Uuid::new_v4().to_string();
    let now = now_iso();
    let conn = state.db.lock();
    let mut secret_refs = HashMap::new();
    for (k, v) in &secrets {
        let (sid, _) =
            store_encrypted_secret(&conn, &scope, &state.keyring, v).map_err(ApiError::internal)?;
        secret_refs.insert(k.clone(), sid);
    }

    let cfg_json = serde_json::to_string(&Value::Object(sanitized_config))
        .unwrap_or_else(|_| "{}".to_string());
    let refs_json = serde_json::to_string(&secret_refs).unwrap_or_else(|_| "{}".to_string());
    let sched = match req.schedule_cron.as_deref() {
        Some(v) => validate_schedule_cron(Some(v))?,
        None => Some(FIXED_SCHEDULE_CRON.to_string()),
    };

    conn.execute(
        "INSERT INTO plugin_instances (id, org_id, entity_id, plugin_id, plugin_version, display_name, config, secret_refs, schedule_cron, status, last_error, last_health_check_at, last_collected_at, enabled, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'healthy', NULL, ?10, NULL, 1, ?10, ?10)",
        params![
            &id,
            &scope.org_id,
            &scope.entity_id,
            &manifest.id,
            &manifest.version,
            req.display_name.trim(),
            &cfg_json,
            &refs_json,
            &sched,
            &now
        ],
    )
    .map_err(|e| ApiError::internal(format!("Failed creating plugin instance: {e}")))?;

    append_audit_event(
        &conn,
        &scope.org_id,
        Some(&scope.entity_id),
        &user.email,
        "plugin.instance.create",
        &id,
        json!({"plugin_id": manifest.id, "display_name": req.display_name.trim(), "credentials_tested": true}),
    )
    .map_err(ApiError::internal)?;

    let row = load_plugin_instance_row(&conn, &scope, &id).map_err(ApiError::internal)?;
    Ok((StatusCode::CREATED, Json(instance_row_to_out(row))))
}

pub async fn update_instance(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<UpdatePluginInstanceRequest>,
) -> Result<Json<PluginInstanceOut>, ApiError> {
    let user = authenticate(&state, &headers)?;
    require_min_role(&user, Role::Admin)?;
    rate_limit_user(&state, &user, "plugin-action", 60, 60)?;
    let scope = user.scope();

    let existing = {
        let conn = state.db.lock();
        load_plugin_instance_row(&conn, &scope, &id).map_err(ApiError::not_found)?
    };

    let next_name = req
        .display_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&existing.display_name)
        .to_string();
    if req.display_name.is_some() && next_name.is_empty() {
        return Err(ApiError::bad_request("display_name must not be empty"));
    }

    // A configuration change is strictly validated and the credentials
    // are re-tested with the existing secrets before anything is saved.
    let mut tested_at: Option<String> = None;
    let next_config = if let Some(cfg_map) = req.config {
        let (manifest, registry) = {
            let reg = crate::sync_util::read_recovering(&state.registry);
            let manifest = reg
                .platform_plugins
                .get(&existing.plugin_id)
                .map(|p| p.manifest.clone())
                .ok_or_else(|| {
                    ApiError::bad_request(format!(
                        "Platform plugin '{}' is not available in catalog; configuration cannot be validated",
                        existing.plugin_id
                    ))
                })?;
            (manifest, reg.clone())
        };
        let secrets = {
            let conn = state.db.lock();
            decrypt_instance_secrets(&conn, &scope, &existing.secret_refs, &state.keyring)
                .map_err(ApiError::internal)?
        };
        let sanitized = validate_instance_config(&manifest, &cfg_map, &secrets)
            .map_err(ApiError::bad_request)?;
        let existing_config_map = match &existing.config {
            Value::Object(map) => map.clone(),
            _ => Map::new(),
        };
        if sanitized != existing_config_map {
            let health = test_connector_credentials(
                &registry,
                state.executor.as_ref(),
                &existing.plugin_id,
                &sanitized,
                &secrets,
            )
            .await
            .map_err(ApiError::bad_request)?;
            if !health.ok {
                return Err(ApiError::bad_request(format!(
                    "Connector credentials test failed with the new configuration; nothing was saved. {}",
                    health.message
                )));
            }
            tested_at = Some(now_iso());
        }
        serde_json::to_string(&Value::Object(sanitized)).unwrap_or_else(|_| "{}".to_string())
    } else {
        serde_json::to_string(&existing.config).unwrap_or_else(|_| "{}".to_string())
    };

    let next_cron = match req.schedule_cron {
        Some(opt) => validate_schedule_cron(opt.as_deref())?,
        None => existing.schedule_cron.clone(),
    };
    let next_enabled = req.enabled.unwrap_or(existing.enabled);
    let now = now_iso();

    let conn = state.db.lock();
    conn.execute(
        "UPDATE plugin_instances SET display_name = ?1, config = ?2, schedule_cron = ?3, enabled = ?4,
                status = CASE WHEN ?5 IS NOT NULL THEN 'healthy' ELSE status END,
                last_error = CASE WHEN ?5 IS NOT NULL THEN NULL ELSE last_error END,
                last_health_check_at = COALESCE(?5, last_health_check_at),
                updated_at = ?6
         WHERE id = ?7 AND org_id = ?8 AND entity_id = ?9",
        params![
            &next_name,
            &next_config,
            &next_cron,
            if next_enabled { 1i64 } else { 0i64 },
            &tested_at,
            &now,
            &id,
            &scope.org_id,
            &scope.entity_id
        ],
    )
    .map_err(|e| ApiError::internal(format!("Failed updating plugin instance: {e}")))?;

    append_audit_event(
        &conn,
        &scope.org_id,
        Some(&scope.entity_id),
        &user.email,
        "plugin.instance.update",
        &id,
        json!({"enabled": next_enabled, "credentials_tested": tested_at.is_some()}),
    )
    .map_err(ApiError::internal)?;

    let updated = load_plugin_instance_row(&conn, &scope, &id).map_err(ApiError::internal)?;
    Ok(Json(instance_row_to_out(updated)))
}

pub async fn delete_instance(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let user = authenticate(&state, &headers)?;
    require_min_role(&user, Role::Admin)?;
    rate_limit_user(&state, &user, "plugin-action", 60, 60)?;
    let scope = user.scope();

    let conn = state.db.lock();
    let existing = load_plugin_instance_row(&conn, &scope, &id).map_err(ApiError::not_found)?;

    for secret_id in existing.secret_refs.values() {
        let _ = conn.execute(
            "DELETE FROM encrypted_secrets WHERE id = ?1 AND org_id = ?2 AND entity_id = ?3",
            params![secret_id, &scope.org_id, &scope.entity_id],
        );
    }

    conn.execute(
        "DELETE FROM plugin_instances WHERE id = ?1 AND org_id = ?2 AND entity_id = ?3",
        params![&id, &scope.org_id, &scope.entity_id],
    )
    .map_err(|e| ApiError::internal(format!("Failed deleting plugin instance: {e}")))?;

    append_audit_event(
        &conn,
        &scope.org_id,
        Some(&scope.entity_id),
        &user.email,
        "plugin.instance.delete",
        &id,
        json!({"plugin_id": existing.plugin_id}),
    )
    .map_err(ApiError::internal)?;

    Ok(StatusCode::NO_CONTENT)
}

pub async fn rotate_secret(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<RotateSecretRequest>,
) -> Result<Json<PluginInstanceOut>, ApiError> {
    let user = authenticate(&state, &headers)?;
    require_min_role(&user, Role::Admin)?;
    rate_limit_user(&state, &user, "plugin-action", 60, 60)?;
    if req.new_value.trim().is_empty() {
        return Err(ApiError::bad_request("new_value must not be empty"));
    }
    let scope = user.scope();

    let existing = {
        let conn = state.db.lock();
        load_plugin_instance_row(&conn, &scope, &id).map_err(ApiError::not_found)?
    };

    let (manifest, registry) = {
        let reg = crate::sync_util::read_recovering(&state.registry);
        let manifest = reg
            .platform_plugins
            .get(&existing.plugin_id)
            .map(|p| p.manifest.clone())
            .ok_or_else(|| {
                ApiError::bad_request(format!(
                    "Platform plugin '{}' is not available in catalog; secret cannot be validated",
                    existing.plugin_id
                ))
            })?;
        (manifest, reg.clone())
    };
    let field = manifest
        .config_schema
        .iter()
        .find(|f| f.name == req.field_name)
        .ok_or_else(|| {
            ApiError::bad_request(format!(
                "Unknown secret field '{}' for plugin '{}'",
                req.field_name, existing.plugin_id
            ))
        })?;
    if !is_secret_field(field) {
        return Err(ApiError::bad_request(format!(
            "Field '{}' is not declared as a secret in plugin '{}'",
            req.field_name, existing.plugin_id
        )));
    }

    // The new secret is tested before it replaces the old one: a bad
    // rotation keeps the working credential.
    let mut secrets = {
        let conn = state.db.lock();
        decrypt_instance_secrets(&conn, &scope, &existing.secret_refs, &state.keyring)
            .map_err(ApiError::internal)?
    };
    secrets.insert(req.field_name.clone(), req.new_value.clone());
    let config_map = match &existing.config {
        Value::Object(map) => map.clone(),
        _ => Map::new(),
    };
    let sanitized = validate_instance_config(&manifest, &config_map, &secrets)
        .map_err(ApiError::bad_request)?;
    let health = test_connector_credentials(
        &registry,
        state.executor.as_ref(),
        &existing.plugin_id,
        &sanitized,
        &secrets,
    )
    .await
    .map_err(ApiError::bad_request)?;
    if !health.ok {
        return Err(ApiError::bad_request(format!(
            "Connector credentials test failed with the new secret; the previous secret was kept. {}",
            health.message
        )));
    }

    let conn = state.db.lock();
    let mut existing = load_plugin_instance_row(&conn, &scope, &id).map_err(ApiError::not_found)?;
    let (new_sid, _) = store_encrypted_secret(&conn, &scope, &state.keyring, &req.new_value)
        .map_err(ApiError::internal)?;
    if let Some(old_sid) = existing.secret_refs.insert(req.field_name.clone(), new_sid) {
        let _ = conn.execute(
            "DELETE FROM encrypted_secrets WHERE id = ?1 AND org_id = ?2 AND entity_id = ?3",
            params![old_sid, &scope.org_id, &scope.entity_id],
        );
    }
    let refs_json =
        serde_json::to_string(&existing.secret_refs).unwrap_or_else(|_| "{}".to_string());
    let now = now_iso();

    conn.execute(
        "UPDATE plugin_instances SET secret_refs = ?1, status = 'healthy', last_error = NULL,
                last_health_check_at = ?2, updated_at = ?2
         WHERE id = ?3 AND org_id = ?4 AND entity_id = ?5",
        params![&refs_json, &now, &id, &scope.org_id, &scope.entity_id],
    )
    .map_err(|e| ApiError::internal(format!("Failed updating secret refs: {e}")))?;

    append_audit_event(
        &conn,
        &scope.org_id,
        Some(&scope.entity_id),
        &user.email,
        "plugin.instance.rotate_secret",
        &id,
        json!({"field_name": req.field_name, "credentials_tested": true}),
    )
    .map_err(ApiError::internal)?;

    let updated = load_plugin_instance_row(&conn, &scope, &id).map_err(ApiError::internal)?;
    Ok(Json(instance_row_to_out(updated)))
}

pub async fn test_instance(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let user = authenticate(&state, &headers)?;
    require_min_role(&user, Role::Editor)?;
    rate_limit_user(&state, &user, "plugin-test", 20, 60)?;
    let scope = user.scope();
    let reg = crate::sync_util::read_recovering(&state.registry).clone();

    let res = test_instance_connection(
        &state.db,
        &scope,
        &state.keyring,
        &reg,
        state.executor.as_ref(),
        &id,
        &user.email,
    )
    .await
    .map_err(ApiError::bad_request)?;

    Ok(Json(json!({
        "ok": res.ok,
        "message": res.message,
        "details": res.details,
    })))
}

pub async fn collect_instance(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<CollectQuery>,
) -> Result<Json<Value>, ApiError> {
    let user = authenticate(&state, &headers)?;
    require_min_role(&user, Role::Editor)?;
    rate_limit_user(&state, &user, "plugin-collect", 20, 60)?;
    let scope = user.scope();

    {
        let conn = state.db.lock();
        load_plugin_instance_row(&conn, &scope, &id).map_err(ApiError::not_found)?;
    }

    let mode = q.mode.trim().to_ascii_lowercase();
    if mode == "queue" {
        let key = format!("manual:{id}:{}", Uuid::new_v4());
        let job_run_id = {
            let conn = state.db.lock();
            let (job, _) =
                enqueue_collect_job(&conn, &scope, &id, &key).map_err(ApiError::internal)?;
            job.id
        };
        state.worker_notify.notify_one();
        return Ok(Json(json!({
            "job_run_id": job_run_id,
            "status": "queued",
            "mode": "queue",
            "summary": {},
        })));
    }

    let job_run_id = Uuid::new_v4().to_string();
    let started = now_iso();
    {
        let conn = state.db.lock();
        conn.execute(
            "INSERT INTO job_runs (id, org_id, entity_id, job_type, target_id, idempotency_key, status, attempts, result_summary, error_message, started_at, finished_at, created_at, updated_at, next_attempt_at, heartbeat_at)
             VALUES (?1, ?2, ?3, 'collect_instance', ?4, ?5, 'running', 1, '{}', NULL, ?6, NULL, ?6, ?6, NULL, ?6)",
            params![&job_run_id, &scope.org_id, &scope.entity_id, &id, format!("sync:{job_run_id}"), &started],
        )
        .map_err(|e| ApiError::internal(format!("Failed recording sync job: {e}")))?;
    }

    // Heartbeat while the synchronous collection runs, so worker
    // recovery can tell it apart from a crashed job (#145).
    let heartbeat_db = state.db.clone();
    let heartbeat_job = job_run_id.clone();
    let heartbeat = tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(30));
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
    let reg = crate::sync_util::read_recovering(&state.registry).clone();
    let res = collect_for_instance(
        &state.db,
        &scope,
        &state.keyring,
        &reg,
        state.executor.as_ref(),
        state.extensions.as_ref(),
        &id,
        &user.email,
        true,
    )
    .await;
    heartbeat.abort();

    let finished = now_iso();
    let conn = state.db.lock();
    match res {
        Ok(outcome) => {
            let summary_val = serde_json::to_value(&outcome).unwrap_or_else(|_| json!({}));
            let summary_str =
                serde_json::to_string(&summary_val).unwrap_or_else(|_| "{}".to_string());
            // An error-status collection is a failed job, not a green
            // one (#145); the response still carries the full summary.
            let job_status = if outcome.status == "error" {
                "failed"
            } else {
                "succeeded"
            };
            let error_message = if outcome.status == "error" {
                Some(if outcome.errors.is_empty() {
                    "Collection returned an error status".to_string()
                } else {
                    outcome.errors.join("; ")
                })
            } else {
                None
            };
            let _ = conn.execute(
                "UPDATE job_runs SET status = ?1, result_summary = ?2, error_message = ?3, finished_at = ?4, updated_at = ?4, heartbeat_at = NULL WHERE id = ?5",
                params![job_status, &summary_str, &error_message, &finished, &job_run_id],
            );
            Ok(Json(json!({
                "job_run_id": job_run_id,
                "status": job_status,
                "mode": if mode == "auto" { "sync" } else { mode.as_str() },
                "summary": summary_val,
            })))
        }
        Err(err) => {
            let _ = conn.execute(
                "UPDATE job_runs SET status = 'failed', error_message = ?1, finished_at = ?2, updated_at = ?2, heartbeat_at = NULL WHERE id = ?3",
                params![&err, &finished, &job_run_id],
            );
            Err(ApiError::bad_request(err))
        }
    }
}
