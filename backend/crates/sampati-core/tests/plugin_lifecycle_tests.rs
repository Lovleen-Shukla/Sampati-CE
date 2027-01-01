// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Issue #147: plugin and marketplace lifecycle safety. Atomic install /
// update, disabled state preserved, downgrades blocked, permission and
// configuration changes acknowledged, SDK compatibility, integrity
// re-verification on sync, connector credential testing helpers and
// connector evidence validation.

use std::collections::HashMap;
use std::path::Path;

use chrono::{Duration, Utc};
use sampati_core::contracts::{
    CheckResult, CollectContext, CollectionStatus, EvidenceBatch, EvidenceRecord,
    HealthCheckResult, MapValue,
};
use sampati_core::core::extensions::NoopExtensionHooks;
use sampati_core::core::pipeline::{collect_for_instance, test_connector_credentials};
use sampati_core::core::plugin_installer::{
    install_plugin_archive, install_yaml_compliance_pack, set_plugin_enabled,
    sync_installed_plugins_table, uninstall_plugin,
};
use sampati_core::core::plugin_loader::{
    BoxFuture, LoadedCompliancePlugin, LoadedPlatformPlugin, PluginExecutor, discover_plugins,
};
use sampati_core::db::{Database, TenantScope, now_iso};

fn pack_manifest(version: &str, extra_evidence: bool, sdk: &str) -> String {
    format!(
        r#"schema_version: "1.0.0"
id: "test.lifecycle"
name: "Lifecycle Test Pack"
version: "{version}"
plugin_type: "compliance"
sdk_version: "{sdk}"
runtime: "yaml"
entrypoint: "controls"
description: "Lifecycle safety test pack."
framework: "LIFECYCLE"
framework_version: "1.0.0"
provides_evidence_types:
  - "lifecycle.records"{}
permissions: []
config_schema: []
"#,
        if extra_evidence {
            "\n  - \"lifecycle.extra\""
        } else {
            ""
        }
    )
}

const PACK_CONTROLS: &str = r#"controls:
  - schema_version: "1.0.0"
    control_id: "LC-001"
    framework: "LIFECYCLE"
    framework_version: "1.0.0"
    title: "Records exist"
    description: "Records evidence is collected."
    category: "test"
    severity: "high"
    requires: ["lifecycle.records"]
    max_evidence_age_hours: 168
    rule:
      engine: "manual"
    manual_evidence:
      accepted_types: ["policy_doc"]
      guidance: "Upload records."
      review_interval_days: 365
    remediation: "Collect records."
"#;

fn seed_org(conn: &rusqlite::Connection) {
    let now = now_iso();
    conn.execute(
        "INSERT INTO organizations (id, name, slug, plan, edition, created_at, updated_at) VALUES ('org-1', 'Org', 'org', 'community', 'ce', ?1, ?1)",
        [&now],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO entities (id, org_id, name, slug, industry, country, created_at, updated_at) VALUES ('ent-1', 'org-1', 'Entity', 'entity', 'Tech', 'IN', ?1, ?1)",
        [&now],
    )
    .unwrap();
}

#[test]
fn update_is_atomic_preserves_disabled_and_blocks_downgrade() {
    let temp = tempfile::tempdir().unwrap();
    let plugins_dir = temp.path().join("plugins");
    std::fs::create_dir_all(&plugins_dir).unwrap();
    let db = Database::open_in_memory().unwrap();
    let conn = db.lock();
    seed_org(&conn);

    let (registry, record) = install_yaml_compliance_pack(
        &plugins_dir,
        &conn,
        &pack_manifest("1.0.0", false, ">=0.1.0,<0.2.0"),
        PACK_CONTROLS,
        &[],
        "admin@example.com",
        Some("org-1"),
        Some("ent-1"),
        false,
        false,
    )
    .unwrap();
    assert!(record.enabled);
    assert_eq!(record.integrity_status, "verified");
    assert!(record.provenance.tree_sha256.is_some());
    assert!(record.provenance.manifest_sha256.is_some());

    // Disable, then update: the plugin must stay disabled.
    let (_, paused) = set_plugin_enabled(
        &plugins_dir,
        &conn,
        &registry,
        "test.lifecycle",
        false,
        "admin@example.com",
        "org-1",
        "ent-1",
    )
    .unwrap();
    assert_eq!(paused, 0);

    let (registry, record) = install_yaml_compliance_pack(
        &plugins_dir,
        &conn,
        &pack_manifest("1.1.0", false, ">=0.1.0,<0.2.0"),
        PACK_CONTROLS,
        &[],
        "admin@example.com",
        Some("org-1"),
        Some("ent-1"),
        false,
        false,
    )
    .unwrap();
    assert_eq!(record.version, "1.1.0");
    assert!(!record.enabled, "disabled plugin silently re-enabled");

    // Downgrade is blocked and the installed version is untouched.
    let err = install_yaml_compliance_pack(
        &plugins_dir,
        &conn,
        &pack_manifest("1.0.0", false, ">=0.1.0,<0.2.0"),
        PACK_CONTROLS,
        &[],
        "admin@example.com",
        Some("org-1"),
        Some("ent-1"),
        true,
        false,
    )
    .unwrap_err();
    assert!(err.contains("downgrade"), "{err}");
    let records = sync_installed_plugins_table(&plugins_dir, &conn, &registry).unwrap();
    assert_eq!(records[0].version, "1.1.0");
    assert!(!records[0].enabled);

    // A change to the declared evidence surface needs acknowledgement.
    let err = install_yaml_compliance_pack(
        &plugins_dir,
        &conn,
        &pack_manifest("1.2.0", true, ">=0.1.0,<0.2.0"),
        PACK_CONTROLS,
        &[],
        "admin@example.com",
        Some("org-1"),
        Some("ent-1"),
        false,
        false,
    )
    .unwrap_err();
    assert!(err.starts_with("UPDATE_CHANGES_REQUIRE_ACK:"), "{err}");
    assert!(err.contains("lifecycle.extra"), "{err}");
    // The failed acknowledgement left the previous version in place.
    let records = sync_installed_plugins_table(&plugins_dir, &conn, &registry).unwrap();
    assert_eq!(records[0].version, "1.1.0");

    let (registry, record) = install_yaml_compliance_pack(
        &plugins_dir,
        &conn,
        &pack_manifest("1.2.0", true, ">=0.1.0,<0.2.0"),
        PACK_CONTROLS,
        &[],
        "admin@example.com",
        Some("org-1"),
        Some("ent-1"),
        true,
        false,
    )
    .unwrap();
    assert_eq!(record.version, "1.2.0");
    assert!(!record.enabled);
    assert!(
        record
            .update_changes
            .as_ref()
            .is_some_and(|c| c.evidence_types_added == vec!["lifecycle.extra".to_string()])
    );

    // Incompatible SDK is refused before anything moves.
    let err = install_yaml_compliance_pack(
        &plugins_dir,
        &conn,
        &pack_manifest("1.3.0", true, ">=9.0.0"),
        PACK_CONTROLS,
        &[],
        "admin@example.com",
        Some("org-1"),
        Some("ent-1"),
        true,
        false,
    )
    .unwrap_err();
    assert!(err.contains("sdk_version"), "{err}");
    let records = sync_installed_plugins_table(&plugins_dir, &conn, &registry).unwrap();
    assert_eq!(records[0].version, "1.2.0");
    assert_eq!(records[0].integrity_status, "verified");

    // Tampering with any plugin file is caught on sync and disables it.
    // (Editing the title keeps the pack loadable; emptying the controls
    // is now a pack-validation load error instead, covered by the pack
    // validation tests.)
    let plugin_dir = plugins_dir.join("test.lifecycle");
    std::fs::write(
        plugin_dir.join("controls/controls.yaml"),
        PACK_CONTROLS.replace("Records exist", "Tampered title"),
    )
    .unwrap();
    let tampered_registry = discover_plugins(&plugins_dir);
    let records = sync_installed_plugins_table(&plugins_dir, &conn, &tampered_registry).unwrap();
    assert_eq!(records[0].integrity_status, "mismatch");
    assert!(!records[0].enabled);

    // Reinstalling the same version from a trusted source restores it,
    // still disabled because that was the admin's chosen state. The
    // admin confirms overwriting the tampered files explicitly.
    let (registry, record) = install_yaml_compliance_pack(
        &plugins_dir,
        &conn,
        &pack_manifest("1.2.0", true, ">=0.1.0,<0.2.0"),
        PACK_CONTROLS,
        &[],
        "admin@example.com",
        Some("org-1"),
        Some("ent-1"),
        true,
        true,
    )
    .unwrap();
    assert_eq!(record.integrity_status, "verified");
    assert!(!record.enabled);

    // No staging or backup directories are left behind.
    let leftovers: Vec<String> = std::fs::read_dir(&plugins_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|name| name.starts_with('.'))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");

    let outcome = uninstall_plugin(
        &plugins_dir,
        &conn,
        &registry,
        "test.lifecycle",
        "admin@example.com",
        "org-1",
        "ent-1",
    )
    .unwrap();
    assert_eq!(outcome.deleted_instances, 0);
    assert!(!plugin_dir.exists());
}

fn platform_archive(version: &str, permissions: &str) -> Vec<u8> {
    let manifest = format!(
        r#"schema_version: "1.0.0"
id: "test.connector"
name: "Lifecycle Connector"
version: "{version}"
plugin_type: "platform"
sdk_version: ">=0.1.0,<0.2.0"
runtime: "node"
entrypoint: "plugin.mjs"
command: ["node", "plugin.mjs"]
description: "Lifecycle connector."
provides_evidence_types:
  - "connector.records"
permissions:
{permissions}
config_schema:
  - name: "org_slug"
    label: "Workspace Slug"
    type: "string"
    required: true
  - name: "api_token"
    label: "API Token"
    type: "secret"
    required: true
"#
    );
    let mut builder = tar::Builder::new(Vec::new());
    for (path, contents) in [
        ("manifest.yaml", manifest.as_str()),
        ("plugin.mjs", "export {}\n"),
    ] {
        let mut header = tar::Header::new_gnu();
        header.set_size(contents.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, path, contents.as_bytes())
            .unwrap();
    }
    let tar_bytes = builder.into_inner().unwrap();
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut encoder, &tar_bytes).unwrap();
    encoder.finish().unwrap()
}

#[test]
fn archive_update_permission_escalation_needs_acknowledgement() {
    let temp = tempfile::tempdir().unwrap();
    let plugins_dir = temp.path().join("plugins");
    std::fs::create_dir_all(&plugins_dir).unwrap();
    let db = Database::open_in_memory().unwrap();
    let conn = db.lock();
    seed_org(&conn);

    let read_only = "  - scope: \"records:read\"\n    reason: \"list\"\n    read_only: true\n";
    let (_, record) = install_plugin_archive(
        &plugins_dir,
        &conn,
        "connector.tgz",
        &platform_archive("1.0.0", read_only),
        "admin@example.com",
        Some("org-1"),
        Some("ent-1"),
        false,
        false,
    )
    .unwrap();
    assert!(record.provenance.artifact_sha256.is_some());

    let writable = "  - scope: \"records:read\"\n    reason: \"list\"\n    read_only: true\n  - scope: \"billing:read\"\n    reason: \"invoices\"\n    read_only: true\n";
    let err = install_plugin_archive(
        &plugins_dir,
        &conn,
        "connector.tgz",
        &platform_archive("1.1.0", writable),
        "admin@example.com",
        Some("org-1"),
        Some("ent-1"),
        false,
        false,
    )
    .unwrap_err();
    assert!(err.starts_with("UPDATE_CHANGES_REQUIRE_ACK:"), "{err}");
    assert!(err.contains("billing:read"), "{err}");

    let (_, record) = install_plugin_archive(
        &plugins_dir,
        &conn,
        "connector.tgz",
        &platform_archive("1.1.0", writable),
        "admin@example.com",
        Some("org-1"),
        Some("ent-1"),
        true,
        false,
    )
    .unwrap();
    assert_eq!(record.version, "1.1.0");
}

struct FakeExecutor;

fn evidence(
    evidence_type: &str,
    resource_id: &str,
    collected_at: chrono::DateTime<Utc>,
) -> EvidenceRecord {
    EvidenceRecord {
        schema_version: "1.0.0".to_string(),
        evidence_type: evidence_type.to_string(),
        resource_id: resource_id.to_string(),
        resource_name: resource_id.to_string(),
        source_plugin_id: "test.connector".to_string(),
        collection_status: CollectionStatus::Complete,
        collected_at,
        raw: MapValue::new(),
        normalized: MapValue::new(),
        collection_error: None,
        content_hash: None,
    }
}

impl PluginExecutor for FakeExecutor {
    fn health_check<'a>(
        &'a self,
        _plugin: &'a LoadedPlatformPlugin,
        context: &'a CollectContext,
    ) -> BoxFuture<'a, HealthCheckResult> {
        Box::pin(async move {
            let token = context
                .secrets
                .get("api_token")
                .cloned()
                .unwrap_or_default();
            Ok(HealthCheckResult {
                ok: token == "good-token",
                // Deliberately echoes the secret: callers must redact it.
                message: format!("checked with token {token}"),
                details: MapValue::new(),
            })
        })
    }

    fn collect<'a>(
        &'a self,
        _plugin: &'a LoadedPlatformPlugin,
        context: &'a CollectContext,
    ) -> BoxFuture<'a, EvidenceBatch> {
        Box::pin(async move {
            let token = context
                .secrets
                .get("api_token")
                .cloned()
                .unwrap_or_default();
            Ok(EvidenceBatch {
                status: CollectionStatus::Complete,
                records: vec![
                    evidence("connector.records", "r1", Utc::now()),
                    evidence("connector.undeclared", "r2", Utc::now()),
                    evidence("connector.records", "r3", Utc::now() + Duration::days(3)),
                ],
                errors: vec![format!("upstream rejected token {token}")],
            })
        })
    }

    fn evaluate_check<'a>(
        &'a self,
        _plugin: &'a LoadedCompliancePlugin,
        _context: &'a sampati_core::contracts::CheckContext,
    ) -> BoxFuture<'a, Vec<CheckResult>> {
        Box::pin(async { Ok(Vec::new()) })
    }
}

fn write_connector(plugins_dir: &Path) {
    let dir = plugins_dir.join("test.connector");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("manifest.yaml"),
        r#"schema_version: "1.0.0"
id: "test.connector"
name: "Lifecycle Connector"
version: "1.0.0"
plugin_type: "platform"
sdk_version: ">=0.1.0,<0.2.0"
runtime: "node"
entrypoint: "plugin.mjs"
command: ["node", "plugin.mjs"]
description: "Lifecycle connector."
provides_evidence_types:
  - "connector.records"
config_schema:
  - name: "org_slug"
    label: "Workspace Slug"
    type: "string"
    required: true
  - name: "api_token"
    label: "API Token"
    type: "secret"
    required: true
"#,
    )
    .unwrap();
    std::fs::write(dir.join("plugin.mjs"), "export {}\n").unwrap();
}

#[tokio::test]
async fn credentials_tested_and_evidence_validated() {
    let temp = tempfile::tempdir().unwrap();
    let plugins_dir = temp.path().join("plugins");
    std::fs::create_dir_all(&plugins_dir).unwrap();
    write_connector(&plugins_dir);
    let registry = discover_plugins(&plugins_dir);
    assert!(
        registry.load_errors.is_empty(),
        "{:?}",
        registry.load_errors
    );

    // Credential test: bad token fails, and the secret never leaks back.
    let config: serde_json::Map<String, serde_json::Value> =
        serde_json::from_value(serde_json::json!({"org_slug": "acme"})).unwrap();
    let bad = test_connector_credentials(
        &registry,
        &FakeExecutor,
        "test.connector",
        &config,
        &HashMap::from([("api_token".to_string(), "bad-token".to_string())]),
    )
    .await
    .unwrap();
    assert!(!bad.ok);
    assert!(!bad.message.contains("bad-token"), "{}", bad.message);
    let good = test_connector_credentials(
        &registry,
        &FakeExecutor,
        "test.connector",
        &config,
        &HashMap::from([("api_token".to_string(), "good-token".to_string())]),
    )
    .await
    .unwrap();
    assert!(good.ok);
    assert!(!good.message.contains("good-token"), "{}", good.message);

    // Collection: undeclared and future-dated evidence is dropped, the
    // declared record is stored, and errors are secret-redacted.
    let db = Database::open_in_memory().unwrap();
    let scope = TenantScope {
        org_id: "org-1".to_string(),
        entity_id: "ent-1".to_string(),
    };
    let keyring =
        sampati_core::core::crypto::KeyRing::from_entries(&["test-key-material".to_string()])
            .unwrap();
    {
        let conn = db.lock();
        seed_org(&conn);
        sync_installed_plugins_table(&plugins_dir, &conn, &registry).unwrap();
        let (secret_id, _) = sampati_core::core::crypto::store_encrypted_secret(
            &conn,
            &scope,
            &keyring,
            "good-token",
        )
        .unwrap();
        let now = now_iso();
        conn.execute(
            "INSERT INTO plugin_instances (id, org_id, entity_id, plugin_id, plugin_version, display_name, config, secret_refs, schedule_cron, status, enabled, created_at, updated_at)
             VALUES ('inst-1', 'org-1', 'ent-1', 'test.connector', '1.0.0', 'Connector', '{\"org_slug\":\"acme\"}', ?1, NULL, 'healthy', 1, ?2, ?2)",
            rusqlite::params![
                serde_json::json!({"api_token": secret_id}).to_string(),
                &now
            ],
        )
        .unwrap();
    }

    let outcome = collect_for_instance(
        &db,
        &scope,
        &keyring,
        &registry,
        &FakeExecutor,
        &NoopExtensionHooks,
        "inst-1",
        "admin@example.com",
        false,
    )
    .await
    .unwrap();
    assert_eq!(outcome.records_stored, 1);
    assert_eq!(outcome.status, "partial");
    assert!(
        outcome.errors.iter().all(|e| !e.contains("good-token")),
        "{:?}",
        outcome.errors
    );
    assert!(
        outcome
            .errors
            .iter()
            .any(|e| e.contains("connector.undeclared")),
        "{:?}",
        outcome.errors
    );

    let conn = db.lock();
    let stored: i64 = conn
        .query_row("SELECT COUNT(*) FROM evidence", [], |r| r.get(0))
        .unwrap();
    assert_eq!(stored, 1);
    let last_error: String = conn
        .query_row(
            "SELECT last_error FROM plugin_instances WHERE id = 'inst-1'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(!last_error.contains("good-token"), "{last_error}");

    // Tampering after install blocks collection entirely.
    std::fs::write(
        plugins_dir.join("test.connector/plugin.mjs"),
        "export { evil: true }\n",
    )
    .unwrap();
    drop(conn);
    let err = collect_for_instance(
        &db,
        &scope,
        &keyring,
        &registry,
        &FakeExecutor,
        &NoopExtensionHooks,
        "inst-1",
        "admin@example.com",
        false,
    )
    .await
    .unwrap_err();
    assert!(err.contains("hashes recorded at install"), "{err}");
    let conn = db.lock();
    let enabled: i64 = conn
        .query_row(
            "SELECT enabled FROM installed_plugins WHERE plugin_id = 'test.connector'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(enabled, 0);
}
