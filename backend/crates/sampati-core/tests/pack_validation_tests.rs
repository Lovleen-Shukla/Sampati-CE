//! Issue #148 (code side): framework packs are validated fully before
//! install, duplicate framework/version/control identifiers are
//! rejected instead of silently overwriting, provenance and enabled
//! state stay current across updates, local pack edits are never
//! destroyed without warning, and tampering with a pack on disk is
//! surfaced. The named expert review of the DPDP and CERT-In packs is
//! not something code can do; the last test pins the honest record of
//! that gap in both pack READMEs.

use std::path::{Path, PathBuf};

use sampati_core::core::plugin_installer::{
    install_yaml_compliance_pack, sync_installed_plugins_table,
};
use sampati_core::core::plugin_loader::discover_plugins;
use sampati_core::db::Database;

fn manifest(id: &str, framework: &str, framework_version: &str, version: &str) -> String {
    format!(
        r#"schema_version: "1.0.0"
id: "{id}"
name: "{framework} Pack"
version: "{version}"
plugin_type: "compliance"
sdk_version: ">=0.1.0,<0.2.0"
runtime: "yaml"
entrypoint: "controls"
description: "Pack used to exercise install validation."
framework: "{framework}"
framework_version: "{framework_version}"
requires_evidence_types:
  - "unit.policy"
"#
    )
}

fn controls(framework: &str, framework_version: &str, ids: &[&str]) -> String {
    let mut out = String::from("controls:\n");
    for id in ids {
        out.push_str(&format!(
            r#"- schema_version: "1.0.0"
  control_id: "{id}"
  framework: "{framework}"
  framework_version: "{framework_version}"
  title: "Control {id} title"
  description: "Manual control."
  category: "governance"
  severity: "medium"
  requires: ["unit.policy"]
  max_evidence_age_hours: 720
  rule:
    engine: "manual"
  manual_evidence:
    guidance: "Upload the policy."
    accepted_types: ["pdf"]
    review_interval_days: 180
  citations:
    - source: "Unit Standard"
      clause: "1.1"
  remediation: "Write and upload the policy."
"#
        ));
    }
    out
}

fn install(
    plugins_dir: &Path,
    db: &Database,
    manifest_yaml: &str,
    controls_yaml: &str,
    confirm: bool,
) -> Result<sampati_core::core::plugin_installer::InstalledPluginRecord, String> {
    let conn = db.lock();
    install_yaml_compliance_pack(
        plugins_dir,
        &conn,
        manifest_yaml,
        controls_yaml,
        &[],
        "admin@example.in",
        None,
        None,
        false,
        confirm,
    )
    .map(|(_, record)| record)
}

fn installed_count(db: &Database) -> i64 {
    let conn = db.lock();
    conn.query_row("SELECT COUNT(*) FROM installed_plugins", [], |r| r.get(0))
        .unwrap()
}

fn write_pack_dir(
    plugins_dir: &Path,
    dir: &str,
    manifest_yaml: &str,
    controls_yaml: &str,
) -> PathBuf {
    let pack = plugins_dir.join(dir);
    std::fs::create_dir_all(pack.join("controls")).unwrap();
    std::fs::write(pack.join("manifest.yaml"), manifest_yaml).unwrap();
    std::fs::write(pack.join("controls").join("controls.yaml"), controls_yaml).unwrap();
    pack
}

#[test]
fn malformed_packs_are_rejected_before_install() {
    let temp = tempfile::tempdir().unwrap();
    let plugins_dir = temp.path().join("plugins");
    let db = Database::open_in_memory().unwrap();

    let cases: Vec<(String, String, &str)> = vec![
        (
            manifest("unit.empty", "UNIT", "1", "0.1.0"),
            "controls: []\n".to_string(),
            "no controls",
        ),
        (
            manifest("unit.mismatch", "UNIT", "1", "0.1.0"),
            controls("UNIT", "2", &["UNIT-01"]),
            "framework_version",
        ),
        (
            manifest("unit.dup", "UNIT", "1", "0.1.0"),
            controls("UNIT", "1", &["UNIT-01", "UNIT-01"]),
            "Duplicate control_id",
        ),
        (
            "id: [not, a, manifest\n".to_string(),
            controls("UNIT", "1", &["UNIT-01"]),
            "validation failed",
        ),
        (
            manifest("unit.noframework", "", "1", "0.1.0"),
            controls("UNIT", "1", &["UNIT-01"]),
            "framework",
        ),
        (
            manifest("unit.badcontrol", "UNIT", "1", "0.1.0"),
            "controls:\n  - control_id: \"UNIT-01\"\n".to_string(),
            "validation failed",
        ),
    ];

    for (manifest_yaml, controls_yaml, needle) in cases {
        let err = install(&plugins_dir, &db, &manifest_yaml, &controls_yaml, false)
            .expect_err("malformed pack must not install");
        assert!(
            err.contains(needle),
            "error should mention {needle:?}, got: {err}"
        );
    }

    assert_eq!(installed_count(&db), 0, "no pack record may be persisted");
    let leftovers: Vec<_> = std::fs::read_dir(&plugins_dir)
        .map(|entries| entries.filter_map(|e| e.ok()).collect())
        .unwrap_or_default();
    assert!(
        leftovers.is_empty(),
        "no pack directory may be left behind: {leftovers:?}"
    );
}

#[test]
fn duplicate_framework_version_and_control_ids_never_overwrite() {
    let temp = tempfile::tempdir().unwrap();
    let plugins_dir = temp.path().join("plugins");
    let db = Database::open_in_memory().unwrap();

    install(
        &plugins_dir,
        &db,
        &manifest("unit.first", "UNIT", "1", "0.1.0"),
        &controls("UNIT", "1", &["UNIT-01"]),
        false,
    )
    .unwrap();

    // Same framework + version from a different pack id.
    let err = install(
        &plugins_dir,
        &db,
        &manifest("unit.second", "UNIT", "1", "0.1.0"),
        &controls("UNIT", "1", &["UNIT-02"]),
        false,
    )
    .expect_err("duplicate framework version must be rejected");
    assert!(err.contains("Duplicate framework pack"), "{err}");
    assert!(err.contains("unit.first"), "{err}");

    // The original control is untouched in the database.
    let conn = db.lock();
    let (plugin_id, title): (String, String) = conn
        .query_row(
            "SELECT plugin_id, title FROM controls WHERE control_id = 'UNIT-01'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(plugin_id, "unit.first");
    assert_eq!(title, "Control UNIT-01 title");
    drop(conn);
    assert_eq!(installed_count(&db), 1);

    // Two colliding packs dropped on disk: the second is a load error,
    // never a silent overwrite during discovery/reconcile.
    let disk = tempfile::tempdir().unwrap();
    write_pack_dir(
        disk.path(),
        "aaa-first",
        &manifest("unit.first", "UNIT", "1", "0.1.0"),
        &controls("UNIT", "1", &["UNIT-01"]),
    );
    write_pack_dir(
        disk.path(),
        "bbb-second",
        &manifest("unit.second", "UNIT", "1", "0.1.0"),
        &controls("UNIT", "1", &["UNIT-01"]),
    );
    let registry = discover_plugins(disk.path());
    assert_eq!(registry.compliance_plugins.len(), 1);
    let load_error = registry
        .load_errors
        .get("bbb-second")
        .expect("colliding pack must surface a load error");
    assert!(load_error.contains("Duplicate"), "{load_error}");
}

#[test]
fn second_copy_of_same_pack_id_in_another_directory_is_rejected() {
    let temp = tempfile::tempdir().unwrap();
    let plugins_dir = temp.path().join("plugins");
    std::fs::create_dir_all(&plugins_dir).unwrap();
    let db = Database::open_in_memory().unwrap();
    // A bundled-style copy already on disk under its own directory name.
    write_pack_dir(
        &plugins_dir,
        "unit-pack",
        &manifest("unit.pack", "UNIT", "1", "0.1.0"),
        &controls("UNIT", "1", &["UNIT-01"]),
    );
    let err = install(
        &plugins_dir,
        &db,
        &manifest("unit.pack", "UNIT", "1", "0.2.0"),
        &controls("UNIT", "1", &["UNIT-01"]),
        true,
    )
    .expect_err("installing a second copy must be rejected");
    assert!(err.contains("already installed from directory"), "{err}");
    assert!(!plugins_dir.join("unit.pack").exists());
}

#[test]
fn update_refreshes_provenance_and_preserves_enabled_state() {
    let temp = tempfile::tempdir().unwrap();
    let plugins_dir = temp.path().join("plugins");
    let db = Database::open_in_memory().unwrap();

    let first = install(
        &plugins_dir,
        &db,
        &manifest("unit.pack", "UNIT", "1", "0.1.0"),
        &controls("UNIT", "1", &["UNIT-01"]),
        false,
    )
    .unwrap();
    assert!(first.enabled);
    assert!(first.provenance.tree_sha256.is_some());
    assert!(first.provenance.manifest_sha256.is_some());

    // Pin the original installer/time and disable the pack, as a user
    // who turned it off before updating would have it.
    {
        let conn = db.lock();
        conn.execute(
            "UPDATE installed_plugins SET enabled = 0, installed_by = 'first@example.in',
                    installed_at = '2026-01-01T00:00:00+00:00' WHERE plugin_id = 'unit.pack'",
            [],
        )
        .unwrap();
    }

    let updated = install(
        &plugins_dir,
        &db,
        &manifest("unit.pack", "UNIT", "1", "0.2.0"),
        &controls("UNIT", "1", &["UNIT-01", "UNIT-02"]),
        false,
    )
    .unwrap();
    assert_eq!(updated.version, "0.2.0");
    assert_eq!(updated.control_count, 2);
    assert!(
        !updated.enabled,
        "an update must never silently re-enable a disabled pack"
    );
    assert_eq!(updated.installed_by, "first@example.in");
    assert_ne!(
        updated.provenance.tree_sha256, first.provenance.tree_sha256,
        "content hash must describe the new install"
    );
    assert!(
        updated
            .warnings
            .iter()
            .any(|w| w.contains("stays disabled")),
        "warnings: {:?}",
        updated.warnings
    );
    assert!(
        updated
            .warnings
            .iter()
            .any(|w| w.contains("0.1.0") && w.contains("0.2.0")),
        "warnings: {:?}",
        updated.warnings
    );

    let conn = db.lock();
    let (enabled, version, source): (i64, String, String) = conn
        .query_row(
            "SELECT enabled, version, source FROM installed_plugins WHERE plugin_id = 'unit.pack'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(enabled, 0);
    assert_eq!(version, "0.2.0");
    assert_eq!(source, "ui_yaml");
}

#[test]
fn local_edits_warn_and_are_never_destroyed_without_confirmation() {
    let temp = tempfile::tempdir().unwrap();
    let plugins_dir = temp.path().join("plugins");
    let db = Database::open_in_memory().unwrap();

    install(
        &plugins_dir,
        &db,
        &manifest("unit.pack", "UNIT", "1", "0.1.0"),
        &controls("UNIT", "1", &["UNIT-01"]),
        false,
    )
    .unwrap();

    // Edit the installed pack on disk.
    let controls_path = plugins_dir
        .join("unit.pack")
        .join("controls")
        .join("controls.yaml");
    let edited = std::fs::read_to_string(&controls_path)
        .unwrap()
        .replace("Control UNIT-01 title", "Locally edited title");
    std::fs::write(&controls_path, &edited).unwrap();

    // Sync surfaces the tampering/local-edit warning and keeps the
    // recorded baseline instead of adopting the edited files.
    let registry = discover_plugins(&plugins_dir);
    let records = {
        let conn = db.lock();
        sync_installed_plugins_table(&plugins_dir, &conn, &registry).unwrap()
    };
    assert_eq!(records.len(), 1);
    assert!(
        records[0]
            .warnings
            .iter()
            .any(|w| w.contains("local edits or tampering")),
        "warnings: {:?}",
        records[0].warnings
    );

    // Updating without confirmation is refused and changes nothing.
    let err = install(
        &plugins_dir,
        &db,
        &manifest("unit.pack", "UNIT", "1", "0.2.0"),
        &controls("UNIT", "1", &["UNIT-01"]),
        false,
    )
    .expect_err("update over local edits must warn first");
    assert!(err.contains("confirm_overwrite_local_edits"), "{err}");
    assert!(
        std::fs::read_to_string(&controls_path)
            .unwrap()
            .contains("Locally edited title"),
        "local edits must survive a refused update"
    );

    // With explicit confirmation the update proceeds and says so.
    let updated = install(
        &plugins_dir,
        &db,
        &manifest("unit.pack", "UNIT", "1", "0.2.0"),
        &controls("UNIT", "1", &["UNIT-01"]),
        true,
    )
    .unwrap();
    assert_eq!(updated.version, "0.2.0");
    assert!(
        updated
            .warnings
            .iter()
            .any(|w| w.contains("overwritten after explicit confirmation")),
        "warnings: {:?}",
        updated.warnings
    );
    assert!(
        !std::fs::read_to_string(&controls_path)
            .unwrap()
            .contains("Locally edited title")
    );
}

#[test]
fn filesystem_pack_tampering_warns_and_version_change_refreshes_provenance() {
    let temp = tempfile::tempdir().unwrap();
    let plugins_dir = temp.path().join("plugins");
    std::fs::create_dir_all(&plugins_dir).unwrap();
    let db = Database::open_in_memory().unwrap();

    let pack = write_pack_dir(
        &plugins_dir,
        "unit-pack",
        &manifest("unit.pack", "UNIT", "1", "0.1.0"),
        &controls("UNIT", "1", &["UNIT-01"]),
    );

    let sync = |db: &Database| {
        let registry = discover_plugins(&plugins_dir);
        assert!(
            registry.load_errors.is_empty(),
            "load errors: {:?}",
            registry.load_errors
        );
        let conn = db.lock();
        sync_installed_plugins_table(&plugins_dir, &conn, &registry).unwrap()
    };

    // First sync records the integrity baseline for a pack found on
    // disk (the bundled-pack path).
    let records = sync(&db);
    assert!(records[0].warnings.is_empty(), "{:?}", records[0].warnings);
    assert_eq!(records[0].source, "filesystem");
    let baseline = records[0].provenance.tree_sha256.clone().unwrap();

    // Same-version edit: tamper warning, baseline kept.
    let controls_path = pack.join("controls").join("controls.yaml");
    let edited = std::fs::read_to_string(&controls_path)
        .unwrap()
        .replace("Control UNIT-01 title", "Tampered title");
    std::fs::write(&controls_path, edited).unwrap();
    let records = sync(&db);
    assert!(
        records[0]
            .warnings
            .iter()
            .any(|w| w.contains("local edits or tampering")),
        "warnings: {:?}",
        records[0].warnings
    );
    assert_eq!(
        records[0].provenance.tree_sha256.as_deref(),
        Some(baseline.as_str()),
        "tampered contents must not become the new baseline"
    );

    // A version change on disk (newer bundled pack) refreshes
    // provenance and then syncs clean.
    std::fs::write(
        pack.join("manifest.yaml"),
        manifest("unit.pack", "UNIT", "1", "0.2.0"),
    )
    .unwrap();
    let records = sync(&db);
    assert_eq!(records[0].version, "0.2.0");
    assert!(
        records[0]
            .warnings
            .iter()
            .any(|w| w.contains("provenance was refreshed")),
        "warnings: {:?}",
        records[0].warnings
    );
    let records = sync(&db);
    assert!(records[0].warnings.is_empty(), "{:?}", records[0].warnings);

    // Breaking the pack keeps its record and baseline; the load error
    // is surfaced instead of provenance being deleted.
    std::fs::write(&controls_path, "controls: [broken\n").unwrap();
    let registry = discover_plugins(&plugins_dir);
    assert!(registry.load_errors.contains_key("unit-pack"));
    {
        let conn = db.lock();
        let records = sync_installed_plugins_table(&plugins_dir, &conn, &registry).unwrap();
        assert!(records.is_empty());
    }
    assert_eq!(installed_count(&db), 1, "record must survive a broken pack");
}

#[test]
fn declared_mappings_and_sidecar_are_validated() {
    let temp = tempfile::tempdir().unwrap();
    let plugins_dir = temp.path().join("plugins");
    std::fs::create_dir_all(&plugins_dir).unwrap();

    // Mapping for a control the pack does not contain.
    let mut manifest_yaml = manifest("unit.mapped", "UNIT", "1", "0.1.0");
    manifest_yaml.push_str("mapping_file: \"mappings.yaml\"\n");
    let pack = write_pack_dir(
        &plugins_dir,
        "unit-mapped",
        &manifest_yaml,
        &controls("UNIT", "1", &["UNIT-01"]),
    );
    std::fs::write(
        pack.join("mappings.yaml"),
        "mappings:\n  - control_id: \"UNIT-99\"\n    common_control_id: \"IAM-07\"\n    mapping_type: \"equivalent\"\n",
    )
    .unwrap();
    let registry = discover_plugins(&plugins_dir);
    let err = registry
        .load_errors
        .get("unit-mapped")
        .expect("unknown mapped control must be a load error");
    assert!(err.contains("UNIT-99"), "{err}");

    // Duplicate mapping entries.
    std::fs::write(
        pack.join("mappings.yaml"),
        "mappings:\n  - control_id: \"UNIT-01\"\n    common_control_id: \"IAM-07\"\n    mapping_type: \"equivalent\"\n  - control_id: \"UNIT-01\"\n    common_control_id: \"IAM-07\"\n    mapping_type: \"related\"\n",
    )
    .unwrap();
    let registry = discover_plugins(&plugins_dir);
    let err = registry
        .load_errors
        .get("unit-mapped")
        .expect("duplicate mapping must be a load error");
    assert!(err.contains("more than once"), "{err}");

    // Malformed applicability sidecar fails validation instead of being
    // silently ignored at install/load time.
    std::fs::remove_file(pack.join("mappings.yaml")).unwrap();
    std::fs::write(
        pack.join("manifest.yaml"),
        manifest("unit.mapped", "UNIT", "1", "0.1.0"),
    )
    .unwrap();
    std::fs::write(
        pack.join("applicability.yaml"),
        "pack_scope: [not, a, map\n",
    )
    .unwrap();
    let registry = discover_plugins(&plugins_dir);
    let err = registry
        .load_errors
        .get("unit-mapped")
        .expect("malformed sidecar must be a load error");
    assert!(err.contains("applicability.yaml"), "{err}");
}

#[test]
fn bundled_dpdp_and_cert_in_packs_load_and_review_gap_is_honest() {
    let plugins_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../plugins")
        .canonicalize()
        .expect("backend/plugins must exist");
    let registry = discover_plugins(&plugins_dir);
    assert!(
        registry.load_errors.is_empty(),
        "bundled packs must pass full validation: {:?}",
        registry.load_errors
    );
    let dpdp = registry
        .compliance_plugins
        .get("in.dpdp")
        .expect("DPDP pack loads");
    let cert_in = registry
        .compliance_plugins
        .get("in.cert-in")
        .expect("CERT-In pack loads");
    assert!(!dpdp.controls.is_empty());
    assert!(!cert_in.controls.is_empty());

    // The CERT-In duties the issue names are present as controls.
    let cert_text: String = cert_in
        .controls
        .iter()
        .map(|c| format!("{} {}", c.title, c.description).to_lowercase())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(cert_text.contains("six"), "six-hour reporting control");
    assert!(cert_text.contains("180"), "180-day log retention control");
    assert!(
        cert_text.contains("ntp") || cert_text.contains("synchronis"),
        "time synchronisation control"
    );

    // Neither pack may claim a named expert review that has not
    // happened; both READMEs carry the honest review record instead.
    for pack in ["dpdp", "cert-in"] {
        let readme = std::fs::read_to_string(plugins_dir.join(pack).join("README.md")).unwrap();
        assert!(
            readme.contains("Named expert review: none recorded yet"),
            "{pack} README must record that expert review is still pending"
        );
        let lower = readme.to_lowercase();
        for claim in ["expert-reviewed", "expert reviewed", "lawyer-approved"] {
            assert!(
                !lower.contains(claim),
                "{pack} README must not claim {claim:?}"
            );
        }
    }
}
