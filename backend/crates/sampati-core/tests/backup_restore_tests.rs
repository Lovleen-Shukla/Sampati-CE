// SPDX-License-Identifier: AGPL-3.0-or-later
use std::collections::BTreeMap;

use sampati_core::core::backup::{
    BackupFile, InstanceExport, create_backup, rows_to_csv, verify_backup,
};

fn files() -> Vec<BackupFile> {
    vec![
        BackupFile {
            path: "db/sampati.db".into(),
            content: b"fake-sqlite-bytes".to_vec(),
        },
        BackupFile {
            path: "evidence/blob-1".into(),
            content: b"evidence-bytes".to_vec(),
        },
        BackupFile {
            path: "config/instance.json".into(),
            content: b"{\"org\":\"Example\"}".to_vec(),
        },
    ]
}

#[test]
fn backup_wipe_restore_round_trip_verifies() {
    let original = files();
    let manifest = create_backup(&original, "2026-12-29T00:00:00Z").unwrap();
    // Simulate wipe + restore: only the backup files and manifest remain.
    let restored = original.clone();
    verify_backup(&manifest, &restored).unwrap();
    // Manifest survives a JSON round trip (it is stored beside the files).
    let raw = serde_json::to_string(&manifest).unwrap();
    let parsed: sampati_core::core::backup::BackupManifest = serde_json::from_str(&raw).unwrap();
    verify_backup(&parsed, &restored).unwrap();
}

#[test]
fn corrupt_missing_or_extra_files_are_detected_not_restored() {
    let original = files();
    let manifest = create_backup(&original, "2026-12-29T00:00:00Z").unwrap();

    let mut corrupt = original.clone();
    corrupt[0].content[0] ^= 0xFF;
    assert!(verify_backup(&manifest, &corrupt).is_err());

    assert!(
        verify_backup(&manifest, &original[..2]).is_err(),
        "missing file"
    );

    let mut extra = original.clone();
    extra.push(BackupFile {
        path: "evidence/extra".into(),
        content: b"x".to_vec(),
    });
    assert!(verify_backup(&manifest, &extra).is_err(), "extra file");

    let mut edited = manifest.clone();
    edited.created_at = "2020-01-01T00:00:00Z".into();
    assert!(
        verify_backup(&edited, &original).is_err(),
        "edited manifest"
    );
}

#[test]
fn full_export_round_trips_as_json_and_csv() {
    let mut tables: BTreeMap<String, Vec<serde_json::Value>> = BTreeMap::new();
    tables.insert(
        "controls".into(),
        vec![serde_json::json!({"id": "DPDP-1", "status": "pass"})],
    );
    let export = InstanceExport::new("2026-12-29T00:00:00Z", tables);
    let parsed = InstanceExport::from_json(&export.to_json().unwrap()).unwrap();
    assert_eq!(parsed, export);

    let rows = vec![
        BTreeMap::from([
            ("id".to_string(), "DPDP-1".to_string()),
            ("note".to_string(), "has, comma".to_string()),
        ]),
        BTreeMap::from([("id".to_string(), "DPDP-2".to_string())]),
    ];
    let csv = rows_to_csv(&rows);
    assert!(csv.starts_with("id,note\n"));
    assert!(csv.contains("DPDP-1,\"has, comma\"\n"));
    assert!(csv.contains("DPDP-2,\n"));
}

// --- Issue #125: wired backup / restore / export round trip ---

use std::path::{Path, PathBuf};

use sampati_core::core::backup::{
    create_backup_dir, export_instance, restore_backup_dir, verify_backup_dir,
};
use sampati_core::db::Database;

fn temp_instance(name: &str) -> (PathBuf, PathBuf, PathBuf) {
    let root = std::env::temp_dir().join(format!("sampati-backup-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let db = root.join("data/sampati.db");
    let blobs = root.join("data/evidence_blobs");
    std::fs::create_dir_all(&blobs).unwrap();
    (root, db, blobs)
}

fn seed_instance(db: &Path, blobs: &Path) {
    let database = Database::open(db).unwrap();
    let conn = database.lock();
    conn.execute_batch(
        "INSERT INTO organizations (id,name,slug,created_at,updated_at)
           VALUES ('o1','Example Org','example','2026-12-31T00:00:00Z','2026-12-31T00:00:00Z');
         INSERT INTO entities (id,org_id,name,slug,created_at,updated_at)
           VALUES ('e1','o1','Example Entity','example','2026-12-31T00:00:00Z','2026-12-31T00:00:00Z');
         INSERT INTO users (id,org_id,default_entity_id,email,full_name,password_hash,role,created_at,updated_at)
           VALUES ('u1','o1','e1','admin@example.com','Admin','hash-must-not-export','admin','2026-12-31T00:00:00Z','2026-12-31T00:00:00Z');
         INSERT INTO evidence (id,org_id,entity_id,schema_version,source_plugin_id,evidence_type,resource_id,resource_name,collection_status,raw,normalized,content_hash,collected_at,created_at)
           VALUES ('ev1','o1','e1','1.0.0','bundled-local-system','logging_config','host:s1','s1','complete','{}','{\"time_sync_configured\":true}','abc','2026-12-31T00:00:00Z','2026-12-31T00:00:00Z');
         INSERT INTO findings (id,org_id,entity_id,framework,framework_version,control_id,control_title,severity,resource_id,status,reason,remediation,evidence_ids,first_seen,last_seen,created_at,updated_at)
           VALUES ('f1','o1','e1','ISO/IEC 27001','2022','ISO27001-A.8.17','Clock synchronisation','medium','host:s1','pass','ok','none','[\"ev1\"]','2026-12-31T00:00:00Z','2026-12-31T00:00:00Z','2026-12-31T00:00:00Z','2026-12-31T00:00:00Z');",
    )
    .unwrap();
    drop(conn);
    drop(database);
    std::fs::write(blobs.join("policy.pdf"), b"policy-bytes").unwrap();
}

fn counts(db: &Path) -> (i64, i64, String) {
    let database = Database::open(db).unwrap();
    let conn = database.lock();
    let evidence: i64 = conn
        .query_row("SELECT COUNT(*) FROM evidence", [], |r| r.get(0))
        .unwrap();
    let findings: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM findings WHERE status='pass'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let org: String = conn
        .query_row("SELECT name FROM organizations WHERE id='o1'", [], |r| {
            r.get(0)
        })
        .unwrap();
    (evidence, findings, org)
}

#[test]
fn backup_wipe_restore_round_trip_preserves_evidence_findings_settings() {
    let (root, db, blobs) = temp_instance("roundtrip");
    seed_instance(&db, &blobs);

    // A committed transaction still sitting in the WAL must be in the
    // snapshot: keep a connection open and do not checkpoint.
    let live = Database::open(&db).unwrap();
    {
        let conn = live.lock();
        conn.execute(
            "UPDATE organizations SET name='Example Org Renamed' WHERE id='o1'",
            [],
        )
        .unwrap();
    }

    let backup = root.join("backup-1");
    let manifest = create_backup_dir(&db, &blobs, &backup, "2026-12-31T01:00:00Z").unwrap();
    assert!(manifest.entries.iter().any(|e| e.path == "db/sampati.db"));
    assert!(
        manifest
            .entries
            .iter()
            .any(|e| e.path == "evidence_blobs/policy.pdf")
    );
    verify_backup_dir(&backup).unwrap();
    drop(live);

    // Wipe the instance completely.
    std::fs::remove_dir_all(root.join("data")).unwrap();
    assert!(!db.exists());

    restore_backup_dir(&backup, &db, &blobs, false).unwrap();
    let (evidence, findings, org) = counts(&db);
    assert_eq!(evidence, 1, "evidence survives restore");
    assert_eq!(findings, 1, "findings survive restore");
    assert_eq!(
        org, "Example Org Renamed",
        "recent WAL transaction + settings survive"
    );
    assert_eq!(
        std::fs::read(blobs.join("policy.pdf")).unwrap(),
        b"policy-bytes",
        "evidence blobs survive restore"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn tampered_backup_is_refused_before_target_is_touched() {
    let (root, db, blobs) = temp_instance("tamper");
    seed_instance(&db, &blobs);
    let backup = root.join("backup-1");
    create_backup_dir(&db, &blobs, &backup, "2026-12-31T01:00:00Z").unwrap();

    // Tamper with the snapshot and with a blob in turn.
    for rel in ["db/sampati.db", "evidence_blobs/policy.pdf"] {
        let path = backup.join(rel);
        let original = std::fs::read(&path).unwrap();
        let mut tampered = original.clone();
        tampered[0] ^= 0xFF;
        std::fs::write(&path, &tampered).unwrap();
        assert!(verify_backup_dir(&backup).is_err(), "{rel} tamper detected");
        let before = counts(&db);
        assert!(
            restore_backup_dir(&backup, &db, &blobs, true).is_err(),
            "{rel} tamper refused at restore"
        );
        assert_eq!(
            counts(&db),
            before,
            "target untouched after refused restore"
        );
        std::fs::write(&path, &original).unwrap();
    }

    // Extra file and edited manifest are also refused.
    std::fs::write(backup.join("extra.txt"), b"x").unwrap();
    assert!(verify_backup_dir(&backup).is_err());
    std::fs::remove_file(backup.join("extra.txt")).unwrap();
    let manifest_path = backup.join("manifest.json");
    let raw = std::fs::read_to_string(&manifest_path).unwrap();
    std::fs::write(&manifest_path, raw.replace("2026-12-31", "2020-01-01")).unwrap();
    assert!(
        verify_backup_dir(&backup).is_err(),
        "edited manifest detected"
    );

    // Restore over existing data without --force is refused.
    let backup2 = root.join("backup-2");
    create_backup_dir(&db, &blobs, &backup2, "2026-12-31T02:00:00Z").unwrap();
    assert!(restore_backup_dir(&backup2, &db, &blobs, false).is_err());
    // With --force it restores and keeps the replaced data aside.
    restore_backup_dir(&backup2, &db, &blobs, true).unwrap();
    assert!(
        PathBuf::from(format!("{}.pre-restore", db.display())).exists(),
        "replaced database kept as .pre-restore"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn export_keeps_data_and_redacts_credentials() {
    let (root, db, blobs) = temp_instance("export");
    seed_instance(&db, &blobs);
    let export = export_instance(&db, "2026-12-31T01:00:00Z").unwrap();
    assert_eq!(export.tables["evidence"].len(), 1);
    assert_eq!(export.tables["findings"][0]["status"], "pass");
    assert_eq!(export.tables["organizations"][0]["name"], "Example Org");
    assert_eq!(export.tables["users"][0]["password_hash"], "[redacted]");
    let json = export.to_json().unwrap();
    assert!(!json.contains("hash-must-not-export"));
    // Round-trips through the open format.
    assert_eq!(InstanceExport::from_json(&json).unwrap(), export);
    let _ = std::fs::remove_dir_all(&root);
}
