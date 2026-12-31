// SPDX-License-Identifier: AGPL-3.0-or-later
//! Instance backup, restore verification and data export (issue #60).
//!
//! A backup is a set of files (database snapshot, evidence blobs, config)
//! plus a manifest with a SHA-256 per file. Verification detects a
//! corrupt or incomplete backup before anything is restored. Full data
//! export uses open formats: JSON for structured data, CSV per table.
//!
//! Wired into the `sampati-ce` CLI (`backup`, `verify-backup`,
//! `restore`, `export-data`); see `docs/backup-restore.md` for the
//! followable procedure.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const BACKUP_FORMAT_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupFile {
    pub path: String,
    pub content: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupEntry {
    pub path: String,
    pub sha256: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupManifest {
    pub format_version: u32,
    pub created_at: String,
    pub entries: Vec<BackupEntry>,
    /// SHA-256 of the canonical manifest body, so manifest edits are
    /// detected too.
    pub manifest_sha256: String,
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn manifest_hash(created_at: &str, entries: &[BackupEntry]) -> Result<String, String> {
    let body = serde_json::json!({
        "format_version": BACKUP_FORMAT_VERSION,
        "created_at": created_at,
        "entries": entries,
    });
    let bytes = serde_json::to_vec(&body).map_err(|e| e.to_string())?;
    Ok(sha256_hex(&bytes))
}

/// Build a manifest over the files that make up a backup.
pub fn create_backup(files: &[BackupFile], created_at: &str) -> Result<BackupManifest, String> {
    if files.is_empty() {
        return Err("backup must contain at least one file".into());
    }
    let mut entries: Vec<BackupEntry> = Vec::with_capacity(files.len());
    for file in files {
        if file.path.is_empty() || file.path.starts_with('/') || file.path.contains("..") {
            return Err(format!("invalid backup path: {:?}", file.path));
        }
        if entries.iter().any(|e| e.path == file.path) {
            return Err(format!("duplicate backup path: {}", file.path));
        }
        entries.push(BackupEntry {
            path: file.path.clone(),
            sha256: sha256_hex(&file.content),
            size_bytes: file.content.len() as u64,
        });
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(BackupManifest {
        format_version: BACKUP_FORMAT_VERSION,
        created_at: created_at.to_string(),
        manifest_sha256: manifest_hash(created_at, &entries)?,
        entries,
    })
}

/// Verify a backup before restoring it. A corrupt, missing or extra
/// file is an error, never a silent partial restore.
pub fn verify_backup(manifest: &BackupManifest, files: &[BackupFile]) -> Result<(), String> {
    if manifest.format_version != BACKUP_FORMAT_VERSION {
        return Err(format!(
            "unsupported backup format version {}",
            manifest.format_version
        ));
    }
    if manifest_hash(&manifest.created_at, &manifest.entries)? != manifest.manifest_sha256 {
        return Err("backup manifest was modified".into());
    }
    if files.len() != manifest.entries.len() {
        return Err(format!(
            "backup has {} files, manifest lists {}",
            files.len(),
            manifest.entries.len()
        ));
    }
    for entry in &manifest.entries {
        let file = files
            .iter()
            .find(|f| f.path == entry.path)
            .ok_or_else(|| format!("missing file in backup: {}", entry.path))?;
        if file.content.len() as u64 != entry.size_bytes
            || sha256_hex(&file.content) != entry.sha256
        {
            return Err(format!("corrupt file in backup: {}", entry.path));
        }
    }
    Ok(())
}

/// Full structured export in an open format. `tables` maps a table name
/// to its rows as JSON values.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InstanceExport {
    pub format_version: u32,
    pub exported_at: String,
    pub tables: BTreeMap<String, Vec<serde_json::Value>>,
}

impl InstanceExport {
    pub fn new(exported_at: &str, tables: BTreeMap<String, Vec<serde_json::Value>>) -> Self {
        Self {
            format_version: BACKUP_FORMAT_VERSION,
            exported_at: exported_at.to_string(),
            tables,
        }
    }

    pub fn to_json(&self) -> Result<String, String> {
        serde_json::to_string_pretty(self).map_err(|e| e.to_string())
    }

    pub fn from_json(raw: &str) -> Result<Self, String> {
        let export: Self = serde_json::from_str(raw).map_err(|e| e.to_string())?;
        if export.format_version != BACKUP_FORMAT_VERSION {
            return Err(format!(
                "unsupported export format version {}",
                export.format_version
            ));
        }
        Ok(export)
    }
}

/// Render rows as CSV with a stable, sorted column order.
pub fn rows_to_csv(rows: &[BTreeMap<String, String>]) -> String {
    let mut columns: Vec<String> = Vec::new();
    for row in rows {
        for key in row.keys() {
            if !columns.contains(key) {
                columns.push(key.clone());
            }
        }
    }
    columns.sort();
    let mut out = columns
        .iter()
        .map(|c| csv_cell(c))
        .collect::<Vec<_>>()
        .join(",");
    out.push('\n');
    for row in rows {
        let cells: Vec<String> = columns
            .iter()
            .map(|c| csv_cell(row.get(c).map(String::as_str).unwrap_or("")))
            .collect();
        out.push_str(&cells.join(","));
        out.push('\n');
    }
    out
}

fn csv_cell(raw: &str) -> String {
    if raw.contains([',', '"', '\n']) {
        format!("\"{}\"", raw.replace('"', "\"\""))
    } else {
        raw.to_string()
    }
}

// ---------------------------------------------------------------------------
// Wired filesystem backup / restore / export (issue #125)
//
// Layout of a backup directory:
//   manifest.json            manifest with SHA-256 + size per file
//   db/sampati.db            consistent SQLite snapshot (VACUUM INTO,
//                            so committed WAL transactions are included)
//   evidence_blobs/...       copy of the evidence blob storage directory
//   config/instance.json     non-secret instance metadata (no keys)
//
// Restore verifies the manifest before touching the target and refuses
// a corrupt, missing or extra file. Encryption keys are never in the
// backup; the owner keeps SAMPATI_ENCRYPTION_KEYS separately.
// ---------------------------------------------------------------------------

use std::path::{Path, PathBuf};

pub const BACKUP_DB_RELATIVE_PATH: &str = "db/sampati.db";
pub const BACKUP_BLOBS_DIR: &str = "evidence_blobs";
pub const BACKUP_CONFIG_RELATIVE_PATH: &str = "config/instance.json";
pub const BACKUP_MANIFEST_FILE: &str = "manifest.json";

fn collect_files(base: &Path, dir: &Path, out: &mut Vec<BackupFile>) -> Result<(), String> {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| format!("Failed reading '{}': {e}", dir.display()))?
        .map(|e| e.map(|e| e.path()).map_err(|e| e.to_string()))
        .collect::<Result<_, _>>()?;
    entries.sort();
    for path in entries {
        let meta = std::fs::symlink_metadata(&path)
            .map_err(|e| format!("Failed stat '{}': {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "Refusing to follow symlink in backup data: '{}'",
                path.display()
            ));
        }
        if meta.is_dir() {
            collect_files(base, &path, out)?;
        } else {
            let rel = path
                .strip_prefix(base)
                .map_err(|e| e.to_string())?
                .to_string_lossy()
                .replace('\\', "/");
            let content = std::fs::read(&path)
                .map_err(|e| format!("Failed reading '{}': {e}", path.display()))?;
            out.push(BackupFile { path: rel, content });
        }
    }
    Ok(())
}

fn write_file(path: &Path, content: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Failed creating '{}': {e}", parent.display()))?;
    }
    std::fs::write(path, content).map_err(|e| format!("Failed writing '{}': {e}", path.display()))
}

/// Take a consistent backup of the instance into `out_dir`, which must
/// not exist or must be empty. The database snapshot uses
/// `VACUUM INTO`, so it is transactionally consistent and includes
/// committed transactions still in the WAL — copying the `.db` file by
/// hand can silently miss those.
pub fn create_backup_dir(
    database_path: &Path,
    storage_dir: &Path,
    out_dir: &Path,
    created_at: &str,
) -> Result<BackupManifest, String> {
    if !database_path.is_file() {
        return Err(format!(
            "Database file not found: '{}'. Set --database or SAMPATI_DATABASE_PATH.",
            database_path.display()
        ));
    }
    if out_dir.exists() {
        let mut it = std::fs::read_dir(out_dir)
            .map_err(|e| format!("Failed reading '{}': {e}", out_dir.display()))?;
        if it.next().is_some() {
            return Err(format!(
                "Backup directory '{}' is not empty; choose a new directory so backups never mix.",
                out_dir.display()
            ));
        }
    }
    std::fs::create_dir_all(out_dir.join("db"))
        .map_err(|e| format!("Failed creating '{}': {e}", out_dir.display()))?;

    // Consistent snapshot including recent (WAL) transactions.
    let snapshot = out_dir.join(BACKUP_DB_RELATIVE_PATH);
    {
        let conn = rusqlite::Connection::open_with_flags(
            database_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .map_err(|e| format!("Failed opening database for backup: {e}"))?;
        conn.execute(
            "VACUUM INTO ?1",
            rusqlite::params![snapshot.to_string_lossy()],
        )
        .map_err(|e| format!("Failed taking consistent database snapshot: {e}"))?;
    }

    // Evidence blobs.
    if storage_dir.is_dir() {
        let mut blobs = Vec::new();
        collect_files(storage_dir, storage_dir, &mut blobs)?;
        for blob in blobs {
            write_file(
                &out_dir.join(BACKUP_BLOBS_DIR).join(&blob.path),
                &blob.content,
            )?;
        }
    } else {
        std::fs::create_dir_all(out_dir.join(BACKUP_BLOBS_DIR))
            .map_err(|e| format!("Failed creating blob directory: {e}"))?;
    }

    // Non-secret instance metadata. Keys/secrets are never backed up.
    let schema_version: i64 = {
        let conn = rusqlite::Connection::open_with_flags(
            &snapshot,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .map_err(|e| format!("Failed opening snapshot: {e}"))?;
        conn.query_row("PRAGMA user_version", [], |r| r.get(0))
            .map_err(|e| format!("Failed reading schema version: {e}"))?
    };
    let config = serde_json::json!({
        "format_version": BACKUP_FORMAT_VERSION,
        "created_at": created_at,
        "database_file": BACKUP_DB_RELATIVE_PATH,
        "evidence_blobs_dir": BACKUP_BLOBS_DIR,
        "schema_user_version": schema_version,
        "note": "Encryption keys are not in this backup. Keep SAMPATI_ENCRYPTION_KEYS separately; without them encrypted secrets cannot be restored.",
    });
    write_file(
        &out_dir.join(BACKUP_CONFIG_RELATIVE_PATH),
        serde_json::to_string_pretty(&config)
            .map_err(|e| e.to_string())?
            .as_bytes(),
    )?;

    // Manifest over everything except itself, written last so an
    // interrupted backup never looks complete.
    let mut files = Vec::new();
    collect_files(out_dir, out_dir, &mut files)?;
    let manifest = create_backup(&files, created_at)?;
    write_file(
        &out_dir.join(BACKUP_MANIFEST_FILE),
        serde_json::to_string_pretty(&manifest)
            .map_err(|e| e.to_string())?
            .as_bytes(),
    )?;
    Ok(manifest)
}

/// Read and verify a backup directory without restoring it.
pub fn verify_backup_dir(backup_dir: &Path) -> Result<BackupManifest, String> {
    let manifest_path = backup_dir.join(BACKUP_MANIFEST_FILE);
    let raw = std::fs::read_to_string(&manifest_path).map_err(|e| {
        format!(
            "Cannot read backup manifest '{}': {e}",
            manifest_path.display()
        )
    })?;
    let manifest: BackupManifest =
        serde_json::from_str(&raw).map_err(|e| format!("Backup manifest is invalid: {e}"))?;
    let mut files = Vec::new();
    collect_files(backup_dir, backup_dir, &mut files)?;
    files.retain(|f| f.path != BACKUP_MANIFEST_FILE);
    verify_backup(&manifest, &files)?;
    if !manifest
        .entries
        .iter()
        .any(|e| e.path == BACKUP_DB_RELATIVE_PATH)
    {
        return Err("Backup does not contain a database snapshot".into());
    }
    Ok(manifest)
}

/// Restore a verified backup. Verification and a SQLite integrity
/// check run before anything in the target is touched; a corrupt
/// backup is refused. Existing data is only replaced with `force`,
/// and the replaced database/blobs are kept beside the target with a
/// `.pre-restore` suffix instead of being deleted.
pub fn restore_backup_dir(
    backup_dir: &Path,
    database_path: &Path,
    storage_dir: &Path,
    force: bool,
) -> Result<BackupManifest, String> {
    let manifest = verify_backup_dir(backup_dir)?;

    // Integrity-check the snapshot before replacing anything.
    let snapshot = backup_dir.join(BACKUP_DB_RELATIVE_PATH);
    {
        let conn = rusqlite::Connection::open_with_flags(
            &snapshot,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .map_err(|e| format!("Backup database cannot be opened: {e}"))?;
        let integrity: String = conn
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .map_err(|e| format!("Backup integrity check failed: {e}"))?;
        if integrity != "ok" {
            return Err(format!(
                "Backup database failed integrity check: {integrity}"
            ));
        }
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        if version > crate::db::Database::CURRENT_SCHEMA_VERSION {
            return Err(format!(
                "Backup schema version {version} is newer than this build supports ({}); upgrade Sampati first.",
                crate::db::Database::CURRENT_SCHEMA_VERSION
            ));
        }
    }

    let db_exists = database_path.is_file();
    let blobs_exist = storage_dir.is_dir()
        && std::fs::read_dir(storage_dir)
            .map(|mut it| it.next().is_some())
            .unwrap_or(false);
    if (db_exists || blobs_exist) && !force {
        return Err(
            "Target already has data. Stop the instance, then re-run with --force to replace it (replaced data is kept with a .pre-restore suffix)."
                .into(),
        );
    }

    if let Some(parent) = database_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Failed creating '{}': {e}", parent.display()))?;
    }

    // Stage beside the target, then swap.
    let staged_db = database_path.with_extension("db.restore-staging");
    std::fs::copy(&snapshot, &staged_db)
        .map_err(|e| format!("Failed staging restored database: {e}"))?;
    // Remove stale WAL/SHM so they cannot be replayed over the restore.
    for suffix in ["-wal", "-shm"] {
        let sidecar = PathBuf::from(format!("{}{suffix}", database_path.display()));
        if sidecar.exists() && force {
            let kept = PathBuf::from(format!("{}.pre-restore", sidecar.display()));
            let _ = std::fs::rename(&sidecar, &kept);
        }
    }
    if db_exists {
        let kept = PathBuf::from(format!("{}.pre-restore", database_path.display()));
        std::fs::rename(database_path, &kept)
            .map_err(|e| format!("Failed keeping current database aside: {e}"))?;
    }
    std::fs::rename(&staged_db, database_path)
        .map_err(|e| format!("Failed moving restored database into place: {e}"))?;

    // Evidence blobs: stage, then swap the directory.
    let staged_blobs = storage_dir.with_extension("restore-staging");
    let _ = std::fs::remove_dir_all(&staged_blobs);
    std::fs::create_dir_all(&staged_blobs)
        .map_err(|e| format!("Failed staging restored blobs: {e}"))?;
    let backup_blobs = backup_dir.join(BACKUP_BLOBS_DIR);
    if backup_blobs.is_dir() {
        let mut blobs = Vec::new();
        collect_files(&backup_blobs, &backup_blobs, &mut blobs)?;
        for blob in blobs {
            write_file(&staged_blobs.join(&blob.path), &blob.content)?;
        }
    }
    if storage_dir.exists() {
        let kept = storage_dir.with_extension("pre-restore");
        let _ = std::fs::remove_dir_all(&kept);
        std::fs::rename(storage_dir, &kept)
            .map_err(|e| format!("Failed keeping current blobs aside: {e}"))?;
    }
    std::fs::rename(&staged_blobs, storage_dir)
        .map_err(|e| format!("Failed moving restored blobs into place: {e}"))?;

    Ok(manifest)
}

fn is_sensitive_column(column: &str) -> bool {
    let c = column.to_ascii_lowercase();
    c.contains("password")
        || c.contains("secret")
        || c.contains("digest")
        || c.contains("token")
        || c.contains("ciphertext")
        || c.contains("api_key")
}

/// Export every table as open-format JSON the owner can keep outside
/// the instance. Credential material (password hashes, secret
/// ciphertext, token/digest columns) is redacted: an export is for
/// keeping your compliance data, not for leaking credentials. Use a
/// backup (plus separately kept encryption keys) for full restore.
pub fn export_instance(database_path: &Path, exported_at: &str) -> Result<InstanceExport, String> {
    let conn = rusqlite::Connection::open_with_flags(
        database_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .map_err(|e| format!("Failed opening database for export: {e}"))?;
    let mut stmt = conn
        .prepare(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )
        .map_err(|e| e.to_string())?;
    let tables: Vec<String> = stmt
        .query_map([], |r| r.get(0))
        .map_err(|e| e.to_string())?
        .collect::<Result<_, _>>()
        .map_err(|e| e.to_string())?;
    drop(stmt);
    // FTS5 search mirrors (#145) are derived data rebuilt from the
    // source tables on migration; exporting their shadow tables would
    // only duplicate the searched text.
    let tables: Vec<String> = tables.into_iter().filter(|t| !t.contains("_fts")).collect();

    let mut out: BTreeMap<String, Vec<serde_json::Value>> = BTreeMap::new();
    for table in tables {
        let mut stmt = conn
            .prepare(&format!("SELECT * FROM \"{table}\""))
            .map_err(|e| e.to_string())?;
        let columns: Vec<String> = stmt.column_names().map(|s| s.to_string()).collect();
        let rows = stmt
            .query_map([], |row| {
                let mut obj = serde_json::Map::new();
                for (i, col) in columns.iter().enumerate() {
                    let value = if is_sensitive_column(col) {
                        serde_json::json!("[redacted]")
                    } else {
                        match row.get_ref(i)? {
                            rusqlite::types::ValueRef::Null => serde_json::Value::Null,
                            rusqlite::types::ValueRef::Integer(v) => serde_json::json!(v),
                            rusqlite::types::ValueRef::Real(v) => serde_json::json!(v),
                            rusqlite::types::ValueRef::Text(v) => {
                                serde_json::json!(String::from_utf8_lossy(v))
                            }
                            rusqlite::types::ValueRef::Blob(v) => {
                                serde_json::json!({ "blob_hex": hex::encode(v) })
                            }
                        }
                    };
                    obj.insert(col.clone(), value);
                }
                Ok(serde_json::Value::Object(obj))
            })
            .map_err(|e| e.to_string())?;
        let mut collected = Vec::new();
        for row in rows {
            collected.push(row.map_err(|e| e.to_string())?);
        }
        out.insert(table, collected);
    }
    Ok(InstanceExport::new(exported_at, out))
}
