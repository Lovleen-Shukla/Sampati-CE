use std::ops::{Deref, DerefMut};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use crate::sync_util::lock_recovering;

use chrono::{DateTime, Utc};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::Value;

const SCHEMA_SQL: &str = include_str!("schema.sql");

/// Audit rows are append-only. The single exception is a lawful
/// erasure redaction: actor/metadata personal data is scrubbed and
/// its salt destroyed while every chain field stays identical, so
/// verification still passes and the redaction itself is visible.
/// Keep in sync with the trigger in schema.sql.
pub const AUDIT_NO_UPDATE_TRIGGER_SQL: &str = "
CREATE TRIGGER IF NOT EXISTS trg_audit_events_no_update
BEFORE UPDATE ON audit_events
WHEN NOT (
    NEW.id = OLD.id AND NEW.org_id = OLD.org_id
    AND NEW.entity_id IS OLD.entity_id
    AND NEW.action = OLD.action AND NEW.target = OLD.target
    AND NEW.at = OLD.at
    AND NEW.prev_hash IS OLD.prev_hash
    AND NEW.entry_hash IS OLD.entry_hash
    AND NEW.actor_commitment IS OLD.actor_commitment
    AND NEW.metadata_commitment IS OLD.metadata_commitment
    AND (
        (NEW.actor LIKE 'erased:%' AND NEW.actor_salt IS NULL
            AND (NEW.metadata_salt IS OLD.metadata_salt OR NEW.metadata_salt IS NULL))
        OR (NEW.actor = OLD.actor AND NEW.actor_salt IS OLD.actor_salt
            AND NEW.metadata_salt IS NULL AND OLD.metadata_salt IS NOT NULL)
    )
)
BEGIN
    SELECT RAISE(ABORT, 'audit_events table is immutable and append-only');
END;";
const INTEGRATION_V2_SQL: &str = include_str!("integration_v2.sql");
const SCALE_V13_SQL: &str = include_str!("scale_v13.sql");

#[derive(Debug, Clone)]
pub struct TenantScope {
    pub org_id: String,
    pub entity_id: String,
}

/// Number of SQLite connections kept in the pool. In WAL mode SQLite
/// allows many concurrent readers alongside a single writer, so a pool
/// of connections removes the old single-connection bottleneck: a long
/// export, pack reconcile or evaluation holds one connection while
/// dashboard reads proceed on the others. Writers still serialise
/// inside SQLite itself; `busy_timeout` makes them queue briefly
/// instead of failing.
pub const DB_POOL_SIZE: usize = 8;

/// How long a writer waits for SQLite's single-writer lock before
/// giving up. Long enough to ride out a pack reconcile transaction,
/// short enough to surface a genuinely stuck writer.
const BUSY_TIMEOUT_MS: u32 = 30_000;

struct ConnectionPool {
    idle: Mutex<Vec<Connection>>,
    available: Condvar,
}

/// A SQLite connection checked out of the pool. Dereferences to
/// `rusqlite::Connection`, so call sites keep using it exactly like
/// the old `MutexGuard<Connection>`. On drop the connection returns
/// to the pool; if it is still inside a transaction (for example the
/// holding thread panicked mid-write) the transaction is rolled back
/// first so the next checkout starts clean.
pub struct PooledConnection {
    conn: Option<Connection>,
    pool: Arc<ConnectionPool>,
}

impl Deref for PooledConnection {
    type Target = Connection;

    fn deref(&self) -> &Connection {
        self.conn.as_ref().expect("pooled connection present")
    }
}

impl DerefMut for PooledConnection {
    fn deref_mut(&mut self) -> &mut Connection {
        self.conn.as_mut().expect("pooled connection present")
    }
}

impl Drop for PooledConnection {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            if !conn.is_autocommit() {
                let _ = conn.execute_batch("ROLLBACK;");
            }
            let mut idle = lock_recovering(&self.pool.idle);
            idle.push(conn);
            drop(idle);
            self.pool.available.notify_one();
        }
    }
}

/// What happened to the database schema when this process opened it.
/// Surfaced on `/healthz` and `/readyz` so an upgrade is visible
/// instead of silent (issue #151).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrationStatus {
    pub from_version: i64,
    pub to_version: i64,
    pub migrated: bool,
    /// File name (not full path) of the automatic pre-migration
    /// backup, when one was taken.
    pub pre_migration_backup: Option<String>,
}

#[derive(Clone)]
pub struct Database {
    pool: Arc<ConnectionPool>,
    migration: Arc<MigrationStatus>,
}

/// Genesis link for the first audit event of an organisation.
pub const AUDIT_GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Salted commitment to a piece of audit content. The salt is stored
/// beside the row while the content is retained; lawful erasure
/// deletes the salt and scrubs the content, after which the
/// commitment proves a row existed in the chain without revealing
/// (or allowing dictionary attacks against) what it said.
pub fn audit_commitment(salt: &str, content: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(salt.as_bytes());
    hasher.update([0u8]);
    hasher.update(content.as_bytes());
    hex::encode(hasher.finalize())
}

/// Hash-chain link for one audit event. Covers the previous link and
/// every immutable field plus the actor/metadata commitments, so
/// editing, deleting or reordering history breaks verification.
#[allow(clippy::too_many_arguments)]
pub fn audit_entry_hash(
    prev_hash: &str,
    id: &str,
    org_id: &str,
    entity_id: Option<&str>,
    action: &str,
    target: &str,
    at: &str,
    actor_commitment: &str,
    metadata_commitment: &str,
) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    for part in [
        prev_hash,
        id,
        org_id,
        entity_id.unwrap_or(""),
        action,
        target,
        at,
        actor_commitment,
        metadata_commitment,
    ] {
        hasher.update(part.as_bytes());
        hasher.update([0u8]);
    }
    hex::encode(hasher.finalize())
}

impl Database {
    pub fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("Failed creating DB directory: {e}"))?;
        }
        // Issue #151: an upgrade must never migrate an existing
        // installation without a backup, and a downgrade must refuse
        // visibly with the data untouched. Peek at the schema version
        // before anything writes to the file.
        let mut backup_file: Option<String> = None;
        let mut from_version = 0i64;
        let mut had_data = false;
        if path.is_file() && std::fs::metadata(path).map(|m| m.len()).unwrap_or(0) > 0 {
            let peek =
                Connection::open(path).map_err(|e| format!("Failed opening SQLite DB: {e}"))?;
            from_version = peek
                .query_row("PRAGMA user_version", [], |row| row.get(0))
                .map_err(|e| format!("Failed reading SQLite user_version: {e}"))?;
            let table_count: i64 = peek
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
                    [],
                    |row| row.get(0),
                )
                .map_err(|e| format!("Failed inspecting SQLite schema: {e}"))?;
            had_data = table_count > 0;
            if from_version > Self::CURRENT_SCHEMA_VERSION {
                return Err(format!(
                    "Database schema version {from_version} is newer than this build supports ({}); refusing to downgrade. Your data was not touched. Run the newer Sampati version, or restore a backup taken before that upgrade.",
                    Self::CURRENT_SCHEMA_VERSION
                ));
            }
            if had_data && from_version < Self::CURRENT_SCHEMA_VERSION {
                let backup_path = Self::pre_migration_backup_path(path, from_version);
                eprintln!(
                    "Sampati: upgrading database schema v{from_version} -> v{}; taking automatic pre-migration backup at {}",
                    Self::CURRENT_SCHEMA_VERSION,
                    backup_path.display()
                );
                peek.execute(
                    "VACUUM INTO ?1",
                    rusqlite::params![backup_path.to_string_lossy()],
                )
                .map_err(|e| {
                    format!(
                        "Refusing to migrate schema v{from_version} -> v{}: automatic pre-migration backup to '{}' failed ({e}). Your data was not touched; free disk space or fix permissions and restart.",
                        Self::CURRENT_SCHEMA_VERSION,
                        backup_path.display()
                    )
                })?;
                backup_file = backup_path
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string());
            }
            drop(peek);
        }
        let first = Connection::open(path).map_err(|e| format!("Failed opening SQLite DB: {e}"))?;
        let first = Self::init_conn(first).map_err(|e| match &backup_file {
            Some(name) => format!(
                "{e} Migration stopped; the pre-migration backup '{name}' beside the database holds your data as it was before the upgrade."
            ),
            None => e,
        })?;
        let mut conns = vec![first];
        for _ in 1..DB_POOL_SIZE {
            let conn = Connection::open(path)
                .map_err(|e| format!("Failed opening pooled SQLite DB: {e}"))?;
            Self::configure_conn(&conn)?;
            conns.push(conn);
        }
        let migrated = had_data && from_version < Self::CURRENT_SCHEMA_VERSION;
        let db = Self::from_connections(
            conns,
            MigrationStatus {
                from_version: if had_data {
                    from_version
                } else {
                    Self::CURRENT_SCHEMA_VERSION
                },
                to_version: Self::CURRENT_SCHEMA_VERSION,
                migrated,
                pre_migration_backup: backup_file.clone(),
            },
        );
        if migrated {
            eprintln!(
                "Sampati: database schema upgraded v{from_version} -> v{} successfully",
                Self::CURRENT_SCHEMA_VERSION
            );
            let conn = db.lock();
            if let Err(e) = conn.execute(
                "INSERT INTO migration_history (id, from_version, to_version, backup_file, applied_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![
                    uuid::Uuid::new_v4().to_string(),
                    from_version,
                    Self::CURRENT_SCHEMA_VERSION,
                    backup_file,
                    now_iso()
                ],
            ) {
                // Loud, not silent: the upgrade itself succeeded and
                // health still reports it for this process.
                eprintln!("Sampati: WARNING failed recording migration history: {e}");
            }
        }
        Ok(db)
    }

    fn pre_migration_backup_path(path: &Path, from_version: i64) -> std::path::PathBuf {
        let stamp = Utc::now().format("%Y%m%d%H%M%S");
        let stem = path
            .file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "sampati".to_string());
        let dir = path.parent().unwrap_or_else(|| Path::new("."));
        let mut candidate = dir.join(format!(
            "{stem}.pre-migration-v{from_version}-to-v{}-{stamp}.db.bak",
            Self::CURRENT_SCHEMA_VERSION
        ));
        let mut n = 1;
        while candidate.exists() {
            n += 1;
            candidate = dir.join(format!(
                "{stem}.pre-migration-v{from_version}-to-v{}-{stamp}-{n}.db.bak",
                Self::CURRENT_SCHEMA_VERSION
            ));
        }
        candidate
    }

    pub fn open_in_memory() -> Result<Self, String> {
        // A shared-cache in-memory database so every pooled connection
        // sees the same data. The name is unique per instance; the
        // database lives as long as the pool holds a connection.
        static NEXT_MEMORY_DB: AtomicU64 = AtomicU64::new(0);
        let id = NEXT_MEMORY_DB.fetch_add(1, Ordering::Relaxed);
        let uri = format!(
            "file:sampati-memory-{}-{id}?mode=memory&cache=shared",
            std::process::id()
        );
        let open_one = || {
            Connection::open_with_flags(
                &uri,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
                    | rusqlite::OpenFlags::SQLITE_OPEN_CREATE
                    | rusqlite::OpenFlags::SQLITE_OPEN_URI,
            )
            .map_err(|e| format!("Failed opening memory DB: {e}"))
        };
        let first = Self::init_conn(open_one()?)?;
        let mut conns = vec![first];
        for _ in 1..DB_POOL_SIZE {
            let conn = open_one()?;
            Self::configure_conn(&conn)?;
            conns.push(conn);
        }
        Ok(Self::from_connections(
            conns,
            MigrationStatus {
                from_version: Self::CURRENT_SCHEMA_VERSION,
                to_version: Self::CURRENT_SCHEMA_VERSION,
                migrated: false,
                pre_migration_backup: None,
            },
        ))
    }

    fn from_connections(conns: Vec<Connection>, migration: MigrationStatus) -> Self {
        Self {
            pool: Arc::new(ConnectionPool {
                idle: Mutex::new(conns),
                available: Condvar::new(),
            }),
            migration: Arc::new(migration),
        }
    }

    pub fn migration_status(&self) -> &MigrationStatus {
        &self.migration
    }

    pub fn schema_version(&self) -> Result<i64, String> {
        let conn = self.lock();
        conn.query_row("PRAGMA user_version", [], |row| row.get(0))
            .map_err(|e| format!("Failed reading SQLite user_version: {e}"))
    }

    /// Per-connection pragmas. `foreign_keys` and `busy_timeout` are
    /// connection-local in SQLite, so every pooled connection needs
    /// them, not just the first.
    fn configure_conn(conn: &Connection) -> Result<(), String> {
        conn.execute_batch(&format!(
            "PRAGMA foreign_keys = ON;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = {BUSY_TIMEOUT_MS};"
        ))
        .map_err(|e| format!("Failed configuring SQLite pragmas: {e}"))
    }

    fn init_conn(conn: Connection) -> Result<Connection, String> {
        // WAL is what makes concurrent readers possible while a write
        // is in progress; it persists in the database file.
        conn.execute_batch("PRAGMA journal_mode = WAL;")
            .map_err(|e| format!("Failed configuring SQLite pragmas: {e}"))?;
        Self::configure_conn(&conn)?;
        let current: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .map_err(|e| format!("Failed reading SQLite user_version: {e}"))?;
        if current > Self::CURRENT_SCHEMA_VERSION {
            return Err(format!(
                "Database schema version {current} is newer than this build supports ({}); refusing to downgrade. Your data was not touched. Run the newer Sampati version, or restore a backup taken before that upgrade.",
                Self::CURRENT_SCHEMA_VERSION
            ));
        }

        conn.execute_batch(SCHEMA_SQL)
            .map_err(|e| format!("Failed initializing SQLite schema: {e}"))?;
        Self::run_migrations(&conn, current)?;
        Ok(conn)
    }

    pub const CURRENT_SCHEMA_VERSION: i64 = 14;

    fn run_migrations(conn: &Connection, current: i64) -> Result<(), String> {
        if current < 1 {
            conn.execute_batch("BEGIN IMMEDIATE;")
                .map_err(|e| format!("Failed starting migration transaction: {e}"))?;
            let res = Self::migrate_installed_plugins_columns(conn).and_then(|()| {
                conn.execute_batch("PRAGMA user_version = 1;")
                    .map_err(|e| format!("Failed updating SQLite user_version to 1: {e}"))
            });
            match res {
                Ok(()) => {
                    conn.execute_batch("COMMIT;")
                        .map_err(|e| format!("Failed committing migration transaction: {e}"))?;
                }
                Err(err) => {
                    let _ = conn.execute_batch("ROLLBACK;");
                    return Err(err);
                }
            }
        }
        if current < 2 {
            conn.execute_batch("BEGIN IMMEDIATE;")
                .map_err(|e| format!("Failed starting integration migration: {e}"))?;
            let result = conn
                .execute_batch(INTEGRATION_V2_SQL)
                .and_then(|_| conn.execute_batch("PRAGMA user_version = 2;"));
            if let Err(err) = result {
                let _ = conn.execute_batch("ROLLBACK;");
                return Err(format!("Failed migrating integration tables: {err}"));
            }
            conn.execute_batch("COMMIT;")
                .map_err(|e| format!("Failed committing integration migration: {e}"))?;
        }
        if current < 3 {
            conn.execute_batch("BEGIN IMMEDIATE;")
                .map_err(|e| format!("Failed starting common-control migration: {e}"))?;
            let result = Self::migrate_manual_evidence_common_control(conn).and_then(|()| {
                conn.execute_batch("PRAGMA user_version = 3;")
                    .map_err(|e| format!("Failed updating SQLite user_version to 3: {e}"))
            });
            match result {
                Ok(()) => {
                    conn.execute_batch("COMMIT;")
                        .map_err(|e| format!("Failed committing migration transaction: {e}"))?;
                }
                Err(err) => {
                    let _ = conn.execute_batch("ROLLBACK;");
                    return Err(err);
                }
            }
        }
        if current < 4 {
            // Auto-mapping tables (review queue + plugin provenance) ship in
            // schema.sql as CREATE TABLE IF NOT EXISTS, which already ran
            // above; this step only records the version.
            conn.execute_batch("PRAGMA user_version = 4;")
                .map_err(|e| format!("Failed updating SQLite user_version to 4: {e}"))?;
        }
        if current < 5 {
            // Citation-architecture tables (framework metadata + clauses)
            // ship in schema.sql as CREATE TABLE IF NOT EXISTS, which
            // already ran above; this step only records the version.
            conn.execute_batch("PRAGMA user_version = 5;")
                .map_err(|e| format!("Failed updating SQLite user_version to 5: {e}"))?;
        }
        if current < 6 {
            // users.token_version: session generation bumped on password
            // reset/change so every older session is revoked at once.
            Self::migrate_users_token_version(conn)?;
            conn.execute_batch("PRAGMA user_version = 6;")
                .map_err(|e| format!("Failed updating SQLite user_version to 6: {e}"))?;
        }
        if current < 7 {
            // revoked_plugin_versions ships in schema.sql as CREATE TABLE IF
            // NOT EXISTS, which already ran above; record the version only.
            conn.execute_batch("PRAGMA user_version = 7;")
                .map_err(|e| format!("Failed updating SQLite user_version to 7: {e}"))?;
        }
        if current < 7 {
            // manual_evidence_uploads.attestation: the uploader's statement
            // that the document is what it claims to be. Legacy rows keep
            // '' and therefore no longer pass a control on upload alone.
            Self::migrate_manual_evidence_attestation(conn)?;
            conn.execute_batch("PRAGMA user_version = 7;")
                .map_err(|e| format!("Failed updating SQLite user_version to 7: {e}"))?;
        }
        if current < 8 {
            // entities.focus_framework: the framework chosen during setup
            // whose posture headlines the dashboard (issue #128). NULL
            // means no focus chosen; headline falls back to all frameworks.
            Self::migrate_entities_focus_framework(conn)?;
            conn.execute_batch("PRAGMA user_version = 8;")
                .map_err(|e| format!("Failed updating SQLite user_version to 8: {e}"))?;
        }
        if current < 9 {
            // Audit hash chain + salted commitments (issue #151):
            // tampering with history becomes detectable, and lawful
            // erasure can scrub personal data without breaking the
            // chain. One transaction: either the whole chain lands
            // or the database stays at v8.
            conn.execute_batch("BEGIN IMMEDIATE;")
                .map_err(|e| format!("Failed starting audit-chain migration: {e}"))?;
            let result = Self::migrate_audit_hash_chain(conn).and_then(|()| {
                conn.execute_batch("PRAGMA user_version = 9;")
                    .map_err(|e| format!("Failed updating SQLite user_version to 9: {e}"))
            });
            match result {
                Ok(()) => {
                    conn.execute_batch("COMMIT;")
                        .map_err(|e| format!("Failed committing migration transaction: {e}"))?;
                }
                Err(err) => {
                    let _ = conn.execute_batch("ROLLBACK;");
                    return Err(err);
                }
            }
        }
        if current < 10 {
            // Recorded sessions (issue #146): user_sessions ships in
            // schema.sql as CREATE TABLE IF NOT EXISTS, which already
            // ran above; record the version only. This is v10, not
            // v9: v9 is the audit hash chain (issue #151), which
            // reached Development first, so an installation already
            // on v9 must still run this step and a v10 database must
            // refuse to open under v9 code.
            conn.execute_batch("PRAGMA user_version = 10;")
                .map_err(|e| format!("Failed updating SQLite user_version to 10: {e}"))?;
        }
        if current < 11 {
            // Finding remediation workflow + applied applicability
            // answers (issue #143). New columns carry defaults, and
            // applicability_answers ships in schema.sql above; the
            // column adds are guarded so a partially upgraded database
            // can re-run this step safely. This is v11: v10 is the
            // recorded-sessions step (issue #146), which reached
            // Development first.
            conn.execute_batch("BEGIN IMMEDIATE;")
                .map_err(|e| format!("Failed starting finding-workflow migration: {e}"))?;
            let result = Self::migrate_finding_workflow(conn).and_then(|()| {
                conn.execute_batch("PRAGMA user_version = 11;")
                    .map_err(|e| format!("Failed updating SQLite user_version to 11: {e}"))
            });
            match result {
                Ok(()) => {
                    conn.execute_batch("COMMIT;")
                        .map_err(|e| format!("Failed committing migration transaction: {e}"))?;
                }
                Err(err) => {
                    let _ = conn.execute_batch("ROLLBACK;");
                    return Err(err);
                }
            }
        }
        if current < 12 {
            // installed_plugins.tree_sha256 (issue #147): whole-tree
            // integrity hash recorded at install and re-verified on sync
            // and before collection, so tampering with any plugin file
            // is detected. Existing rows keep NULL and are baselined on
            // first sync (trust on first use, surfaced as such). This is
            // v12: v11 is the finding remediation workflow (issue #143),
            // which reached Development first.
            conn.execute_batch("BEGIN IMMEDIATE;")
                .map_err(|e| format!("Failed starting plugin-integrity migration: {e}"))?;
            let result = Self::migrate_installed_plugins_tree_hash(conn).and_then(|()| {
                conn.execute_batch("PRAGMA user_version = 12;")
                    .map_err(|e| format!("Failed updating SQLite user_version to 12: {e}"))
            });
            match result {
                Ok(()) => {
                    conn.execute_batch("COMMIT;")
                        .map_err(|e| format!("Failed committing migration transaction: {e}"))?;
                }
                Err(err) => {
                    let _ = conn.execute_batch("ROLLBACK;");
                    return Err(err);
                }
            }
        }
        if current < 13 {
            // Scale foundations (issue #145): FTS5 search indexes,
            // worker retry/recovery columns and indexes, and webhook
            // events recorded only when a subscription wants them.
            // One transaction: either the whole step lands or the
            // database stays at v12. This is v13: v11 is the finding
            // remediation workflow (issue #143) and v12 the plugin
            // integrity hash (issue #147), which reached Development
            // first, so a v12 installation must still run this step
            // and a v13 database must refuse to open under older code.
            conn.execute_batch("BEGIN IMMEDIATE;")
                .map_err(|e| format!("Failed starting scale migration: {e}"))?;
            let result = Self::migrate_scale_v13(conn).and_then(|()| {
                conn.execute_batch("PRAGMA user_version = 13;")
                    .map_err(|e| format!("Failed updating SQLite user_version to 13: {e}"))
            });
            match result {
                Ok(()) => {
                    conn.execute_batch("COMMIT;")
                        .map_err(|e| format!("Failed committing migration transaction: {e}"))?;
                }
                Err(err) => {
                    let _ = conn.execute_batch("ROLLBACK;");
                    return Err(err);
                }
            }
        }
        if current < 14 {
            // Evidence expiry, soft-stale resource reconciliation and
            // mandatory review dates for risk decisions (issue #216).
            conn.execute_batch("BEGIN IMMEDIATE;")
                .map_err(|e| format!("Failed starting evidence expiry migration: {e}"))?;
            let result = Self::migrate_evidence_expiry_v14(conn).and_then(|()| {
                conn.execute_batch("PRAGMA user_version = 14;")
                    .map_err(|e| format!("Failed updating SQLite user_version to 14: {e}"))
            });
            match result {
                Ok(()) => {
                    conn.execute_batch("COMMIT;")
                        .map_err(|e| format!("Failed committing migration transaction: {e}"))?;
                }
                Err(err) => {
                    let _ = conn.execute_batch("ROLLBACK;");
                    return Err(err);
                }
            }
        }
        Ok(())
    }

    fn migrate_evidence_expiry_v14(conn: &Connection) -> Result<(), String> {
        for (table, columns) in [
            (
                "findings",
                [
                    ("evidence_expires_at", "TEXT"),
                    ("decision_review_date", "TEXT"),
                    ("stale_at", "TEXT"),
                ]
                .as_slice(),
            ),
            (
                "finding_history",
                [("decision_review_date", "TEXT")].as_slice(),
            ),
            (
                "common_control_findings",
                [("evidence_expires_at", "TEXT"), ("stale_at", "TEXT")].as_slice(),
            ),
        ] {
            let mut stmt = conn
                .prepare(&format!("PRAGMA table_info({table})"))
                .map_err(|e| format!("Failed inspecting {table} columns: {e}"))?;
            let existing: std::collections::HashSet<String> = stmt
                .query_map([], |row| row.get::<_, String>(1))
                .map_err(|e| format!("Failed listing {table} columns: {e}"))?
                .filter_map(Result::ok)
                .collect();
            drop(stmt);
            for (col, decl) in columns {
                if !existing.contains(*col) {
                    conn.execute(&format!("ALTER TABLE {table} ADD COLUMN {col} {decl}"), [])
                        .map_err(|e| format!("Failed adding column '{col}' to {table}: {e}"))?;
                }
            }
        }
        conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS ix_findings_tenant_expiry
                 ON findings(org_id, entity_id, stale_at, status, evidence_expires_at);
             CREATE INDEX IF NOT EXISTS ix_cc_findings_tenant_expiry
                 ON common_control_findings(org_id, entity_id, stale_at, status, evidence_expires_at);
             CREATE TABLE IF NOT EXISTS collected_resource_inventory (
                 org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
                 entity_id TEXT NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
                 plugin_instance_id TEXT NOT NULL,
                 evidence_type TEXT NOT NULL,
                 resource_id TEXT NOT NULL,
                 last_seen_at TEXT NOT NULL,
                 active INTEGER NOT NULL DEFAULT 1,
                 PRIMARY KEY(org_id, entity_id, plugin_instance_id, evidence_type, resource_id)
             );
             CREATE INDEX IF NOT EXISTS ix_collected_resource_inventory_active
                 ON collected_resource_inventory(org_id, entity_id, evidence_type, resource_id, active);",
        )
        .map_err(|e| format!("Failed creating v14 indexes/inventory table: {e}"))?;

        Self::backfill_evidence_expiry_v14(conn)
    }

    /// Populate `evidence_expires_at` for existing `pass` rows in `findings`
    /// and `common_control_findings` so upgraded databases immediately honour
    /// read-path expiry without waiting for a manual re-evaluation.
    fn backfill_evidence_expiry_v14(conn: &Connection) -> Result<(), String> {
        let mut ctrl_stmt = conn
            .prepare("SELECT framework, control_id, max_evidence_age_hours, manual_evidence FROM controls")
            .map_err(|e| format!("Failed preparing controls backfill query: {e}"))?;
        let mut control_limits: std::collections::HashMap<(String, String), (i64, Option<i64>)> =
            std::collections::HashMap::new();
        let ctrl_rows = ctrl_stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, Option<String>>(3)?,
                ))
            })
            .map_err(|e| format!("Failed reading controls for backfill: {e}"))?;
        for row in ctrl_rows.flatten() {
            let review_days = row
                .3
                .as_deref()
                .and_then(|s| serde_json::from_str::<Value>(s).ok())
                .and_then(|v| v.get("review_interval_days").and_then(|d| d.as_i64()))
                .filter(|d| *d > 0);
            control_limits.insert((row.0, row.1), (row.2.max(1), review_days));
        }
        drop(ctrl_stmt);

        let compute_earliest_expiry = |org_id: &str,
                                       entity_id: &str,
                                       ev_ids: &[String],
                                       max_age_hours: i64,
                                       review_interval_days: Option<i64>|
         -> Option<DateTime<Utc>> {
            let mut earliest: Option<DateTime<Utc>> = None;
            for ev_id in ev_ids {
                let exp = if let Some(manual_id) = ev_id.strip_prefix("manual:") {
                    conn.query_row(
                        "SELECT expires_at, created_at FROM manual_evidence_uploads
                         WHERE id = ?1 AND org_id = ?2 AND entity_id = ?3",
                        rusqlite::params![manual_id, org_id, entity_id],
                        |r| Ok((parse_opt_dt(r.get(0)?), parse_dt(&r.get::<_, String>(1)?))),
                    )
                    .ok()
                    .and_then(|(exp_opt, created)| {
                        let exp = exp_opt?;
                        Some(match review_interval_days {
                            Some(days) if days > 0 => {
                                exp.min(created + chrono::Duration::days(days))
                            }
                            _ => exp,
                        })
                    })
                } else {
                    conn.query_row(
                        "SELECT collected_at FROM evidence
                         WHERE id = ?1 AND org_id = ?2 AND entity_id = ?3",
                        rusqlite::params![ev_id, org_id, entity_id],
                        |r| Ok(parse_dt(&r.get::<_, String>(0)?)),
                    )
                    .ok()
                    .map(|collected| collected + chrono::Duration::hours(max_age_hours))
                };
                if let Some(dt) = exp {
                    earliest = Some(match earliest {
                        Some(cur) => cur.min(dt),
                        None => dt,
                    });
                }
            }
            earliest
        };

        let mut f_stmt = conn
            .prepare(
                "SELECT id, org_id, entity_id, framework, control_id, evidence_ids
                 FROM findings
                 WHERE status = 'pass' AND evidence_expires_at IS NULL",
            )
            .map_err(|e| format!("Failed preparing findings backfill query: {e}"))?;
        let f_rows: Vec<(String, String, String, String, String, String)> = f_stmt
            .query_map([], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            })
            .map_err(|e| format!("Failed reading findings for backfill: {e}"))?
            .filter_map(Result::ok)
            .collect();
        drop(f_stmt);

        for (id, org_id, entity_id, framework, control_id, ev_json) in f_rows {
            let ev_ids: Vec<String> = serde_json::from_str(&ev_json).unwrap_or_default();
            let (max_age, review_days) = control_limits
                .get(&(framework, control_id))
                .copied()
                .unwrap_or((168, None));
            if let Some(exp) =
                compute_earliest_expiry(&org_id, &entity_id, &ev_ids, max_age, review_days)
            {
                conn.execute(
                    "UPDATE findings SET evidence_expires_at = ?1 WHERE id = ?2",
                    rusqlite::params![exp.to_rfc3339(), &id],
                )
                .map_err(|e| format!("Failed backfilling finding expiry: {e}"))?;
            }
        }

        let mut cc_limits: std::collections::HashMap<String, i64> =
            std::collections::HashMap::new();
        if let Ok(mut stmt) = conn.prepare("SELECT id, review_interval_days FROM common_controls")
            && let Ok(rows) =
                stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
        {
            for (id, days) in rows.flatten() {
                cc_limits.insert(id, days.max(1));
            }
        }

        let mut ccf_stmt = conn
            .prepare(
                "SELECT id, org_id, entity_id, common_control_id, evidence_ids
                 FROM common_control_findings
                 WHERE status = 'pass' AND evidence_expires_at IS NULL",
            )
            .map_err(|e| format!("Failed preparing common_control_findings backfill query: {e}"))?;
        let ccf_rows: Vec<(String, String, String, String, String)> = ccf_stmt
            .query_map([], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })
            .map_err(|e| format!("Failed reading common_control_findings for backfill: {e}"))?
            .filter_map(Result::ok)
            .collect();
        drop(ccf_stmt);

        for (id, org_id, entity_id, cc_id, ev_json) in ccf_rows {
            let ev_ids: Vec<String> = serde_json::from_str(&ev_json).unwrap_or_default();
            let review_days = cc_limits.get(&cc_id).copied().unwrap_or(365);
            let max_age_hours = review_days.saturating_mul(24).max(24);
            if let Some(exp) = compute_earliest_expiry(
                &org_id,
                &entity_id,
                &ev_ids,
                max_age_hours,
                Some(review_days),
            ) {
                conn.execute(
                    "UPDATE common_control_findings SET evidence_expires_at = ?1 WHERE id = ?2",
                    rusqlite::params![exp.to_rfc3339(), &id],
                )
                .map_err(|e| format!("Failed backfilling common control finding expiry: {e}"))?;
            }
        }

        Ok(())
    }

    fn migrate_finding_workflow(conn: &Connection) -> Result<(), String> {
        for (table, columns) in [
            (
                "findings",
                [
                    ("due_date", "TEXT"),
                    ("remediation_status", "TEXT NOT NULL DEFAULT 'open'"),
                    ("remediation_reason", "TEXT NOT NULL DEFAULT ''"),
                ]
                .as_slice(),
            ),
            (
                "finding_history",
                [
                    ("note", "TEXT NOT NULL DEFAULT ''"),
                    ("remediation_status", "TEXT"),
                    ("due_date", "TEXT"),
                ]
                .as_slice(),
            ),
        ] {
            let mut stmt = conn
                .prepare(&format!("PRAGMA table_info({table})"))
                .map_err(|e| format!("Failed inspecting {table} columns: {e}"))?;
            let existing: std::collections::HashSet<String> = stmt
                .query_map([], |row| row.get::<_, String>(1))
                .map_err(|e| format!("Failed listing {table} columns: {e}"))?
                .filter_map(Result::ok)
                .collect();
            drop(stmt);
            for (col, decl) in columns {
                if !existing.contains(*col) {
                    conn.execute(&format!("ALTER TABLE {table} ADD COLUMN {col} {decl}"), [])
                        .map_err(|e| format!("Failed adding column '{col}' to {table}: {e}"))?;
                }
            }
        }
        Ok(())
    }

    fn migrate_installed_plugins_tree_hash(conn: &Connection) -> Result<(), String> {
        let mut stmt = conn
            .prepare("PRAGMA table_info(installed_plugins)")
            .map_err(|e| format!("Failed inspecting installed_plugins columns: {e}"))?;
        let existing: std::collections::HashSet<String> = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(|e| format!("Failed listing installed_plugins columns: {e}"))?
            .filter_map(Result::ok)
            .collect();
        drop(stmt);
        if !existing.contains("tree_sha256") {
            conn.execute(
                "ALTER TABLE installed_plugins ADD COLUMN tree_sha256 TEXT",
                [],
            )
            .map_err(|e| format!("Failed adding tree_sha256 to installed_plugins: {e}"))?;
        }
        Ok(())
    }

    fn migrate_scale_v13(conn: &Connection) -> Result<(), String> {
        // job_runs gains retry/recovery columns. Fresh installs already
        // have them from schema.sql; older databases gain them here,
        // before scale_v13.sql indexes them.
        let mut stmt = conn
            .prepare("PRAGMA table_info(job_runs)")
            .map_err(|e| format!("Failed inspecting job_runs columns: {e}"))?;
        let existing: std::collections::HashSet<String> = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(|e| format!("Failed listing job_runs columns: {e}"))?
            .filter_map(Result::ok)
            .collect();
        drop(stmt);
        for col in ["next_attempt_at", "heartbeat_at"] {
            if !existing.contains(col) {
                conn.execute_batch(&format!("ALTER TABLE job_runs ADD COLUMN {col} TEXT;"))
                    .map_err(|e| format!("Failed adding job_runs.{col}: {e}"))?;
            }
        }
        conn.execute_batch(SCALE_V13_SQL)
            .map_err(|e| format!("Failed applying scale migration: {e}"))
    }

    fn migrate_audit_hash_chain(conn: &Connection) -> Result<(), String> {
        let mut stmt = conn
            .prepare("PRAGMA table_info(audit_events)")
            .map_err(|e| format!("Failed inspecting audit_events columns: {e}"))?;
        let existing: std::collections::HashSet<String> = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(|e| format!("Failed listing audit_events columns: {e}"))?
            .filter_map(Result::ok)
            .collect();
        drop(stmt);
        for col in [
            "prev_hash",
            "entry_hash",
            "actor_commitment",
            "actor_salt",
            "metadata_commitment",
            "metadata_salt",
        ] {
            if !existing.contains(col) {
                conn.execute(
                    &format!("ALTER TABLE audit_events ADD COLUMN {col} TEXT"),
                    [],
                )
                .map_err(|e| format!("Failed adding column '{col}' to audit_events: {e}"))?;
            }
        }
        // Backfill needs UPDATEs, which the immutability trigger
        // blocks; drop it for the backfill and recreate it with the
        // narrow lawful-erasure redaction exception.
        conn.execute_batch("DROP TRIGGER IF EXISTS trg_audit_events_no_update;")
            .map_err(|e| format!("Failed replacing audit immutability trigger: {e}"))?;
        // (rowid, id, org, entity, actor, action, target, metadata, at)
        type AuditRow = (
            i64,
            String,
            String,
            Option<String>,
            String,
            String,
            String,
            String,
            String,
        );
        let rows: Vec<AuditRow> = {
            let mut stmt = conn
                .prepare(
                    "SELECT rowid, id, org_id, entity_id, actor, action, target, metadata_json, at
                     FROM audit_events ORDER BY rowid ASC",
                )
                .map_err(|e| format!("Failed reading audit history for chaining: {e}"))?;
            let mapped = stmt
                .query_map([], |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                        row.get(7)?,
                        row.get(8)?,
                    ))
                })
                .map_err(|e| format!("Failed reading audit history for chaining: {e}"))?;
            mapped
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("Failed reading audit history for chaining: {e}"))?
        };
        let mut heads: std::collections::HashMap<String, String> = std::collections::HashMap::new();
        for (rowid, id, org_id, entity_id, actor, action, target, metadata, at) in rows {
            let prev = heads
                .get(&org_id)
                .cloned()
                .unwrap_or_else(|| AUDIT_GENESIS_HASH.to_string());
            let actor_salt = uuid::Uuid::new_v4().to_string();
            let metadata_salt = uuid::Uuid::new_v4().to_string();
            let actor_commitment = audit_commitment(&actor_salt, &actor);
            let metadata_commitment = audit_commitment(&metadata_salt, &metadata);
            let entry = audit_entry_hash(
                &prev,
                &id,
                &org_id,
                entity_id.as_deref(),
                &action,
                &target,
                &at,
                &actor_commitment,
                &metadata_commitment,
            );
            conn.execute(
                "UPDATE audit_events SET prev_hash = ?1, entry_hash = ?2,
                        actor_commitment = ?3, actor_salt = ?4,
                        metadata_commitment = ?5, metadata_salt = ?6
                 WHERE rowid = ?7",
                rusqlite::params![
                    prev,
                    entry,
                    actor_commitment,
                    actor_salt,
                    metadata_commitment,
                    metadata_salt,
                    rowid
                ],
            )
            .map_err(|e| format!("Failed chaining audit event {id}: {e}"))?;
            heads.insert(org_id, entry);
        }
        conn.execute_batch(
            "CREATE UNIQUE INDEX IF NOT EXISTS ix_audit_events_entry_hash
                 ON audit_events(entry_hash) WHERE entry_hash IS NOT NULL;
             CREATE UNIQUE INDEX IF NOT EXISTS ix_audit_events_org_prev
                 ON audit_events(org_id, prev_hash) WHERE prev_hash IS NOT NULL;",
        )
        .map_err(|e| format!("Failed indexing audit hash chain: {e}"))?;
        conn.execute_batch(AUDIT_NO_UPDATE_TRIGGER_SQL)
            .map_err(|e| format!("Failed recreating audit immutability trigger: {e}"))?;
        Ok(())
    }

    fn migrate_entities_focus_framework(conn: &Connection) -> Result<(), String> {
        let mut stmt = conn
            .prepare("PRAGMA table_info(entities)")
            .map_err(|e| format!("Failed inspecting entities columns: {e}"))?;
        let existing: std::collections::HashSet<String> = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(|e| format!("Failed listing entities columns: {e}"))?
            .filter_map(Result::ok)
            .collect();
        drop(stmt);
        if !existing.contains("focus_framework") {
            conn.execute("ALTER TABLE entities ADD COLUMN focus_framework TEXT", [])
                .map_err(|e| format!("Failed adding entities.focus_framework: {e}"))?;
        }
        Ok(())
    }

    fn migrate_manual_evidence_attestation(conn: &Connection) -> Result<(), String> {
        let mut stmt = conn
            .prepare("PRAGMA table_info(manual_evidence_uploads)")
            .map_err(|e| format!("Failed inspecting manual_evidence_uploads columns: {e}"))?;
        let existing: std::collections::HashSet<String> = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(|e| format!("Failed listing manual_evidence_uploads columns: {e}"))?
            .filter_map(Result::ok)
            .collect();
        drop(stmt);
        if !existing.contains("attestation") {
            conn.execute(
                "ALTER TABLE manual_evidence_uploads ADD COLUMN attestation TEXT NOT NULL DEFAULT ''",
                [],
            )
            .map_err(|e| format!("Failed adding attestation to manual_evidence_uploads: {e}"))?;
        }
        Ok(())
    }

    fn migrate_users_token_version(conn: &Connection) -> Result<(), String> {
        let mut stmt = conn
            .prepare("PRAGMA table_info(users)")
            .map_err(|e| format!("Failed inspecting users columns: {e}"))?;
        let existing: std::collections::HashSet<String> = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(|e| format!("Failed listing users columns: {e}"))?
            .filter_map(Result::ok)
            .collect();
        drop(stmt);
        if !existing.contains("token_version") {
            conn.execute(
                "ALTER TABLE users ADD COLUMN token_version INTEGER NOT NULL DEFAULT 0",
                [],
            )
            .map_err(|e| format!("Failed adding token_version to users: {e}"))?;
        }
        Ok(())
    }

    /// Manual evidence may be uploaded once against a common control instead
    /// of (or as well as) a single framework requirement.
    fn migrate_manual_evidence_common_control(conn: &Connection) -> Result<(), String> {
        let mut stmt = conn
            .prepare("PRAGMA table_info(manual_evidence_uploads)")
            .map_err(|e| format!("Failed inspecting manual_evidence_uploads columns: {e}"))?;
        let existing: std::collections::HashSet<String> = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(|e| format!("Failed listing manual_evidence_uploads columns: {e}"))?
            .filter_map(Result::ok)
            .collect();
        drop(stmt);
        if !existing.contains("common_control_id") {
            conn.execute(
                "ALTER TABLE manual_evidence_uploads ADD COLUMN common_control_id TEXT",
                [],
            )
            .map_err(|e| {
                format!("Failed adding common_control_id to manual_evidence_uploads: {e}")
            })?;
        }
        conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS ix_manual_evidence_tenant_common
             ON manual_evidence_uploads(org_id, entity_id, common_control_id);",
        )
        .map_err(|e| format!("Failed indexing manual evidence common control: {e}"))?;
        Ok(())
    }

    fn migrate_installed_plugins_columns(conn: &Connection) -> Result<(), String> {
        let mut stmt = conn
            .prepare("PRAGMA table_info(installed_plugins)")
            .map_err(|e| format!("Failed inspecting installed_plugins columns: {e}"))?;
        let existing: std::collections::HashSet<String> = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(|e| format!("Failed listing installed_plugins columns: {e}"))?
            .filter_map(Result::ok)
            .collect();
        for col in [
            "repository_url",
            "commit_sha",
            "artifact_sha256",
            "manifest_sha256",
            "verified_by",
            "verified_at",
        ] {
            if !existing.contains(col) {
                conn.execute(
                    &format!("ALTER TABLE installed_plugins ADD COLUMN {col} TEXT"),
                    [],
                )
                .map_err(|e| format!("Failed adding column '{col}' to installed_plugins: {e}"))?;
            }
        }
        Ok(())
    }

    /// Check a connection out of the pool, waiting only if every
    /// pooled connection is currently in use. The returned guard
    /// dereferences to `Connection` and returns the connection to
    /// the pool on drop. A poisoned pool lock is recovered rather
    /// than crashing the process.
    pub fn lock(&self) -> PooledConnection {
        let mut idle = lock_recovering(&self.pool.idle);
        loop {
            if let Some(conn) = idle.pop() {
                return PooledConnection {
                    conn: Some(conn),
                    pool: Arc::clone(&self.pool),
                };
            }
            idle = match self.pool.available.wait(idle) {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
        }
    }

    /// Number of connections in the pool (for diagnostics/tests).
    pub fn pool_size(&self) -> usize {
        DB_POOL_SIZE
    }

    pub fn ping(&self) -> Result<(), String> {
        let conn = self.lock();
        conn.query_row("SELECT 1", [], |_row| Ok(()))
            .map_err(|e| format!("Database readiness check failed: {e}"))
    }
}

pub fn now_iso() -> String {
    Utc::now().to_rfc3339()
}

pub fn parse_dt(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s)
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now())
}

pub fn parse_opt_dt(s: Option<String>) -> Option<DateTime<Utc>> {
    s.and_then(|v| DateTime::parse_from_rfc3339(&v).ok())
        .map(|dt| dt.with_timezone(&Utc))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserRow {
    pub id: String,
    pub org_id: String,
    pub default_entity_id: String,
    pub email: String,
    pub full_name: String,
    pub password_hash: String,
    pub role: String,
    pub is_active: bool,
    pub last_login_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginInstanceRow {
    pub id: String,
    pub org_id: String,
    pub entity_id: String,
    pub plugin_id: String,
    pub plugin_version: String,
    pub display_name: String,
    pub config: Value,
    pub secret_refs: std::collections::HashMap<String, String>,
    pub schedule_cron: Option<String>,
    pub status: String,
    pub last_error: Option<String>,
    pub last_health_check_at: Option<DateTime<Utc>>,
    pub last_collected_at: Option<DateTime<Utc>>,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlRow {
    pub id: String,
    pub plugin_id: String,
    pub control_id: String,
    pub framework: String,
    pub framework_version: String,
    pub title: String,
    pub description: String,
    pub category: String,
    pub severity: String,
    pub requires: Vec<String>,
    pub max_evidence_age_hours: u32,
    pub rule: Value,
    pub manual_evidence: Option<Value>,
    pub citations: Vec<Value>,
    pub remediation: String,
    pub owner_role_hint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceRow {
    pub id: String,
    pub org_id: String,
    pub entity_id: String,
    pub plugin_instance_id: Option<String>,
    pub schema_version: String,
    pub source_plugin_id: String,
    pub evidence_type: String,
    pub resource_id: String,
    pub resource_name: String,
    pub collection_status: String,
    pub collection_error: Option<String>,
    pub raw: Value,
    pub normalized: Value,
    pub content_hash: String,
    pub supersedes_id: Option<String>,
    pub collected_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManualEvidenceRow {
    pub id: String,
    pub control_id: String,
    /// Set when the upload was made against a common control; the same
    /// evidence is then reused for every mapped framework requirement.
    #[serde(default)]
    pub common_control_id: Option<String>,
    pub title: String,
    pub document_ref: String,
    pub file_type: String,
    pub summary: String,
    /// Uploader's attestation statement. Empty on rows created before
    /// attestation was required; such rows never pass a control.
    #[serde(default)]
    pub attestation: String,
    pub content_hash: String,
    pub submitted_by: String,
    pub expires_at: Option<DateTime<Utc>>,
    pub storage_key: Option<String>,
    pub original_filename: Option<String>,
    pub mime_type: Option<String>,
    pub size_bytes: Option<i64>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FindingRow {
    pub id: String,
    pub org_id: String,
    pub entity_id: String,
    pub framework: String,
    pub framework_version: String,
    pub control_id: String,
    pub control_title: String,
    pub severity: String,
    pub resource_id: String,
    pub status: String,
    pub reason: String,
    pub remediation: String,
    pub evidence_ids: Vec<String>,
    pub details: Value,
    pub owner_user_id: Option<String>,
    pub triage_note: String,
    /// Remediation due date as YYYY-MM-DD, when one is set.
    pub due_date: Option<String>,
    /// Mandatory review date (YYYY-MM-DD) for accepted_risk and false_positive
    /// decisions. Once this date passes, the finding returns to the posture
    /// denominator until re-reviewed (issue #216).
    #[serde(default)]
    pub decision_review_date: Option<String>,
    /// open | in_progress | accepted_risk | false_positive | remediated.
    /// Separate from the evaluation `status`: a failing control can be
    /// an accepted risk, and re-evaluation never overwrites this.
    pub remediation_status: String,
    /// Why the remediation status was chosen (required for
    /// accepted_risk and false_positive).
    pub remediation_reason: String,
    /// Earliest timestamp at which backing evidence for a `pass` finding
    /// becomes stale or expired. Used on read paths so stale passes are
    /// immediately degraded to `unknown` (issue #216).
    #[serde(default)]
    pub evidence_expires_at: Option<DateTime<Utc>>,
    /// Timestamp when this finding's resource disappeared from a complete
    /// collection run (soft-stale; NULL while active).
    #[serde(default)]
    pub stale_at: Option<DateTime<Utc>>,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FindingHistoryRow {
    pub id: String,
    pub previous_status: Option<String>,
    pub new_status: String,
    pub reason: String,
    pub evidence_ids: Vec<String>,
    pub actor_id: Option<String>,
    /// Triage note after this change ('' for evaluation-only rows).
    pub note: String,
    /// Remediation status after this change, when triage changed it.
    pub remediation_status: Option<String>,
    /// Due date after this change (YYYY-MM-DD), when triage set one.
    pub due_date: Option<String>,
    /// Review date after this change (YYYY-MM-DD), when triage set one for
    /// accepted_risk / false_positive.
    #[serde(default)]
    pub decision_review_date: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEventRow {
    pub id: String,
    pub org_id: String,
    pub entity_id: Option<String>,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub metadata_json: Value,
    pub at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportRow {
    pub id: String,
    pub scope: Value,
    pub format: String,
    pub status: String,
    pub created_by: String,
    pub checksum: String,
    pub row_count: i64,
    pub content: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobRunRow {
    pub id: String,
    pub job_type: String,
    pub target_id: Option<String>,
    pub idempotency_key: String,
    pub status: String,
    pub attempts: i64,
    pub result_summary: Value,
    pub error_message: Option<String>,
    pub started_at: Option<DateTime<Utc>>,
    pub finished_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_migration_upgrades_v0_to_v1() {
        let conn = Connection::open_in_memory().unwrap();
        let db = Database::from_connections(
            vec![Database::init_conn(conn).unwrap()],
            MigrationStatus {
                from_version: 0,
                to_version: Database::CURRENT_SCHEMA_VERSION,
                migrated: false,
                pre_migration_backup: None,
            },
        );
        let ver: i64 = db
            .lock()
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ver, Database::CURRENT_SCHEMA_VERSION);
    }

    fn temp_db_path(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sampati-db-pool-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("test.db")
    }

    #[test]
    fn concurrent_reads_proceed_during_long_write() {
        // Issue #130: a long write (export/reconcile/evaluation) must
        // not stall unrelated dashboard reads. WAL + pool means the
        // read below completes on another connection while the write
        // transaction is still open.
        let path = temp_db_path("concurrent-read");
        let db = Database::open(&path).unwrap();
        {
            let conn = db.lock();
            conn.execute_batch(
                "CREATE TABLE pool_probe (id INTEGER PRIMARY KEY, v TEXT);
                 INSERT INTO pool_probe (v) VALUES ('a'), ('b'), ('c');",
            )
            .unwrap();
            let mode: String = conn
                .query_row("PRAGMA journal_mode", [], |r| r.get(0))
                .unwrap();
            assert_eq!(mode.to_ascii_lowercase(), "wal");
        }
        let writer_db = db.clone();
        let writer = std::thread::spawn(move || {
            let conn = writer_db.lock();
            conn.execute_batch("BEGIN IMMEDIATE; UPDATE pool_probe SET v = v || '-x';")
                .unwrap();
            std::thread::sleep(std::time::Duration::from_millis(900));
            conn.execute_batch("COMMIT;").unwrap();
        });
        std::thread::sleep(std::time::Duration::from_millis(150));
        let start = std::time::Instant::now();
        let count: i64 = db
            .lock()
            .query_row("SELECT COUNT(*) FROM pool_probe", [], |r| r.get(0))
            .unwrap();
        let elapsed = start.elapsed();
        assert_eq!(count, 3);
        assert!(
            elapsed < std::time::Duration::from_millis(450),
            "read waited on the long write: {elapsed:?}"
        );
        writer.join().unwrap();
        let integrity: String = db
            .lock()
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .unwrap();
        assert_eq!(integrity, "ok");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn panic_while_holding_connection_recovers_and_rolls_back() {
        // Issue #130: a poisoned lock / panicking holder must not take
        // the process down or leave a half-open transaction behind.
        let db = Database::open_in_memory().unwrap();
        db.lock()
            .execute_batch("CREATE TABLE pool_probe (id INTEGER PRIMARY KEY, v TEXT);")
            .unwrap();
        let panic_db = db.clone();
        let handle = std::thread::spawn(move || {
            let conn = panic_db.lock();
            conn.execute_batch("BEGIN IMMEDIATE; INSERT INTO pool_probe (v) VALUES ('lost');")
                .unwrap();
            panic!("simulated crash mid-transaction");
        });
        assert!(handle.join().is_err());
        // Database still usable, uncommitted row rolled back.
        let count: i64 = db
            .lock()
            .query_row("SELECT COUNT(*) FROM pool_probe", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0);
        db.lock()
            .execute("INSERT INTO pool_probe (v) VALUES ('kept')", [])
            .unwrap();
        db.ping().unwrap();
    }

    #[test]
    fn poisoned_pool_lock_is_recovered() {
        let db = Database::open_in_memory().unwrap();
        let pool = Arc::clone(&db.pool);
        let handle = std::thread::spawn(move || {
            let _guard = pool.idle.lock().unwrap();
            panic!("poison the pool lock");
        });
        assert!(handle.join().is_err());
        assert!(db.pool.idle.is_poisoned());
        // Checkout still works instead of crashing the process.
        let value: i64 = db.lock().query_row("SELECT 42", [], |r| r.get(0)).unwrap();
        assert_eq!(value, 42);
    }

    #[test]
    fn concurrent_writers_and_readers_keep_integrity() {
        let path = temp_db_path("concurrent-mixed");
        let db = Database::open(&path).unwrap();
        db.lock()
            .execute_batch("CREATE TABLE pool_probe (id INTEGER PRIMARY KEY, v TEXT);")
            .unwrap();
        let mut handles = Vec::new();
        for writer in 0..4 {
            let writer_db = db.clone();
            handles.push(std::thread::spawn(move || {
                for i in 0..50 {
                    writer_db
                        .lock()
                        .execute(
                            "INSERT INTO pool_probe (v) VALUES (?1)",
                            [format!("w{writer}-{i}")],
                        )
                        .unwrap();
                }
            }));
        }
        for _ in 0..4 {
            let reader_db = db.clone();
            handles.push(std::thread::spawn(move || {
                for _ in 0..50 {
                    let _: i64 = reader_db
                        .lock()
                        .query_row("SELECT COUNT(*) FROM pool_probe", [], |r| r.get(0))
                        .unwrap();
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        let conn = db.lock();
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM pool_probe", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 200);
        let integrity: String = conn
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .unwrap();
        assert_eq!(integrity, "ok");
        drop(conn);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn test_migration_refuses_future_schema_downgrade() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA user_version = 99;").unwrap();
        let err = Database::init_conn(conn).err().unwrap_or_default();
        assert!(
            err.contains("newer than this build supports") && err.contains("99"),
            "unexpected error: {err}"
        );
    }
}
