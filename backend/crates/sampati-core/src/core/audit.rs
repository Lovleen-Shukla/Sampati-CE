// SPDX-License-Identifier: AGPL-3.0-or-later
//! Append-only, hash-chained audit log (issue #151).
//!
//! Every event links to the previous event of the same organisation
//! (`prev_hash` -> `entry_hash`), so editing, deleting or reordering
//! history breaks `verify_audit_chain`. Actor and metadata are also
//! covered by salted commitments: lawful erasure scrubs the personal
//! data and destroys the salts, leaving the chain intact and the
//! redaction itself visible (see `erase_user_personal_data` and
//! `docs/data-erasure-and-retention.md`).
//!
//! Audit writes are never silently dropped: callers propagate the
//! error (failing the operation) or log it loudly where failing
//! would mask a more important security error.

use std::sync::{Arc, RwLock};

use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use serde_json::Value;
use uuid::Uuid;

use crate::contracts::redact_secrets_value;
use crate::core::extensions::{AuditEventNotification, AuditEventObserver};
use crate::db::{AUDIT_GENESIS_HASH, audit_commitment, audit_entry_hash, now_iso};

static AUDIT_OBSERVER: RwLock<Option<Arc<dyn AuditEventObserver>>> = RwLock::new(None);

pub fn register_audit_observer(observer: Option<Arc<dyn AuditEventObserver>>) {
    if let Ok(mut guard) = AUDIT_OBSERVER.write() {
        *guard = observer;
    }
}

pub fn append_audit_event(
    conn: &Connection,
    org_id: &str,
    entity_id: Option<&str>,
    actor: &str,
    action: &str,
    target: &str,
    metadata: Value,
) -> Result<String, String> {
    let id = Uuid::new_v4().to_string();
    let redacted = redact_secrets_value(&metadata, &[]);
    let meta_str = serde_json::to_string(&redacted)
        .map_err(|e| format!("Failed serializing metadata: {e}"))?;
    let at = now_iso();
    let actor_salt = Uuid::new_v4().to_string();
    let metadata_salt = Uuid::new_v4().to_string();
    let actor_commitment = audit_commitment(&actor_salt, actor);
    let metadata_commitment = audit_commitment(&metadata_salt, &meta_str);

    // The chain head must be read and extended atomically, otherwise
    // two concurrent writers fork the chain. When the caller already
    // holds a transaction we join it; otherwise we take the write
    // lock ourselves. A unique (org_id, prev_hash) index is the
    // backstop: a fork fails loudly instead of landing silently.
    let own_txn = conn.is_autocommit();
    if own_txn {
        conn.execute_batch("BEGIN IMMEDIATE;")
            .map_err(|e| format!("Failed starting audit transaction: {e}"))?;
    }
    let insert = (|| -> Result<(), String> {
        let prev_hash: String = conn
            .query_row(
                "SELECT entry_hash FROM audit_events
                 WHERE org_id = ?1 AND entry_hash IS NOT NULL
                 ORDER BY rowid DESC LIMIT 1",
                params![org_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| format!("Failed reading audit chain head: {e}"))?
            .unwrap_or_else(|| AUDIT_GENESIS_HASH.to_string());
        let entry_hash = audit_entry_hash(
            &prev_hash,
            &id,
            org_id,
            entity_id,
            action,
            target,
            &at,
            &actor_commitment,
            &metadata_commitment,
        );
        conn.execute(
            "INSERT INTO audit_events (id, org_id, entity_id, actor, action, target, metadata_json, at,
                    prev_hash, entry_hash, actor_commitment, actor_salt, metadata_commitment, metadata_salt)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![
                &id,
                org_id,
                entity_id,
                actor,
                action,
                target,
                &meta_str,
                &at,
                &prev_hash,
                &entry_hash,
                &actor_commitment,
                &actor_salt,
                &metadata_commitment,
                &metadata_salt
            ],
        )
        .map_err(|e| format!("Failed inserting audit event: {e}"))?;
        Ok(())
    })();
    if own_txn {
        match insert {
            Ok(()) => conn
                .execute_batch("COMMIT;")
                .map_err(|e| format!("Failed committing audit event: {e}"))?,
            Err(err) => {
                let _ = conn.execute_batch("ROLLBACK;");
                return Err(err);
            }
        }
    } else {
        insert?;
    }

    if let Ok(guard) = AUDIT_OBSERVER.read()
        && let Some(ref obs) = *guard
    {
        obs.on_audit_event(&AuditEventNotification {
            id: id.clone(),
            org_id: org_id.to_string(),
            entity_id: entity_id.map(ToString::to_string),
            actor: actor.to_string(),
            action: action.to_string(),
            target: target.to_string(),
            metadata: redacted,
            at,
        });
    }

    Ok(id)
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditChainReport {
    pub org_id: String,
    pub events: usize,
    /// Events whose actor and/or metadata was lawfully erased. The
    /// chain still verifies; the content is gone by design.
    pub redacted_events: usize,
    pub head_hash: String,
    pub valid: bool,
}

/// Recompute the whole chain for one organisation. Any edited,
/// deleted, inserted or reordered event is an error naming the
/// first broken link. Erased (redacted) events verify through their
/// commitments and are counted, so unexpected redactions are
/// visible against the `privacy.erasure` events in the log.
pub fn verify_audit_chain(conn: &Connection, org_id: &str) -> Result<AuditChainReport, String> {
    let mut stmt = conn
        .prepare(
            "SELECT id, entity_id, actor, action, target, metadata_json, at,
                    prev_hash, entry_hash, actor_commitment, actor_salt,
                    metadata_commitment, metadata_salt
             FROM audit_events WHERE org_id = ?1 ORDER BY rowid ASC",
        )
        .map_err(|e| format!("Failed reading audit events: {e}"))?;
    type Row = (
        String,
        Option<String>,
        String,
        String,
        String,
        String,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    );
    let rows: Vec<Row> = stmt
        .query_map(params![org_id], |row| {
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
                row.get(9)?,
                row.get(10)?,
                row.get(11)?,
                row.get(12)?,
            ))
        })
        .map_err(|e| format!("Failed reading audit events: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("Failed reading audit events: {e}"))?;
    drop(stmt);

    let mut expected_prev = AUDIT_GENESIS_HASH.to_string();
    let mut redacted = 0usize;
    for (
        id,
        entity_id,
        actor,
        action,
        target,
        metadata,
        at,
        prev_hash,
        entry_hash,
        actor_commitment,
        actor_salt,
        metadata_commitment,
        metadata_salt,
    ) in &rows
    {
        let (Some(prev_hash), Some(entry_hash), Some(actor_commitment), Some(metadata_commitment)) =
            (prev_hash, entry_hash, actor_commitment, metadata_commitment)
        else {
            return Err(format!(
                "Audit event {id} has no hash-chain link; the log predates chaining or was tampered with"
            ));
        };
        if prev_hash != &expected_prev {
            return Err(format!(
                "Audit chain broken at event {id}: expected previous link {expected_prev}, found {prev_hash} (an event was deleted, inserted or reordered)"
            ));
        }
        let recomputed = audit_entry_hash(
            prev_hash,
            id,
            org_id,
            entity_id.as_deref(),
            action,
            target,
            at,
            actor_commitment,
            metadata_commitment,
        );
        if &recomputed != entry_hash {
            return Err(format!(
                "Audit event {id} does not match its hash; its immutable fields were edited"
            ));
        }
        let mut is_redacted = false;
        match actor_salt {
            Some(salt) => {
                if &audit_commitment(salt, actor) != actor_commitment {
                    return Err(format!(
                        "Audit event {id} actor does not match its commitment; it was edited"
                    ));
                }
            }
            None => {
                if !actor.starts_with("erased:") {
                    return Err(format!(
                        "Audit event {id} is missing its actor salt without an erasure marker"
                    ));
                }
                is_redacted = true;
            }
        }
        match metadata_salt {
            Some(salt) => {
                if &audit_commitment(salt, metadata) != metadata_commitment {
                    return Err(format!(
                        "Audit event {id} metadata does not match its commitment; it was edited"
                    ));
                }
            }
            None => {
                is_redacted = true;
            }
        }
        if is_redacted {
            redacted += 1;
        }
        expected_prev = entry_hash.clone();
    }
    Ok(AuditChainReport {
        org_id: org_id.to_string(),
        events: rows.len(),
        redacted_events: redacted,
        head_hash: expected_prev,
        valid: true,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct ErasureSummary {
    pub user_id: String,
    pub audit_events_redacted: usize,
    pub manual_evidence_rows_scrubbed: usize,
    pub export_rows_scrubbed: usize,
}

/// Lawful erasure of one user's personal data that works *with*
/// evidence/audit immutability instead of against it:
///
/// - the account is anonymised in place (id kept so evidence and
///   audit references stay meaningful), credentials destroyed,
///   sessions revoked via `token_version`;
/// - audit actor/metadata personal data is scrubbed and its salts
///   destroyed, so the hash chain still verifies and the redaction
///   is countable;
/// - `submitted_by` / `created_by` attributions are scrubbed;
/// - a `privacy.erasure` audit event records who performed it and
///   how much was scrubbed, without the erased personal data.
///
/// Evidence contents and blobs are *not* deleted: they are the
/// compliance record the organisation must retain, and may be under
/// legal hold. Backups taken before erasure still contain the data
/// until they rotate out. Both limits are documented in
/// `docs/data-erasure-and-retention.md`.
pub fn erase_user_personal_data(
    conn: &Connection,
    org_id: &str,
    target_user_id: &str,
    actor: &str,
) -> Result<ErasureSummary, String> {
    let own_txn = conn.is_autocommit();
    if own_txn {
        conn.execute_batch("BEGIN IMMEDIATE;")
            .map_err(|e| format!("Failed starting erasure transaction: {e}"))?;
    }
    let result = erase_inner(conn, org_id, target_user_id, actor);
    if own_txn {
        match result {
            Ok(summary) => {
                conn.execute_batch("COMMIT;")
                    .map_err(|e| format!("Failed committing erasure: {e}"))?;
                Ok(summary)
            }
            Err(err) => {
                let _ = conn.execute_batch("ROLLBACK;");
                Err(err)
            }
        }
    } else {
        result
    }
}

fn erase_inner(
    conn: &Connection,
    org_id: &str,
    target_user_id: &str,
    actor: &str,
) -> Result<ErasureSummary, String> {
    let (email, full_name, role, is_active): (String, String, String, i64) = conn
        .query_row(
            "SELECT email, full_name, role, is_active FROM users WHERE id = ?1 AND org_id = ?2",
            params![target_user_id, org_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()
        .map_err(|e| format!("Failed loading user for erasure: {e}"))?
        .ok_or_else(|| "User not found in this organisation".to_string())?;
    if email.ends_with("@erased.invalid") {
        return Err("This user has already been erased".to_string());
    }
    if role == "admin" && is_active != 0 {
        let other_admins: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM users
                 WHERE org_id = ?1 AND role = 'admin' AND is_active != 0 AND id != ?2",
                params![org_id, target_user_id],
                |row| row.get(0),
            )
            .map_err(|e| format!("Failed checking remaining admins: {e}"))?;
        if other_admins == 0 {
            return Err(
                "Refusing to erase the last active admin; promote another admin first".to_string(),
            );
        }
    }
    let marker = format!("erased:{target_user_id}");
    let scrub = |text: &str| -> String {
        let mut out = text.replace(&email, &marker);
        if !full_name.trim().is_empty() {
            out = out.replace(full_name.trim(), &marker);
        }
        out
    };

    // Audit rows: scrub actor and any metadata carrying the email or
    // name, destroying the salts so the commitments cannot be used
    // to recover them. Chain fields stay identical, which is exactly
    // the redaction the immutability trigger permits.
    let audit_rows: Vec<(String, String, String)> = {
        let mut stmt = conn
            .prepare(
                "SELECT id, actor, metadata_json FROM audit_events
                 WHERE org_id = ?1 AND (actor = ?2 OR metadata_json LIKE ?3 OR metadata_json LIKE ?4)",
            )
            .map_err(|e| format!("Failed finding audit rows to redact: {e}"))?;
        let mapped = stmt
            .query_map(
                params![
                    org_id,
                    email,
                    format!("%{email}%"),
                    if full_name.trim().is_empty() {
                        // Matches nothing; an empty name must not
                        // select every audit row.
                        "\u{0}no-name\u{0}".to_string()
                    } else {
                        format!("%{}%", full_name.trim())
                    }
                ],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .map_err(|e| format!("Failed finding audit rows to redact: {e}"))?;
        mapped
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("Failed finding audit rows to redact: {e}"))?
    };
    let mut audit_redacted = 0usize;
    for (id, row_actor, metadata) in &audit_rows {
        let new_actor = if row_actor == &email {
            marker.clone()
        } else {
            row_actor.clone()
        };
        let new_metadata = scrub(metadata);
        if new_actor == *row_actor && new_metadata == *metadata {
            continue;
        }
        conn.execute(
            "UPDATE audit_events
             SET actor = ?1, metadata_json = ?2,
                 actor_salt = CASE WHEN ?1 LIKE 'erased:%' THEN NULL ELSE actor_salt END,
                 metadata_salt = CASE WHEN ?2 != metadata_json THEN NULL ELSE metadata_salt END
             WHERE id = ?3",
            params![new_actor, new_metadata, id],
        )
        .map_err(|e| format!("Failed redacting audit event {id}: {e}"))?;
        audit_redacted += 1;
    }

    let manual = conn
        .execute(
            "UPDATE manual_evidence_uploads SET submitted_by = ?1
             WHERE org_id = ?2 AND submitted_by = ?3",
            params![marker, org_id, email],
        )
        .map_err(|e| format!("Failed scrubbing manual evidence attribution: {e}"))?;
    let exports = conn
        .execute(
            "UPDATE exports SET created_by = ?1 WHERE org_id = ?2 AND created_by = ?3",
            params![marker, org_id, email],
        )
        .map_err(|e| format!("Failed scrubbing export attribution: {e}"))?;
    // Finding-history and applicability attributions carry the actor
    // email too (issue #143); scrub them with the rest.
    let finding_history = conn
        .execute(
            "UPDATE finding_history SET actor_id = ?1
             WHERE org_id = ?2 AND actor_id = ?3",
            params![marker, org_id, email],
        )
        .map_err(|e| format!("Failed scrubbing finding history attribution: {e}"))?;
    let applicability = conn
        .execute(
            "UPDATE applicability_answers SET updated_by = ?1
             WHERE org_id = ?2 AND updated_by = ?3",
            params![marker, org_id, email],
        )
        .unwrap_or(0);

    // Recorded sessions carry client IP and user agent (issue
    // #146); erasure deletes them outright. The account is also
    // deactivated and its token_version bumped below, so no live
    // session survives either way.
    let sessions_deleted = conn
        .execute(
            "DELETE FROM user_sessions WHERE user_id = ?1 AND org_id = ?2",
            params![target_user_id, org_id],
        )
        .map_err(|e| format!("Failed deleting recorded sessions: {e}"))?;

    conn.execute(
        "UPDATE users SET email = ?1, full_name = 'Erased user',
                password_hash = '!', sso_subject = NULL, is_active = 0,
                token_version = token_version + 1, last_login_at = NULL,
                updated_at = ?2
         WHERE id = ?3 AND org_id = ?4",
        params![
            format!("erased-{target_user_id}@erased.invalid"),
            now_iso(),
            target_user_id,
            org_id
        ],
    )
    .map_err(|e| format!("Failed anonymising user account: {e}"))?;

    append_audit_event(
        conn,
        org_id,
        None,
        actor,
        "privacy.erasure",
        target_user_id,
        serde_json::json!({
            "audit_events_redacted": audit_redacted,
            "manual_evidence_rows_scrubbed": manual,
            "export_rows_scrubbed": exports,
            "recorded_sessions_deleted": sessions_deleted,
            "finding_history_rows_scrubbed": finding_history,
            "applicability_rows_scrubbed": applicability,
            "evidence_contents_retained": true,
        }),
    )?;

    Ok(ErasureSummary {
        user_id: target_user_id.to_string(),
        audit_events_redacted: audit_redacted,
        manual_evidence_rows_scrubbed: manual,
        export_rows_scrubbed: exports,
    })
}

/// Organisation ids in creation order (for CLI chain verification).
pub fn list_organization_ids(conn: &Connection) -> Result<Vec<String>, String> {
    let mut stmt = conn
        .prepare("SELECT id FROM organizations ORDER BY created_at")
        .map_err(|e| format!("Failed listing organisations: {e}"))?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|e| format!("Failed listing organisations: {e}"))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("Failed listing organisations: {e}"))
}

/// `(user_id, org_id)` for an email, for the local erase-user path.
pub fn find_user_by_email(
    conn: &Connection,
    email: &str,
) -> Result<Option<(String, String)>, String> {
    conn.query_row(
        "SELECT id, org_id FROM users WHERE email = ?1",
        params![email],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
    .optional()
    .map_err(|e| format!("Failed looking up user: {e}"))
}
