# Backup, restore and data export

Sampati ships one backup command, one verify command, one restore
command and one data-export command in the `sampati-ce` binary. Every
step below can be followed as written. The backup is a directory with
a manifest; verification runs before any restore, and a corrupt
backup is refused before your existing data is touched.

## What a backup contains

```
my-backup/
  manifest.json          SHA-256 and size for every file, plus a hash
                         of the manifest itself
  db/sampati.db          consistent SQLite snapshot
  evidence_blobs/...     copy of the evidence blob storage
  config/instance.json   non-secret instance metadata
```

- The database snapshot is taken with SQLite `VACUUM INTO`, so it is
  transactionally consistent and **includes committed transactions
  still in the WAL**. Copying the `.db` file by hand can silently
  miss recent data; do not do that.
- **Encryption keys are never in the backup.** Keep
  `SAMPATI_ENCRYPTION_KEYS` (and your other environment secrets)
  separately, in your password manager or secret store. A backup
  without its keys restores the database but cannot decrypt stored
  secrets.

## Back up

```sh
sampati-ce backup --out ./backups/sampati-2026-12-31
```

- `--out` must be a new or empty directory, so backups never mix.
- The database and blob locations default to
  `SAMPATI_DATABASE_PATH` / `SAMPATI_STORAGE_DIR` (or
  `./data/sampati.db` and `./data/evidence_blobs`). Override with
  `--database <path>` and `--storage-dir <path>` if your install
  differs.
- The instance may keep running; the snapshot is consistent. For a
  Docker install, run the same command inside the backend container
  (or against the mounted data volume) and copy the backup directory
  off the machine.
- Copy the whole backup directory to somewhere that is not the
  instance machine. Keep at least 7 daily and 4 weekly copies.

## Verify a backup (any time, changes nothing)

```sh
sampati-ce verify-backup --from ./backups/sampati-2026-12-31
```

This re-hashes every file against `manifest.json`. A corrupt,
missing or extra file, or an edited manifest, fails with a non-zero
exit code. Verify after copying a backup to new storage, and before
relying on an old one.

## Restore

1. Stop the instance. Restore replaces the database and evidence
   blobs; do not run it against a live server.
2. Verify first (above). If verification fails, do not proceed —
   use the previous backup.
3. Restore into a fresh install (no existing data):

   ```sh
   sampati-ce restore --from ./backups/sampati-2026-12-31
   ```

   Or replace an existing instance's data:

   ```sh
   sampati-ce restore --from ./backups/sampati-2026-12-31 --force
   ```

   Without `--force`, restore refuses to overwrite existing data.
   With `--force`, the replaced database and blobs are **kept beside
   the target** with a `.pre-restore` suffix (for example
   `data/sampati.db.pre-restore`) instead of being deleted, so a
   mistaken restore can be undone by moving them back while stopped.
   `--database` / `--storage-dir` override the target locations the
   same way as backup.
4. Start the instance with the **same `SAMPATI_ENCRYPTION_KEYS`** the
   backup was taken with.
5. Sign in, check posture and evidence counts, then take a fresh
   backup.

What restore refuses, before touching your data:

- a backup whose files do not match the manifest (tampered,
  truncated, missing or extra files, edited manifest);
- a database snapshot that fails SQLite `integrity_check`;
- a backup from a newer schema than this build supports (upgrade
  Sampati first);
- overwriting existing data without `--force`.

## Export your data (leave with it any time)

```sh
sampati-ce export-data --out ./sampati-export.json
```

Writes every table — evidence, findings, controls, organisations,
users, settings-bearing tables — as open-format JSON you can keep
outside the instance and read without Sampati. Credential material
(password hashes, encrypted-secret ciphertext, token/digest columns)
is redacted as `[redacted]`: the export is for keeping your
compliance data, not for leaking credentials. For a full restore,
use a backup plus your separately kept encryption keys.

## Test your backups

An untested backup is a hope, not a backup. The automated test suite
covers the full round trip — back up, wipe, restore, and confirm
evidence, findings and settings survive, including a transaction
still in the WAL — plus tamper detection
(`backend/crates/sampati-core/tests/backup_restore_tests.rs`). Still
do a real restore drill at least quarterly: restore the latest
backup into a scratch directory with `--database`/`--storage-dir`
pointing there, start a throwaway instance against it, and sign in.
