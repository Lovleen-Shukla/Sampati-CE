# Data erasure, retention and the audit log

Sampati CE is local-first: your instance, your database, your
responsibility. There is no Sampati cloud copy of your data to ask
us to delete. This page states exactly what erasure does, what it
deliberately does not do, and where the limits are, so they are
known up front instead of discovered during a data-principal
request. It is operational guidance, not legal advice; your
organisation (the data fiduciary / controller) decides retention
under the DPDP Act, GDPR or whichever law applies to you.

## What the audit log records

The audit log is append-only and hash-chained per organisation:
each event links to the previous one, so editing, deleting or
reordering history is detectable. It records, among other things:

- sign-in success and failure (`auth.login`, `auth.login_failed`
  with reason and client IP; attempts rejected by the rate limiter
  before credential checking are not written, because
  unauthenticated writes at attacker-chosen volume would be a
  disk-fill vector),
- downloads (`export.download`, `evidence.manual.download`),
- assistant queries (`ai.explain_finding`, `ai.suggest_mappings`,
  `ai.redact_preview`) — with a SHA-256 and length of the query
  text, never the raw text,
- user, plugin, evidence, export and settings changes.

Audit writes are never silently dropped: the operation fails, or
the failure is logged loudly where failing would mask a more
important security error.

Verify the chain any time:

```sh
sampati-ce verify-audit            # every organisation, exit code tells the truth
# or, as an admin: GET /v1/audit-events/verify
```

Honest limit: the chain makes tampering *detectable*, not
impossible. Someone with write access to the database file can
rewrite and re-chain the whole log. For stronger evidence, record
the reported head hash outside the instance (ticket, email,
another system) on a schedule and compare it later.

## Erasing one user

Admins erase a user from the API (`POST /v1/users/{id}/erase`), or
the operator with local database access runs:

```sh
sampati-ce erase-user --email person@example.com
```

Erasure refuses to erase yourself through the API and refuses to
erase the last active admin. It then, in one transaction:

1. anonymises the account in place (email, name, password hash and
   SSO subject destroyed, account deactivated, sessions revoked and
   recorded session rows, with their client IP and user agent, deleted).
   The internal user id is kept so evidence and audit references
   stay meaningful without identifying the person;
2. redacts the person's email/name from audit actor and metadata
   and destroys the salts behind the audit commitments, so the
   hash chain still verifies, the redaction is countable in
   `verify-audit` output, and the original values cannot be
   recovered or dictionary-attacked from the commitments;
3. scrubs `submitted_by` / `created_by` attributions on manual
   evidence and exports;
4. records a `privacy.erasure` audit event (who performed it, how
   much was scrubbed) containing none of the erased data.

## What erasure does not do

- **Evidence contents and blobs are retained.** They are the
  compliance record your organisation must keep, and may be under
  legal hold. If a document itself contains personal data that
  must go, that is a records decision for your organisation:
  remove the document through your own retention process and
  record the decision; Sampati will not silently rewrite evidence
  history for you.
- **Backups are not rewritten.** Backups (including automatic
  pre-migration backups) taken before an erasure still contain the
  data until they rotate out under your backup retention. Set a
  rotation period and stick to it; an erasure is only complete
  once pre-erasure backups expire.
- **Exports already downloaded cannot be recalled.** Treat export
  files as records with their own retention.
- **The audit log keeps the fact that events happened** (action,
  target, time, and that a redaction occurred). That is the point
  of an audit log; what is removed is who the person was.

## Retention policy (enforced by the product)

The background worker prunes history once a day, in bounded batches
(at most 10,000 rows per table per run), and records a
`retention.prune` audit event per affected organisation with the
counts. Defaults can be changed per installation; `0` keeps that
history forever.

| Data | Default | Setting |
| --- | --- | --- |
| Collected evidence | 365 days | `SAMPATI_EVIDENCE_RETENTION_DAYS` |
| Finding history | 365 days | `SAMPATI_FINDING_HISTORY_RETENTION_DAYS` |
| Posture snapshots | 730 days | `SAMPATI_POSTURE_RETENTION_DAYS` |
| Finished collection jobs | 90 days | `SAMPATI_JOB_RETENTION_DAYS` |
| Exports | 90 days | fixed |
| Webhook events and terminal deliveries | 30 days | fixed |

Two deliberate exceptions:

- **The latest evidence per type and resource is never pruned**,
  however old, so current posture always has its evidence. Only
  superseded history goes.
- **Manual evidence uploads and the audit log are never pruned
  automatically.** Manual uploads are attested compliance documents
  (expiry is a control state, not a deletion rule), and the audit
  log is hash-chained, so deleting rows would break verification.
  Both are records decisions for your organisation.

Webhook events are recorded only when an enabled subscription wants
that event type, so an instance without subscribers does not
accumulate event rows at all.

Pruning bounds database growth at steady state: freed pages are
reused by new rows. The database file itself does not shrink back
unless the database was created with incremental auto-vacuum, in
which case pruning also returns freed pages to the filesystem. To
shrink an existing file after a large prune, stop the instance and
run SQLite `VACUUM` during a maintenance window (take a backup
first).

Still yours to decide and document: audit log retention, backup
rotation including pre-migration backups, and how data-principal
access/correction/erasure requests are handled and timed. Review
the `privacy.erasure` and `retention.prune` events as part of that
process.
