# Threat Model — Sampati Community Edition (v1)

Aligned with OWASP ASVS Level 2 principles for local-first self-hosted compliance tooling.

| Threat | Vector | Mitigation |
|---|---|---|
| Credential leak | Secret logged, serialized in API response, or stored in evidence JSON | Separate `encrypted_secrets` table using AES-256-GCM multi-key `KeyRing`; secret-key & token regex scrubbing (`redact_secrets_value`) across evidence, audit metadata, and subprocess errors. |
| Cross-tenant data exposure | Missing `WHERE org_id = ...` filter or manipulated resource ID | Mandatory `org_id` + `entity_id` columns scoped everywhere via typed `TenantScope { org_id, entity_id }` helper queries (`encrypted_secrets`, `plugin_instances`, `evidence`, `findings`, `exports`, `job_runs`), verified by integration tests. |
| Evidence or audit tampering | Malicious edit/delete of historical evidence or audit logs | SQLite `BEFORE UPDATE` and `BEFORE DELETE` triggers (`trg_evidence_no_*`, `trg_audit_events_no_*`) raise `ABORT` on mutation attempts; SHA-256 `content_hash` and `supersedes_id` history chain; export SHA-256 checksums. |
| External DB data egress | Sending compliance evidence over external database networks | Embedded local SQLite (`WAL`) and `LocalFilesystemStorage` keep 100% of telemetry and documents inside the local host volume. |
| False compliance pass | Platform API timeout or partial fetch silently treated as `pass` | Deterministic evaluator (`rule_evaluator.rs`) forces `unknown` whenever evidence is missing, stale, `partial`, or `error` — even clamping subprocess plugin outputs if source evidence is incomplete or stale. |
| Privilege escalation | Frontend-only role checks or tampered JWT | Axum routes enforce `admin` / `editor` / `viewer` role ranks (`Role`), Argon2id passwords, HS256 JWTs with `jti` revocation denylist (`revoked_tokens`), login rate limiting (`429`), and CSRF `Origin` checks. |
| Malicious or buggy plugin | In-process DB/filesystem access or secret leakage by third-party plugin | Plugins execute as OS child processes over stdin/stdout JSON v1 with a cleared environment. On Linux (Landlock ABI 4+, kernel 6.7+) they are confined by Landlock filesystem/network rules plus seccomp: own directory and system runtime read-only, private scratch writes, egress only via a per-invocation proxy to manifest-declared `allowed_hosts:443`, CPU/memory/output/time limits, process-group cleanup; execution is refused when Landlock network rules are unavailable. Declared permissions must be read-only. Residual risk: a plugin can misuse its own connection secrets toward its declared hosts and return false evidence; on macOS/Windows native installs there is no OS sandbox yet. See [`plugin-isolation.md`](plugin-isolation.md). |
| CSV/file injection & upload traversal | Formula payloads in exports or crafted filenames on manual upload | `neutralize_csv_cell` escapes leading `=`, `+`, `-`, `@`, `\t`, `\r`; `LocalFilesystemStorage` rejects `..`/absolute paths, enforces `max_upload_bytes` (`413`), and serves downloads with `X-Content-Type-Options: nosniff`. |
| PII egress to external LLM | Evidence or policy text containing Aadhaar/PAN/GSTIN sent to cloud LLM | Verhoeff-validated Aadhaar, PAN, GSTIN, email, and Indian phone redaction (`pii_redactor.rs`) executes deterministically before outbound LLM calls; offline retrieval works with zero external network calls. |

## Public integrations (issue 58)

| Threat | Boundary | Mitigation |
|---|---|---|
| Machine key reuse after revocation | Public `/v1/public/*` requests | 256-bit random credential, keyed digest at rest, per-request expiry and revocation checks, explicit read scopes, tenant-bound queries. |
| Finding response exposes evidence outside its scope | Public read contract | Explicit finding response fields omit nested raw evidence; evidence has a separate scope and metadata-only responses. |
| Forged or replayed webhook | Receiver boundary | Versioned HMAC over exact body bytes, event ID and attempt timestamp; receivers verify within five minutes and deduplicate stable IDs. |
| Webhook SSRF or DNS rebinding | Outbound HTTP | HTTPS default, address classification at registration and delivery, DNS pinning for the actual connection, TLS hostname verification, proxies and redirects disabled. Private HTTPS requires an operator setting. |
| Lost or duplicate delivery | SQLite outbox and remote receiver | Domain-row triggers create durable events and per-subscription deliveries in the same SQLite transaction; leased retries and stable IDs support at-least-once delivery. |
