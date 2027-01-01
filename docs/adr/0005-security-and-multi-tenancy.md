# ADR-0005: Credential Encryption, Immutability & Subprocess Isolation

- **Status:** Accepted
- **Date:** 2026-12-26
- **Deciders:** Engineering Lead, VayuX Systems LLP

## Context

Compliance platforms store API tokens, audit trails, evidence snapshots, and sensitive organizational documents. Weak isolation or mutable evidence breaks audit defensibility.

## Decision

1. **AES-256-GCM envelope encryption:** Secrets (`encrypted_secrets`) are encrypted at rest with a versioned multi-key `KeyRing` (`SAMPATI_ENCRYPTION_KEYS`), referenced by UUID ID only in `plugin_instances.secret_refs` and `ai_provider_configs`, and rotated via `sampati-ce rotate-encryption-keys`.
2. **Database immutability:** SQLite triggers `trg_evidence_no_update`, `trg_evidence_no_delete`, `trg_audit_events_no_update`, and `trg_audit_events_no_delete` reject any attempt to alter or remove historical evidence or audit events.
3. **Subprocess execution boundary:** Child plugin processes start with `cmd.env_clear()` (retaining only `PATH` and `NODE_PATH`, plus proxy/scratch variables), canonicalized directory boundaries inside `plugin_dir`, 30-second execution deadlines with process-group cleanup, and decrypted secrets delivered exclusively for the active `TenantScope` in ephemeral stdin JSON. On Linux with Landlock ABI 4+ (kernel 6.7+) they are additionally confined by Landlock filesystem/network rules and seccomp — own directory and system runtime read-only, private scratch writes, egress only via a per-invocation proxy to manifest-declared `allowed_hosts:443`, CPU/memory/output limits — and execution is refused when Landlock network rules are unavailable. Declared permissions must be read-only. macOS/Windows native installs have no OS sandbox yet. See `docs/plugin-isolation.md`.
4. **Browser & auth security:** Argon2id passwords, HS256 JWTs with `jti` denylist (`revoked_tokens`), `HttpOnly; SameSite=Lax` cookies, CSRF `Origin` checks on unsafe cookie requests, login rate limiting (`429`), and mandatory secret/PII scrubbing.
