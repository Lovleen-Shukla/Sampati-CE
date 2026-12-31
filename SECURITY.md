# Security Policy (`sampati-ce`)

Sampati is a compliance automation platform. Security vulnerabilities in Sampati itself are treated as release blockers.

## Supported Versions

| Version / Branch | Supported |
|---|---|
| `main` (`0.1.x` Community Edition — Rust + JS/TS) | Yes |
| Older prototype branches | No |

## Reporting Vulnerabilities

Please do **not** open public GitHub issues for security vulnerabilities.
Email **`contact@vayuxsystems.com`** with subject `[SECURITY] Sampati CE: <brief summary>` and include reproduction steps and impact. We aim to acknowledge reports within **48 hours**.

## Security Guarantees in Community Edition

- **Credentials at rest:** AES-256-GCM envelope encryption via multi-key `KeyRing` in `encrypted_secrets`, referenced by ID only, rotatable (`sampati-ce rotate-encryption-keys`), and scrubbed from all evidence and audit logs.
- **Local-first data custody:** Embedded SQLite (`WAL`, `PRAGMA foreign_keys = ON`) with `TenantScope { org_id, entity_id }` scoping and zero external database network connections.
- **Immutable records:** SQLite `BEFORE UPDATE` and `BEFORE DELETE` triggers block modification or deletion of `evidence` and `audit_events`.
- **Subprocess plugin execution (current boundary):** Platform and compliance plugins execute as child processes with `env_clear()`, explicit allowlisted environment variables only (`PATH`, `NODE_PATH`), path-traversal checks, and 30-second execution timeouts. They currently run under the **same OS user privileges** as the server (no OS-level filesystem/network sandbox yet), so a malicious plugin could read server-accessible files or make outbound requests — only install plugins whose source code you trust.
- **Auth & browser hardening:** Argon2id passwords, HS256 JWTs with `jti` revocation denylist, `HttpOnly; SameSite=Lax` cookies, CSRF `Origin` checks, login brute-force rate limiting, CSV formula-injection neutralization, and strict HTTP security headers.
- **AI data handling:** Deterministic Verhoeff-checked Indian PII redaction (Aadhaar, PAN, GSTIN, email, Indian phone) runs before any outbound prompt; optional zero-egress local Ollama provider.

- **Supply chain:** GitHub Actions and base images are pinned to immutable SHAs/digests, release images are Trivy-scanned with SBOM and build-provenance attestations, and required CI/DCO/CLA checks block merging. Details and known gaps: [`docs/supply-chain.md`](docs/supply-chain.md).

See [`docs/threat-model.md`](docs/threat-model.md) for the full threat model.
