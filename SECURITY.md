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
- **Subprocess plugin isolation:** On Linux with Landlock ABI 4+ (kernel 6.7+), plugins execute confined by Landlock filesystem/network rules and a seccomp filter: read/execute only their own directory and system runtime files, write only to a private scratch directory, network only through a per-invocation egress proxy to manifest-declared `allowed_hosts` on port 443 (no declared hosts means no network), with CPU, memory, output-size and 30-second time limits and process-group cleanup. Declared permissions must be read-only; write/admin scopes are rejected. If Landlock network rules are unavailable on Linux, plugin execution is refused rather than run unisolated. On macOS/Windows native installs there is no OS sandbox yet — only install plugins you trust as code there, or run on Linux. Full boundary, migration note for `allowed_hosts`, and escape tests: [`docs/plugin-isolation.md`](docs/plugin-isolation.md).
- **Auth & browser hardening:** Argon2id passwords, HS256 JWTs with `jti` revocation denylist, `HttpOnly; SameSite=Lax` cookies, CSRF `Origin` checks, login brute-force rate limiting, CSV formula-injection neutralization, and strict HTTP security headers.
- **AI data handling:** Deterministic Verhoeff-checked Indian PII redaction (Aadhaar, PAN, GSTIN, email, Indian phone) runs before any outbound prompt; optional zero-egress local Ollama provider.

- **Supply chain:** GitHub Actions and base images are pinned to immutable SHAs/digests, release images are Trivy-scanned with SBOM and build-provenance attestations, and required CI/DCO/CLA checks block merging. Details and known gaps: [`docs/supply-chain.md`](docs/supply-chain.md).

See [`docs/threat-model.md`](docs/threat-model.md) for the full threat model.
