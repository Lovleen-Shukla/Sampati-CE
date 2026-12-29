# 04 — Backend API, Worker, AI & Security

## HTTP Server & Middleware (`src/api/`)

- **Router ([`api/mod.rs`](../../backend/crates/sampati-core/src/api/mod.rs)):** Axum 0.8 router enforcing `DefaultBodyLimit`, CORS preflight handling, `X-Request-ID`, Prometheus request counter tracking, and OWASP security headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, `Cache-Control: no-store` on `/v1/*`).
- **CSRF Protection (`api/middleware.rs`):** Unsafe requests (`POST`, `PUT`, `PATCH`, `DELETE`) using cookie authentication must send a matching `Origin` or `Referer` against `SAMPATI_CORS_ORIGINS`.
- **Rate Limiting (`core/rate_limit.rs`):** Sliding-window limiter per `(client_ip, email)` on `/v1/auth/login`, emitting HTTP `429` with `Retry-After` on exhaustion.
- **Audit Exports (`core/exporters.rs`, `core/pdf_report.rs`):** Shared `AuditReportData` snapshot powers framework-scoped **PDF** (`application/pdf`, pure-Rust PDF 1.4 with FlateDecode compression), **CSV** (`text/csv; charset=utf-8`, prefix-escaping formula characters `=`, `+`, `-`, `@`, `\t`, `\r` with `'` and appending `owner_name`, `citations`, `evidence_hashes`, `evidence_refs`), and backward-compatible **JSON** (`application/json; charset=utf-8`). Downloads return sanitized `Content-Disposition` filenames, `X-Content-Type-Options: nosniff`, and `x-sampati-checksum-sha256` computed over the raw downloaded bytes.

## Key API Endpoints (`/v1`)

| Domain | Endpoints |
|---|---|
| Health | `GET /healthz`, `GET /readyz`, `GET /metrics` |
| Auth & Users | `GET /v1/auth/status`, `POST /v1/auth/bootstrap`, `POST /v1/auth/login`, `POST /v1/auth/logout`, `POST /v1/auth/change-password`, `GET /v1/auth/me`, `GET/POST /v1/users`, `PATCH /v1/users/{id}` |
| Posture & Controls | `GET /v1/overview`, `GET /v1/frameworks`, `GET /v1/posture/history?from=&to=&framework=` (daily posture per framework, dates as `YYYY-MM-DD` in UTC, default last 30 days, max 366), `GET /v1/controls`, `GET /v1/controls/{control_id}` |
| Demo workspace | `GET /v1/demo`, `POST /v1/demo/start`, `POST /v1/demo/reset`, `DELETE /v1/demo`. Any other endpoint is answered by the demo workspace when the request carries `X-Sampati-Workspace: demo` and a demo session token (see below) |
| Applicability | `GET /v1/applicability/packs` (read-only pass-through of each installed compliance pack's `applicability.yaml` `pack_scope`; `scope` is `null` for packs without a sidecar) |
| Plugins | `GET /v1/plugins/catalog`, `POST /v1/plugins/sync`, `GET/POST /v1/plugins/instances`, `PATCH/DELETE /v1/plugins/instances/{id}`, `POST .../rotate-secret`, `POST .../test`, `POST .../collect?mode=auto\|sync\|queue` |
| Evidence | `GET /v1/evidence`, `GET /v1/evidence/{id}`, `GET/POST /v1/evidence/manual`, `POST /v1/evidence/manual/upload`, `GET /v1/evidence/manual/{id}/download` |
| Findings | `GET /v1/findings`, `POST /v1/findings/evaluate`, `GET/PATCH /v1/findings/{id}`, `POST /v1/findings/{id}/recheck` |
| Exports, Jobs & Audit | `GET /v1/exports`, `POST /v1/exports` (`format`: `pdf` \| `csv` \| `json`, optional `framework` and `status` scope), `GET /v1/exports/{id}/download` (binary-safe download with `Content-Disposition` and `x-sampati-checksum-sha256`), `GET /v1/jobs`, `GET /v1/audit-events` |
| Assistive AI | `GET /v1/ai/status`, `PUT /v1/ai/config`, `POST /v1/ai/redact-preview`, `POST /v1/ai/explain-finding/{id}`, `POST /v1/ai/suggest-mappings` |

## Demo Workspace (`src/core/demo.rs`, `src/api/demo.rs`)

Demo mode is a second workspace, not rows in the real one. It has its own SQLite file, blob directory and copy of the installed YAML compliance packs under `SAMPATI_DEMO_DIR`, and a second `AppState` serves it through the same route table. This is what makes it removable: `evidence` and `audit_events` are append-only, so sample rows written into the primary database could never be deleted again. Removing the demo deletes its directory and the primary database is never opened for it.

- **Seeding:** the fictional organization, its evidence and its manual documents are derived from the rules of whatever packs are installed. For each YAML control the seeder computes a field value that satisfies the rule, then breaks every fifth control per framework, marks one evidence type in eight stale and leaves one in eight uncollected. The normal evaluator produces the findings, so the `unknown` invariants hold in the demo as well. Nothing is written per framework or law, and the result is the same on every reset.
- **What is left out:** packs that run code and all platform plugins are not copied, the scheduler, Marketplace and AI provider are switched off, and no plugin code runs in the demo.
- **Sessions:** `POST /v1/demo/start` returns a token signed with a key derived for the demo, so it is rejected by the primary workspace, and a primary token is rejected by the demo. Nobody is admin in the demo: a viewer stays a viewer, everyone else is an editor.
- **Who may start it:** before first-run setup anyone who can reach the instance (the same people who could run setup). After setup a signed-in user is required; creating, resetting and removing need `editor`, and those actions are written to the primary audit log as `demo.start`, `demo.reset`, `demo.remove`.
- **Labelling:** `GET /v1/auth/status` reports `workspace: "demo"`, the organization is named "Fictional Co (demo data)", evidence carries `source_plugin_id: demo.seed` and `demo_data: true`, and exported files are named `sampati-DEMO-*`.
- **Keys and hooks:** the demo gets its own derived encryption key ring and `NoopExtensionHooks`. It never holds the primary `SAMPATI_ENCRYPTION_KEYS` and nothing that happens in it is reported to extension hooks.
- **What gets deleted:** reset and remove only delete workspace directories that demo mode created itself (each carries an owner file from the moment it is made). `SAMPATI_DEMO_DIR` is checked at startup with paths resolved: if it is the same as, contains or is inside the primary database, evidence or plugins location, demo mode is off and the endpoints answer 409.
- **Limits:** a file uploaded in the demo may be 1 MiB at most and all uploads in one demo workspace 20 MiB together; once the demo database reaches 128 MiB the workspace only accepts reads until it is reset. Seeding, resetting and removing are limited to 6 calls per 5 minutes for the instance (429 with `Retry-After`). Entering a demo that already exists is not counted.
- **Switching it off:** `SAMPATI_DEMO_MODE_ENABLED=false`.

## Background Tokio Worker (`src/worker/mod.rs`)

- Runs alongside the HTTP server inside `sampati-ce serve`, awakened via `tokio::sync::Notify` when queued jobs are inserted, plus a 60-second tick that dispatches due `plugin_instances` on 6-hourly UTC slots with idempotent keys (`sched:{instance_id}:{YYYY-MM-DD-HH}`).

## Assistive AI & Verhoeff Redactor (`src/ai/`)

- **`pii_redactor.rs`:** Masks `GSTIN`, `PAN`, Verhoeff-checksummed 12-digit `AADHAAR` numbers, `EMAIL`, and Indian mobile numbers (`PHONE_IN`) before any prompt reaches an external LLM.
- **`retrieval.rs` & `evals.rs`:** Deterministic keyword/synonym retrieval across SQLite `controls` and `framework_chunks`; verified continuously via `sampati-ce run-ai-evals` against `backend/evals/`.
