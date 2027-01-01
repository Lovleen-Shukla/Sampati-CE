# Sampati Community Edition Documentation

[Public API and webhooks](public-api.md) documents scoped keys, subscriptions, retries and signature verification.

Welcome to the documentation hub for **`sampati-ce`** ([`../README.md`](../README.md)).

- **[Engineering Handbook (`handbook/`)](handbook/README.md)** — Deep-dive guides (`01`–`07`) covering the Rust + JS/TS architecture, Docker/env setup, embedded SQLite schema & triggers, Rust API/worker/AI/security, Next.js frontend, `@sampati/sdk` + Rust SDK plugin lifecycle, and test status/roadmap.
- **[Architecture Decision Records (`adr/`)](adr/)** — `ADR-0001` through `ADR-0006` (including the [Community vs Enterprise Scope Matrix](adr/0006-community-vs-enterprise-scope.md)).
- **[OpenAPI 3.1 Schema (`openapi.json`)](openapi.json)** — Generated REST `/v1` API contract.
- **[Admin Password Recovery (`password-recovery.md`)](password-recovery.md)** — Locked out? The owner-only local reset command, session revocation, and the honest 2FA scope for this edition.
- **[Bundled Control Quality (`control-quality.md`)](control-quality.md)** — Per-pack control counts by severity and rule type for the 986 bundled controls, the severity rating rationale per framework, the companion-clause fields, and the evaluator contract (no rule field is silently ignored).
- **[Threat Model (`threat-model.md`)](threat-model.md)** — Security mitigations & local-first guarantees.
- **[Contributor & Open-Core Licensing Guide](contributor-licensing.md)** — Repo split (`AGPL-3.0-or-later` / `MIT` / `PCL`), one-way [CLA](../CONTRIBUTOR_LICENSE_AGREEMENT.md), and DCO rules.
- **[Supply Chain, Secrets and Container Hardening](supply-chain.md)** — Pinned actions and toolchains, image scanning/SBOM/attestation, required checks, secret files and compose hardening.
- **[Marketplace Trust Model](marketplace-trust.md)** — Signed registry, archive-to-source binding, approval pinning, streamed downloads, and the maintainer signing runbook.
