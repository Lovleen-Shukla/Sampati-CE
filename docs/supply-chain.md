# Supply chain, secrets and container hardening

This page states exactly what the build does today. If a claim is not made
here, the project does not make it anywhere else either.

## Pinned build inputs

- Every GitHub Action in `.github/workflows/` is pinned to an immutable
  commit SHA, with the release version in a trailing comment. Dependabot's
  `github-actions` ecosystem proposes bumps; nothing floats on a tag or
  branch.
- CI runners are pinned (`ubuntu-24.04`), Node.js is an exact version
  (`22.24.0`) and the Rust toolchain is an exact version (`1.100.1`).
- The companion SDK checkout in CI is pinned to a commit SHA.
- Rust dependencies build with `--locked` against `backend/Cargo.lock`;
  frontend dependencies install with `npm ci` against
  `frontend/package-lock.json`. `cargo audit`, `npm audit` (high and above)
  and the Dependency Review action gate pull requests.
- Docker base images are digest-pinned in both Dockerfiles and for Caddy in
  the compose files; Dependabot's `docker` and `docker-compose` ecosystems
  propose bumps.
- The Gitleaks secret scanner is downloaded at a pinned version and its
  tarball is verified against a pinned SHA-256 before it runs.
- Known gap: the OpenAPI validator installed with `pip` in CI is
  version-pinned, but its transitive dependencies are not hash-pinned yet.

## Image scanning, SBOM and attestation

The Docker release workflow (`.github/workflows/docker.yml`) runs on
version tags and manual dispatch:

1. Each architecture image is built and pushed by digest with Buildx SBOM
   (`sbom: true`) and SLSA provenance (`provenance: mode=max`)
   attestations attached.
2. Trivy scans each pushed digest. A fixable HIGH or CRITICAL finding in OS
   or library packages fails the job, so the multi-arch manifest tags are
   never created for a failing image. Unfixed findings are reported by the
   scan output but do not block, because no upgrade could clear them.
3. After the multi-arch manifest is created, a GitHub build-provenance
   attestation is generated for the manifest digest and pushed to the
   registry. Verify one with
   `gh attestation verify oci://ghcr.io/vayux-systems/sampati-ce:<tag> --repo VayuX-Systems/Sampati-CE`.

Build-only validation runs (`push_images: false`) do not scan or attest,
because nothing is published. Release binaries outside the container
images are not code-signed yet (see
[install, upgrade and backup](install-upgrade-backup.md)).

## Required checks

`main` and `Development` are protected by GitHub rulesets requiring the CI
jobs (Rust, frontend, compose/secret scan, production startup smoke), the
DCO sign-off check, Dependency Review, CodeQL and the CLA check. A pull
request with a failing or missing required check cannot be merged. The
record of the rulesets lives in `.github/branch-protection.json`.

## Secret handling

- Required secrets can come from the environment or from secret files:
  `SAMPATI_ENCRYPTION_KEYS`, `SAMPATI_JWT_SECRET`,
  `SAMPATI_API_KEY_DIGEST_SECRET`, `SAMPATI_BOOTSTRAP_TOKEN` and
  `SAMPATI_AI_API_KEY` each accept a matching `*_FILE` variable pointing at
  a mounted secret file. Setting both forms is an error.
- In staging/production every encryption key must carry at least 32
  characters of key material, duplicate key versions are rejected, and the
  core refuses to start when a required secret is missing.
- Secret values never appear in `Debug` output: settings, key rings and
  secret-bearing request bodies format secrets as `[redacted]` or report
  only field names.

## Container hardening

Both compose files run every service with a read-only root filesystem
(state lives in named volumes; `/tmp` and the Next.js cache are bounded
`tmpfs` mounts), all Linux capabilities dropped (Caddy re-adds only
`NET_BIND_SERVICE` to bind 80/443), `no-new-privileges`, and PID, memory
and CPU limits that can be raised through `.env`
(`SAMPATI_CORE_MEMORY_LIMIT`, `SAMPATI_WEB_MEMORY_LIMIT` and friends).
The frontend exposes a dedicated `/healthz` endpoint used by its Docker
and compose health checks; the core `/healthz` covers the API.

## Marketplace offline cache

The last successfully fetched marketplace index is cached next to the
database (`SAMPATI_MARKETPLACE_CACHE_PATH` overrides the location). When
the index cannot be fetched, the plugins page serves the cached listings
with a stale notice instead of an empty marketplace. The cache keeps the
exact registry and detached-signature bytes and re-authenticates them on
every read, cached listings pass the same commit-SHA, SHA-256 and
source-binding filter as a live fetch, revocation state is not rewritten
from a stale index, and installing a plugin still requires network access
to download and verify the archive. See
[Marketplace trust model](marketplace-trust.md) for the full chain.
