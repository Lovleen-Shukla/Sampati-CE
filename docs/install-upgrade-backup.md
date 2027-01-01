# Install, upgrade and backup

Status (issue #52): the one-command installer already exists
(`scripts/install.sh` / `scripts/install.ps1`, Docker or native, with
generated secrets and first-run admin creation via
`sampati-ce bootstrap`). This change adds the single-binary release
workflow (below) with checksums. A timed clean-machine run (under 10 minutes)
still needs to be recorded before that claim is made anywhere.

## One-command install

```bash
curl -fsSL https://raw.githubusercontent.com/VayuX-Systems/Sampati-CE/main/scripts/install.sh | bash
```

Safe defaults: secrets are generated locally, the API binds to
localhost by default, and data stays on your infrastructure.

## Single-binary artifacts

Each release tag builds `sampati-ce` for Linux x86_64, macOS arm64 and
Windows x86_64 (`.github/workflows/release-binaries.yml`), published
with a `.sha256` checksum file per artifact.

Verify before running:

```bash
sha256sum -c sampati-ce-linux-x86_64.sha256   # Linux
shasum -a 256 -c sampati-ce-macos-arm64.sha256 # macOS
```

Honest limits: the binary is the backend/CLI only — the Next.js
dashboard is installed separately (Docker or the installer script) —
and binaries are **not code-signed yet**, so the checksum (downloaded
from the same release) is the integrity check available today.

## Settings that take effect

Every documented setting in `.env.example` is passed through both Compose
files (`docker-compose.yml` and `compose.prod.yml`) to the container that
reads it. A few settings are fixed inside the Docker container by design —
the API bind address, database path, evidence storage, plugins directory and
the dashboard's internal API URL live on the Compose volumes/network — and
the installer warns by name if `.env` sets them to something else in Docker
mode (they apply to native installs; host ports are `SAMPATI_API_PORT` and
`SAMPATI_WEB_LISTEN`). Unknown `SAMPATI_*` / `NEXT_PUBLIC_*` settings also
warn by name, in the installer and at core startup, instead of being ignored
silently.

The installer only reports success after the core and dashboard health
checks pass. A failed start prints recent container logs and exits as a
failure. On success it prints the dashboard URL, where the
`SAMPATI_BOOTSTRAP_TOKEN` lives (in `.env`), where to sign in, and where the
demo workspace is.

## Upgrade

Upgrades are meant to be boring (issue #151):

1. Back up first anyway (below) — belt and braces.
2. Re-run the installer. It announces the pinned release (currently
   `v0.1.4-beta`; override with `--version <tag>` / `-Version <tag>`), updates
   `SAMPATI_VERSION` in the existing `.env` without touching secrets, pulls
   that image tag in Docker mode, and in native/Docker-build mode moves the
   installer-managed source checkout to that release tag and verifies it
   before building. Local edits in that checkout stop the upgrade instead of
   being overwritten. Running the installer from your own clone builds that
   checkout and warns when it is not the announced release.
   Manual Docker: set `SAMPATI_VERSION` in `.env` to the new tag, then
   `docker compose --env-file .env -f compose.prod.yml pull` and `up -d`.
   Native/binary: replace the binary, keep the same data directory and
   environment, restart.
3. On startup, if the database schema needs migrating, Sampati
   **automatically takes a pre-migration backup** beside the
   database (`sampati.pre-migration-v<old>-to-v<new>-<timestamp>.db.bak`),
   logs the upgrade, and records it in `migration_history`. If that
   backup cannot be taken (disk full, permissions), startup refuses
   and your data is untouched. If migration itself fails, startup
   stops and names the backup to restore from.
4. Check `/healthz` or `/readyz`: both report `version`,
   `schema_version` and the startup `migration` status including
   the pre-migration backup file name. Then sign in and confirm
   posture/evidence counts.

**Downgrades refuse visibly.** Running an older binary against a
newer database stops with a clear error and does not touch the
data. Run the newer version, or restore a backup taken before that
upgrade.

Pre-migration backups are real backups containing personal data:
include them in your backup rotation and erasure planning (see
[data-erasure-and-retention.md](data-erasure-and-retention.md)).

Native installs are controlled with `sampati-ctl
{start|stop|restart|status|logs|backup}`. Start never spawns a
duplicate, stop waits for the process to actually exit and reports
failure instead of claiming success, status verifies the recorded
process really is Sampati (a stale pid file pointing at a reused
pid is reported as stopped and is never killed), and restart does
not start a second copy if stopping failed.

## Backup

Use the shipped backup command — it takes a consistent database
snapshot (including recent WAL transactions), copies evidence blobs,
and writes a manifest with checksums:

```sh
sampati-ce backup --out ./backups/sampati-$(date +%F)
sampati-ce verify-backup --from ./backups/sampati-$(date +%F)
```

Keep the encryption keys (`SAMPATI_ENCRYPTION_KEYS`) separately — a
backup without its keys cannot decrypt stored secrets. Restore,
export and schedule guidance: [backup-restore.md](backup-restore.md).

`sampati-ctl backup` uses the same shipped backup command and tars
the result. It never copies the `.db` file by hand — recent
committed transactions can still live in the write-ahead log and
would be silently missed — and fails loudly if no consistent
snapshot is possible.

## Release workflow file (maintainer: add this file)

The automation that prepared this change does not have permission to
create files under `.github/workflows/` (GitHub returns 403 for the
app), so the workflow is included here ready to add as
`.github/workflows/release-binaries.yml`:

```yaml
name: Release Binaries

# Builds single-binary sampati-ce artifacts for Linux, macOS and Windows
# with SHA-256 checksums, and attaches them to the GitHub release on tags.
# The binary is the backend/CLI only; the Next.js dashboard is installed
# separately (Docker or scripts/install.sh). Binaries are not code-signed
# yet — verify the checksum before running.

on:
  push:
    tags:
      - "v*"
  workflow_dispatch:

permissions:
  contents: write

jobs:
  build:
    name: Build (${{ matrix.target }})
    runs-on: ${{ matrix.os }}
    strategy:
      fail-fast: false
      matrix:
        include:
          - os: ubuntu-latest
            target: x86_64-unknown-linux-gnu
            artifact: sampati-ce-linux-x86_64
            binary: sampati-ce
          - os: macos-latest
            target: aarch64-apple-darwin
            artifact: sampati-ce-macos-arm64
            binary: sampati-ce
          - os: windows-latest
            target: x86_64-pc-windows-msvc
            artifact: sampati-ce-windows-x86_64
            binary: sampati-ce.exe
    steps:
      - name: Checkout
        uses: actions/checkout@v4

      - name: Install Rust toolchain
        uses: dtolnay/rust-toolchain@stable
        with:
          targets: ${{ matrix.target }}

      - name: Cache Cargo build
        uses: Swatinem/rust-cache@v2
        with:
          workspaces: backend

      - name: Build release binary
        working-directory: backend
        run: cargo build --release --locked -p sampati-ce --target ${{ matrix.target }}

      - name: Package artifact with checksum
        shell: bash
        run: |
          set -euo pipefail
          mkdir -p dist
          cp "backend/target/${{ matrix.target }}/release/${{ matrix.binary }}" \
            "dist/${{ matrix.binary }}"
          cd dist
          if command -v sha256sum >/dev/null 2>&1; then
            sha256sum "${{ matrix.binary }}" > "${{ matrix.artifact }}.sha256"
          else
            shasum -a 256 "${{ matrix.binary }}" > "${{ matrix.artifact }}.sha256"
          fi
          cat "${{ matrix.artifact }}.sha256"

      - name: Upload workflow artifact
        uses: actions/upload-artifact@v4
        with:
          name: ${{ matrix.artifact }}
          path: dist/
          if-no-files-found: error

      - name: Attach to GitHub release (tags only)
        if: startsWith(github.ref, 'refs/tags/')
        shell: bash
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          set -euo pipefail
          cd dist
          mv "${{ matrix.binary }}" "${{ matrix.artifact }}${{ matrix.binary == 'sampati-ce.exe' && '.exe' || '' }}"
          gh release upload "${{ github.ref_name }}" \
            "${{ matrix.artifact }}"* --clobber || \
          gh release create "${{ github.ref_name }}" \
            "${{ matrix.artifact }}"* \
            --title "${{ github.ref_name }}" \
            --notes "Single-binary sampati-ce artifacts with SHA-256 checksums. Backend/CLI only; see docs/install-upgrade-backup.md."
```
