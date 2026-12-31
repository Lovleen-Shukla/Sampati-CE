#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Installer dry-run tests: no network, no Docker daemon, no image pulls.
# External commands the installer shells out to are stubbed on PATH.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

# 1. Syntax check every shell script in the repository.
for script in "$repo_root"/scripts/*.sh "$repo_root"/backend/docker-entrypoint.sh; do
  bash -n "$script" || fail "bash -n $script"
done
printf 'ok: bash -n clean\n'

# 2. Help documents the pinned default version, not a floating latest.
help_out="$("$repo_root/scripts/install.sh" --help)"
printf '%s' "$help_out" | grep -q 'v0.1.2-beta' || fail "help must show pinned default version"
printf 'ok: help shows pinned default\n'

# 3. Empty version is refused.
if "$repo_root/scripts/install.sh" --mode docker --version '' --yes --no-start --dir "$tmp/empty" >"$tmp/empty.log" 2>&1; then
  fail "empty --version must be refused"
fi
grep -q 'Empty --version' "$tmp/empty.log" || fail "empty-version refusal message missing"
printf 'ok: empty version refused\n'

# 4. Non-interactive dry run with stubbed docker: prints the exact pinned
#    version, writes config with a non-empty bootstrap token, pulls nothing.
stub_bin="$tmp/bin"
mkdir -p "$stub_bin"
cat >"$stub_bin/docker" <<'STUB'
#!/usr/bin/env bash
# Stub: pretend Compose v2 exists; record any pull/up attempt.
printf '%s\n' "$*" >>"$DOCKER_STUB_LOG"
if [ "${1:-}" = "compose" ] && [ "${2:-}" = "version" ]; then
  printf 'Docker Compose version v2.0.0-stub\n'
  exit 0
fi
exit 0
STUB
chmod +x "$stub_bin/docker"
export DOCKER_STUB_LOG="$tmp/docker.log"
: >"$DOCKER_STUB_LOG"

install_dir="$tmp/install"
PATH="$stub_bin:$PATH" "$repo_root/scripts/install.sh" \
  --mode docker --source pull --yes --no-start --dir "$install_dir" \
  >"$tmp/run.log" 2>&1 || { cat "$tmp/run.log" >&2; fail "dry run failed"; }

grep -q 'Installing Sampati CE version: v0.1.2-beta' "$tmp/run.log" \
  || fail "dry run must print the exact pinned version"
grep -q '^SAMPATI_VERSION=v0.1.2-beta$' "$install_dir/.env" \
  || fail ".env must record the pinned version"
token_line="$(grep '^SAMPATI_BOOTSTRAP_TOKEN=' "$install_dir/.env" || true)"
[ "${#token_line}" -gt 40 ] || fail "bootstrap token must be generated non-empty"
digest_val="$(grep '^SAMPATI_API_KEY_DIGEST_SECRET=' "$install_dir/.env" | head -n 1 | cut -d= -f2- || true)"
jwt_val="$(grep '^SAMPATI_JWT_SECRET=' "$install_dir/.env" | head -n 1 | cut -d= -f2- || true)"
[ "${#digest_val}" -ge 32 ] || fail "SAMPATI_API_KEY_DIGEST_SECRET must be at least 32 characters"
[ "$digest_val" != "$jwt_val" ] || fail "SAMPATI_API_KEY_DIGEST_SECRET must differ from SAMPATI_JWT_SECRET"
! printf '%s' "$digest_val" | grep -q 'replace-with-48-byte-random' || fail "digest secret must not use template placeholder"
if grep -Eq '(^| )pull( |$)|(^| )up( |$)' "$DOCKER_STUB_LOG"; then
  fail "dry run (--no-start) must not pull or start containers"
fi
printf 'ok: dry run prints pinned version, writes config, pulls nothing\n'

# 5. Both compose files require SAMPATI_API_KEY_DIGEST_SECRET and define frontend healthcheck.
for cf in docker-compose.yml compose.prod.yml; do
  grep -q 'SAMPATI_API_KEY_DIGEST_SECRET: \${SAMPATI_API_KEY_DIGEST_SECRET:?' "$repo_root/$cf" \
    || fail "$cf must pass and require SAMPATI_API_KEY_DIGEST_SECRET"
  grep -q 'SAMPATI_BOOTSTRAP_TOKEN: ${SAMPATI_BOOTSTRAP_TOKEN:-}' "$repo_root/$cf" \
    || fail "$cf must pass SAMPATI_BOOTSTRAP_TOKEN into the container"
  grep -q "fetch('http://127.0.0.1:3000/login')" "$repo_root/$cf" \
    || fail "$cf must define a frontend /login healthcheck"
done
printf 'ok: both compose files require SAMPATI_API_KEY_DIGEST_SECRET and frontend healthcheck\n'

# 6. Keeping an existing .env preserves existing digest secret, and fills it if missing.
existing_jwt="$(printf 'j%.0s' $(seq 1 40))"
existing_digest="$(printf 'd%.0s' $(seq 1 40))"

keep_dir="$tmp/keep"
mkdir -p "$keep_dir"
cat >"$keep_dir/.env" <<ENVEOF
SAMPATI_ENCRYPTION_KEYS=v1:existing-key
SAMPATI_JWT_SECRET=${existing_jwt}
SAMPATI_API_KEY_DIGEST_SECRET=${existing_digest}
ENVEOF
PATH="$stub_bin:$PATH" "$repo_root/scripts/install.sh" \
  --mode docker --source pull --yes --no-start --dir "$keep_dir" \
  >"$tmp/keep.log" 2>&1 || { cat "$tmp/keep.log" >&2; fail "keep existing env failed"; }
grep -q "^SAMPATI_API_KEY_DIGEST_SECRET=${existing_digest}\$" "$keep_dir/.env" \
  || fail "existing SAMPATI_API_KEY_DIGEST_SECRET must not be overwritten"

upgrade_dir="$tmp/upgrade"
mkdir -p "$upgrade_dir"
cat >"$upgrade_dir/.env" <<ENVEOF
SAMPATI_ENCRYPTION_KEYS=v1:existing-key
SAMPATI_JWT_SECRET=${existing_jwt}
ENVEOF
PATH="$stub_bin:$PATH" "$repo_root/scripts/install.sh" \
  --mode docker --source pull --yes --no-start --dir "$upgrade_dir" \
  >"$tmp/upgrade.log" 2>&1 || { cat "$tmp/upgrade.log" >&2; fail "upgrade env failed"; }
upgraded_digest="$(grep '^SAMPATI_API_KEY_DIGEST_SECRET=' "$upgrade_dir/.env" | head -n 1 | cut -d= -f2- || true)"
[ "${#upgraded_digest}" -ge 32 ] || fail "missing SAMPATI_API_KEY_DIGEST_SECRET must be generated on upgrade"
grep -q "^SAMPATI_JWT_SECRET=${existing_jwt}\$" "$upgrade_dir/.env" \
  || fail "existing SAMPATI_JWT_SECRET must stay untouched on upgrade"
printf 'ok: existing env preserves digest secret and fills it when missing\n'

# 7. Docker health check blocks success on unhealthy container and passes when healthy.
health_stub="$tmp/health-bin"
mkdir -p "$health_stub"
cat >"$health_stub/docker" <<'STUB'
#!/usr/bin/env bash
if [ "${1:-}" = "compose" ]; then
  if [ "${2:-}" = "version" ]; then
    printf 'Docker Compose version v2.0.0-stub\n'
    exit 0
  fi
  if printf '%s' "$*" | grep -q ' ps -q '; then
    printf 'deadbeef1234\n'
    exit 0
  fi
  exit 0
fi
if [ "${1:-}" = "inspect" ]; then
  printf 'running %s\n' "${STUB_HEALTH:-healthy}"
  exit 0
fi
exit 0
STUB
chmod +x "$health_stub/docker"

unhealthy_dir="$tmp/unhealthy"
if STUB_HEALTH=unhealthy PATH="$health_stub:$PATH" "$repo_root/scripts/install.sh" \
  --mode docker --source pull --yes --dir "$unhealthy_dir" >"$tmp/unhealthy.log" 2>&1; then
  fail "unhealthy container must fail installer"
fi
! grep -q 'Docker stack is running' "$tmp/unhealthy.log" \
  || fail "installer must not print success when unhealthy"

healthy_dir="$tmp/healthy"
STUB_HEALTH=healthy PATH="$health_stub:$PATH" "$repo_root/scripts/install.sh" \
  --mode docker --source pull --yes --dir "$healthy_dir" >"$tmp/healthy.log" 2>&1 \
  || { cat "$tmp/healthy.log" >&2; fail "healthy container should succeed"; }
grep -q 'Docker stack is running' "$tmp/healthy.log" \
  || fail "installer should print success once healthy"
printf 'ok: docker health check blocks unhealthy and passes healthy\n'

# 8. Explicit override is honoured and printed.
override_dir="$tmp/override"
PATH="$stub_bin:$PATH" "$repo_root/scripts/install.sh" \
  --mode docker --source pull --yes --no-start --dir "$override_dir" \
  --version v0.1.1-beta >"$tmp/override.log" 2>&1 \
  || { cat "$tmp/override.log" >&2; fail "override dry run failed"; }
grep -q 'Installing Sampati CE version: v0.1.1-beta' "$tmp/override.log" \
  || fail "explicit --version override must be printed"
grep -q '^SAMPATI_VERSION=v0.1.1-beta$' "$override_dir/.env" \
  || fail ".env must record the override version"
printf 'ok: explicit version override honoured\n'

printf 'All installer tests passed.\n'
