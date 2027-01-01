# Plugin Isolation

Installing a plugin must not hand over the whole instance. This page
states plainly what a subprocess plugin can and cannot reach, how
that is enforced, and where the boundary still ends.

## What a plugin can reach (Linux)

On Linux with Landlock ABI 4 or newer (kernel 6.7+; the Docker image
uses the host kernel), every plugin invocation
(`health_check`, `collect`, `evaluate_check`) runs confined:

- **Filesystem:** read/execute access to its own plugin directory
  (never write), the system runtime directories (`/usr`, `/lib`,
  `/bin`, …), the interpreter's `bin`/`lib` directories, a small set
  of `/etc` runtime files (TLS roots, resolver, timezone,
  passwd/group), `/dev/null`-style devices, and one private scratch
  directory (`TMPDIR`/`HOME`) it may write to. Everything else —
  the Sampati database, secret files, `.env`, other plugins'
  directories, the operator's home — is unreachable, including via
  `/proc`.
- **Network:** the only TCP connection it may open is to a
  per-invocation egress proxy on loopback. The proxy tunnels only
  `CONNECT host:443` for hostnames declared in the manifest
  `allowed_hosts`, resolves them itself, and refuses loopback,
  private, link-local and other non-public answers, so an allowed
  hostname cannot be rebound onto internal targets. Direct TCP,
  UDP (including DNS exfiltration), raw/netlink sockets and
  listening sockets are blocked. A plugin that declares no
  `allowed_hosts` gets no network access at all. Plain-HTTP egress
  is not offered; vendor APIs are HTTPS.
- **Process:** a seccomp filter blocks `ptrace`,
  `process_vm_readv/writev`, `pidfd_getfd`, mount/namespace
  creation, module loading, `setsid`/`setpgid`, privilege changes
  and signals to processes outside its own group. On Landlock
  ABI 6+ abstract Unix sockets and signals are additionally scoped
  to the plugin's own domain.
- **Environment and secrets:** the environment is cleared except
  `PATH`, `NODE_PATH`, proxy variables, scratch paths and locale.
  Decrypted secrets for its own connection and tenant are delivered
  on stdin JSON, as before; no other plugin's credentials are
  reachable.
- **Resource limits:** 30-second wall-clock timeout, CPU-time
  rlimit, 512 MB resident-memory ceiling for the whole process
  group (host-side monitor), 16 MB stdout / 256 KB stderr caps
  enforced as output arrives, 64 MB maximum single scratch file,
  256 open files, no core dumps. Timeout, cap breach or normal
  exit always kills the whole process group, including children
  the plugin spawned.

If Landlock with network rules is unavailable on Linux, plugin
execution is **refused** with an explicit error instead of silently
running unisolated. Upgrade the host kernel to 6.7+ (Landlock
ABI 4+) to run subprocess plugins.

## Declared permissions and allowed hosts

Declarations are enforced, not just displayed:

- `permissions` must be read-only. `read_only: false` and scopes
  containing a write/admin verb (`write`, `create`, `delete`,
  `admin`, `Calendars.ReadWrite`, …) are rejected at manifest
  validation.
- `allowed_hosts` entries are bare public hostnames, optionally
  with one leading `*.` single-label wildcard. `*`, wildcards over
  public suffixes (`*.com`, `*.co.in`), IP literals, loopback and
  internal names (`.local`, `.internal`, …) and duplicates are
  rejected. A `network`/`egress` permission without declared hosts
  is rejected.
- Adding a host in a plugin update is a trust change: the update
  needs the same explicit acknowledgement as new permissions, and
  the install/update dialogs list the declared hosts.
- HTTP clients must honour the standard `HTTPS_PROXY` environment
  variable (Node `fetch` does with the `NODE_USE_ENV_PROXY=1` the
  host sets; Rust `reqwest`, Go and Python `requests` do by
  default). A client that ignores the proxy simply cannot connect;
  it cannot bypass it.

**Migration:** existing platform plugins that contact vendor APIs
must add `allowed_hosts` to `manifest.yaml` (for example
`allowed_hosts: ["api.github.com"]`), and Marketplace listings must
carry the same list — an install is refused when the archive
manifest's hosts differ from the listing shown in the install
warning. Until plugins declare their hosts, their network calls
are blocked. This is deliberate: undeclared egress is exactly what
the sandbox exists to stop.

## What a plugin can still do

- Use the secrets configured for its own connection, and send data
  to its declared hosts over HTTPS. A malicious plugin can misuse
  its own vendor credentials within the read-only scopes the vendor
  granted — review unverified plugins and grant least-privilege
  vendor tokens.
- Return false evidence. Isolation bounds reach, not honesty;
  deterministic evaluation still treats missing, stale, partial or
  error evidence as `unknown`.
- Consume resources up to the stated limits for up to 30 seconds.

## Non-Linux platforms

On macOS and Windows native installs there is no OS filesystem or
network sandbox yet: plugins get the cleared environment, egress
proxy variables, timeouts and output caps, but a plugin that
ignores the proxy can still reach the network and files the backend
user can read. The install warning and the catalog API
(`plugin_sandbox` in `GET /v1/plugins/catalog`) state the actual
mode for the host. For OS-enforced isolation, run Sampati on Linux
(Docker on a Linux host, or Docker Desktop, whose VM kernel
provides Landlock).

## Verification

`backend/crates/sampati-core/tests/plugin_isolation_tests.rs`
ships a test plugin that actively tries to escape — reading the
database file, another plugin's credentials, `/proc/<pid>/environ`
and `/etc/shadow`, writing outside scratch, direct loopback TCP,
UDP, undeclared-host and plain-HTTP proxy requests — and proves
every attempt is blocked while its own secret and scratch space
work. Runaway tests cover timeout with spawned children, CPU spin,
memory growth and output flood.
