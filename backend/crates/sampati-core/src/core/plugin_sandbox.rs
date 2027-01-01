//! OS-level isolation for subprocess plugins.
//!
//! On Linux a plugin process is confined before `exec` with:
//! - Landlock filesystem rules: read/execute only its own plugin
//!   directory, the system runtime directories and the interpreter
//!   directory, plus one private scratch directory it may write to.
//!   The product database, secret files and other plugins' directories
//!   are not reachable.
//! - Landlock network rules (ABI >= 4): the only TCP port it may
//!   connect to is the per-invocation egress proxy, and it may not
//!   bind any TCP port. The proxy only tunnels `CONNECT host:443`
//!   for hosts declared in the manifest `allowed_hosts`, resolves
//!   them itself and refuses non-public addresses.
//! - Landlock scopes (ABI >= 6): abstract Unix sockets and signals
//!   are scoped to the plugin's own domain.
//! - A seccomp filter blocking ptrace/process_vm/pidfd_getfd, mount
//!   and namespace creation, module loading, datagram/raw sockets,
//!   `setsid`/`setpgid` (so the process group can always be cleaned
//!   up) and signals to processes outside its own group.
//! - Resource limits (CPU time, file size, open files, core dumps)
//!   plus a host-side memory monitor and process-group kill on
//!   timeout, output-cap or memory-cap breach (in `plugin_loader`).
//!
//! If Landlock with network rules is unavailable on Linux, plugin
//! execution is refused (fail closed) instead of silently running
//! unisolated. On non-Linux platforms only the egress proxy, cleared
//! environment, timeouts and output caps apply; there is no OS
//! filesystem/network sandbox there yet, and the install warning and
//! `sandbox_status` say so plainly.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::contracts::host_matches_allowed;
use crate::core::webhooks::allowed_ip;

/// Resource ceilings applied to one plugin invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PluginResourceLimits {
    /// Resident memory ceiling for the whole plugin process group,
    /// enforced by the host-side monitor on Linux.
    pub max_memory_bytes: u64,
    pub max_stdout_bytes: u64,
    pub max_stderr_bytes: u64,
    /// Largest single file the plugin may write (scratch space).
    pub max_file_bytes: u64,
    pub max_open_files: u64,
    /// Virtual address-space ceiling (RLIMIT_AS on Linux). Very
    /// generous because Node/V8 reserves many GiB of virtual memory
    /// (pointer-compression cage plus Wasm guard regions; Node 22
    /// fetch instantiates an llhttp Wasm module and dies with
    /// "Cannot allocate Wasm memory" under an 8 GiB ceiling). This
    /// is only a backstop against unbounded virtual allocation; the
    /// resident-memory monitor above is the tight ceiling.
    pub max_address_space_bytes: u64,
}

impl Default for PluginResourceLimits {
    fn default() -> Self {
        Self {
            max_memory_bytes: 512 * 1024 * 1024,
            max_stdout_bytes: 16 * 1024 * 1024,
            max_stderr_bytes: 256 * 1024,
            max_file_bytes: 64 * 1024 * 1024,
            max_open_files: 256,
            max_address_space_bytes: 32 * 1024 * 1024 * 1024,
        }
    }
}

/// What isolation this host can actually enforce, for the catalog API
/// and the install warning. Never claim more than the host provides.
#[derive(Debug, Clone, Serialize)]
pub struct PluginSandboxStatus {
    /// `landlock` on Linux with ABI >= 4, otherwise `proxy-only`.
    pub mode: String,
    /// True only when filesystem and network access are OS-enforced.
    pub os_enforced: bool,
    pub detail: String,
}

pub fn sandbox_status() -> PluginSandboxStatus {
    #[cfg(target_os = "linux")]
    {
        match linux::landlock_abi() {
            Ok(abi) if abi >= 4 => PluginSandboxStatus {
                mode: "landlock".to_string(),
                os_enforced: true,
                detail: format!(
                    "Plugins run in a Landlock sandbox (ABI {abi}): they can read only their own plugin directory and system runtime files, write only to a private scratch directory, and reach the network only through a proxy that allows declared allowed_hosts on port 443. CPU, memory, output-size and time limits apply."
                ),
            },
            Ok(abi) => PluginSandboxStatus {
                mode: "unavailable".to_string(),
                os_enforced: false,
                detail: format!(
                    "This Linux kernel provides Landlock ABI {abi}, but plugin network isolation needs ABI 4 or newer (kernel 6.7+). Subprocess plugins are refused on this host until the kernel is upgraded."
                ),
            },
            Err(_) => PluginSandboxStatus {
                mode: "unavailable".to_string(),
                os_enforced: false,
                detail:
                    "Landlock is not available on this Linux kernel, so subprocess plugins are refused on this host instead of running without isolation. Use a kernel with Landlock ABI 4 or newer (kernel 6.7+)."
                        .to_string(),
            },
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        PluginSandboxStatus {
            mode: "proxy-only".to_string(),
            os_enforced: false,
            detail:
                "On this platform plugins get a cleared environment, an egress proxy for declared allowed_hosts, and CPU/time/output limits, but there is no OS filesystem or network sandbox yet: a plugin runs with the same OS user privileges as the backend. Only install plugins you trust as code, or run Sampati on Linux for OS-enforced isolation."
                    .to_string(),
        }
    }
}

/// Everything prepared for one plugin invocation. Dropping it stops
/// the egress proxy and removes the scratch directory.
pub struct PreparedPluginSandbox {
    proxy_url: String,
    scratch_dir: PathBuf,
    allowed_hosts: Vec<String>,
    limits: PluginResourceLimits,
    _scratch: tempfile::TempDir,
    _proxy: EgressProxy,
    #[cfg(unix)]
    unix: unix::UnixSandbox,
}

impl PreparedPluginSandbox {
    pub fn scratch_dir(&self) -> &Path {
        &self.scratch_dir
    }

    /// Applies environment and (on Unix) the pre-exec confinement to
    /// the command. `cpu_seconds` is the CPU-time rlimit.
    pub fn apply(&self, cmd: &mut tokio::process::Command, cpu_seconds: u64) {
        cmd.env("HTTPS_PROXY", &self.proxy_url)
            .env("https_proxy", &self.proxy_url)
            .env("HTTP_PROXY", &self.proxy_url)
            .env("http_proxy", &self.proxy_url)
            .env("ALL_PROXY", &self.proxy_url)
            .env("all_proxy", &self.proxy_url)
            .env("NO_PROXY", "")
            .env("no_proxy", "")
            // Node's fetch honours proxy environment variables only
            // when this is set; other HTTP clients already do.
            .env("NODE_USE_ENV_PROXY", "1")
            .env("TMPDIR", &self.scratch_dir)
            .env("HOME", &self.scratch_dir)
            .env("XDG_CACHE_HOME", &self.scratch_dir)
            .env("XDG_CONFIG_HOME", &self.scratch_dir)
            .env("LANG", "C.UTF-8")
            .env(
                "NODE_OPTIONS",
                format!(
                    "--max-old-space-size={}",
                    (self.limits.max_memory_bytes / (1024 * 1024) * 3 / 4).max(64)
                ),
            )
            .env("SAMPATI_PLUGIN_ALLOWED_HOSTS", self.allowed_hosts.join(","));
        #[cfg(unix)]
        self.unix.apply(cmd, cpu_seconds, &self.limits);
        #[cfg(not(unix))]
        let _ = cpu_seconds;
    }
}

/// Prepares the egress proxy, scratch directory and OS confinement
/// for one invocation of the plugin in `plugin_dir` whose resolved
/// interpreter/binary is `program`.
pub async fn prepare_plugin_sandbox(
    plugin_dir: &Path,
    program: &Path,
    allowed_hosts: &[String],
    limits: PluginResourceLimits,
) -> Result<PreparedPluginSandbox, String> {
    let proxy = EgressProxy::start(allowed_hosts.to_vec()).await?;
    let scratch = tempfile::Builder::new()
        .prefix("sampati-plugin-")
        .tempdir()
        .map_err(|e| format!("Failed creating plugin scratch directory: {e}"))?;
    let scratch_dir = scratch.path().to_path_buf();
    #[cfg(unix)]
    let unix = unix::UnixSandbox::prepare(plugin_dir, program, &scratch_dir, proxy.port())?;
    #[cfg(not(unix))]
    let _ = (plugin_dir, program);
    Ok(PreparedPluginSandbox {
        proxy_url: proxy.url(),
        scratch_dir,
        allowed_hosts: allowed_hosts.to_vec(),
        limits,
        _scratch: scratch,
        _proxy: proxy,
        #[cfg(unix)]
        unix,
    })
}

/// Kills the plugin's whole process group. Plugins cannot leave the
/// group (`setsid`/`setpgid` are blocked by seccomp on Linux), so
/// this also cleans up children they spawned.
#[cfg(unix)]
pub fn kill_process_group(pid: u32) {
    // SAFETY: kill(2) with a negative pid targets the process group;
    // the plugin was made a session/group leader in pre-exec.
    unsafe {
        libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
        libc::kill(pid as libc::pid_t, libc::SIGKILL);
    }
}

#[cfg(not(unix))]
pub fn kill_process_group(_pid: u32) {}

/// Sum of resident memory of every process in the plugin's group,
/// or `None` when it cannot be measured on this platform.
#[cfg(target_os = "linux")]
pub fn process_group_rss_bytes(pgid: u32) -> Option<u64> {
    let page_size = linux::page_size();
    let mut total: u64 = 0;
    for entry in std::fs::read_dir("/proc").ok()?.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        // comm may contain spaces/parentheses; fields after the last
        // ')' start at field 3 (state). pgrp is field 5, rss field 24.
        let Some(rest) = stat.rsplit(')').next() else {
            continue;
        };
        let fields: Vec<&str> = rest.split_whitespace().collect();
        // fields[0]=state(3) fields[2]=pgrp(5) fields[21]=rss(24)
        let (Some(pgrp), Some(rss_pages)) = (fields.get(2), fields.get(21)) else {
            continue;
        };
        if pgrp.parse::<u32>().ok() != Some(pgid) {
            continue;
        }
        if let Ok(pages) = rss_pages.parse::<i64>()
            && pages > 0
        {
            total = total.saturating_add(pages as u64 * page_size);
        }
    }
    Some(total)
}

#[cfg(not(target_os = "linux"))]
pub fn process_group_rss_bytes(_pgid: u32) -> Option<u64> {
    None
}

// ---------------------------------------------------------------------------
// Egress proxy: the only network path a sandboxed plugin has.
// ---------------------------------------------------------------------------

const MAX_PROXY_HEADER_BYTES: usize = 16 * 1024;
const MAX_PROXY_BYTES_PER_DIRECTION: u64 = 64 * 1024 * 1024;
const MAX_PROXY_CONNECTIONS: usize = 64;

struct EgressProxy {
    port: u16,
    token: String,
    task: tokio::task::JoinHandle<()>,
}

impl EgressProxy {
    async fn start(allowed_hosts: Vec<String>) -> Result<Self, String> {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .map_err(|e| format!("Failed starting plugin egress proxy: {e}"))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("Failed starting plugin egress proxy: {e}"))?
            .port();
        let token = uuid::Uuid::new_v4().simple().to_string();
        let expected_auth = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("sampati:{token}"))
        );
        let allowed = Arc::new(allowed_hosts);
        let semaphore = Arc::new(Semaphore::new(MAX_PROXY_CONNECTIONS));
        let task = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { break };
                        let Ok(permit) = semaphore.clone().try_acquire_owned() else {
                            drop(stream);
                            continue;
                        };
                        let allowed = allowed.clone();
                        let expected_auth = expected_auth.clone();
                        connections.spawn(async move {
                            let _permit = permit;
                            let _ = handle_proxy_connection(stream, &allowed, &expected_auth).await;
                        });
                    }
                    Some(_) = connections.join_next(), if !connections.is_empty() => {}
                }
            }
            connections.abort_all();
        });
        Ok(Self { port, token, task })
    }

    fn port(&self) -> u16 {
        self.port
    }

    fn url(&self) -> String {
        format!("http://sampati:{}@127.0.0.1:{}", self.token, self.port)
    }
}

impl Drop for EgressProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn handle_proxy_connection(
    mut stream: TcpStream,
    allowed_hosts: &[String],
    expected_auth: &str,
) -> Result<(), String> {
    let (header, leftover) =
        tokio::time::timeout(Duration::from_secs(10), read_proxy_header(&mut stream))
            .await
            .map_err(|_| "proxy header timeout".to_string())??;
    let header_text = String::from_utf8_lossy(&header);
    let mut lines = header_text.lines();
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let authority = parts.next().unwrap_or_default();

    let mut auth_ok = false;
    for line in lines {
        if let Some((name, value)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("proxy-authorization")
            && value.trim() == expected_auth
        {
            auth_ok = true;
        }
    }
    if !auth_ok {
        return respond(&mut stream, 407, "Proxy Authentication Required").await;
    }
    if method != "CONNECT" {
        // Plain-HTTP egress is not offered: vendor APIs are HTTPS,
        // and CONNECT keeps the proxy from seeing request contents.
        return respond(&mut stream, 405, "Method Not Allowed").await;
    }
    let Some((host, port)) = parse_connect_authority(authority) else {
        return respond(&mut stream, 400, "Bad Request").await;
    };
    if port != 443 || !host_matches_allowed(&host, allowed_hosts) {
        return respond(&mut stream, 403, "Forbidden").await;
    }
    // Resolve here, never in the plugin, and refuse any answer that
    // is not a public address so an allowed hostname cannot be
    // rebound onto loopback, private or link-local targets.
    let resolved: Vec<std::net::SocketAddr> = match tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::lookup_host((host.as_str(), port)),
    )
    .await
    {
        Ok(Ok(addrs)) => addrs.take(33).collect(),
        _ => return respond(&mut stream, 502, "Bad Gateway").await,
    };
    if resolved.is_empty()
        || resolved.len() > 32
        || resolved
            .iter()
            .any(|addr| !allowed_ip(addr.ip(), false, false))
    {
        return respond(&mut stream, 403, "Forbidden").await;
    }
    let upstream = match tokio::time::timeout(
        Duration::from_secs(10),
        TcpStream::connect(resolved[0]),
    )
    .await
    {
        Ok(Ok(stream)) => stream,
        _ => return respond(&mut stream, 502, "Bad Gateway").await,
    };
    stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .map_err(|e| e.to_string())?;
    let mut upstream = upstream;
    if !leftover.is_empty() {
        upstream
            .write_all(&leftover)
            .await
            .map_err(|e| e.to_string())?;
    }
    let (client_read, mut client_write) = stream.into_split();
    let (upstream_read, mut upstream_write) = upstream.into_split();
    let mut limited_client = client_read.take(MAX_PROXY_BYTES_PER_DIRECTION);
    let mut limited_upstream = upstream_read.take(MAX_PROXY_BYTES_PER_DIRECTION);
    let to_upstream = tokio::io::copy(&mut limited_client, &mut upstream_write);
    let to_client = tokio::io::copy(&mut limited_upstream, &mut client_write);
    let _ = tokio::join!(to_upstream, to_client);
    Ok(())
}

async fn read_proxy_header(stream: &mut TcpStream) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let leftover = buf.split_off(end + 4);
            return Ok((buf, leftover));
        }
        if buf.len() > MAX_PROXY_HEADER_BYTES {
            return Err("proxy header too large".to_string());
        }
        let n = stream.read(&mut chunk).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("proxy connection closed".to_string());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn parse_connect_authority(authority: &str) -> Option<(String, u16)> {
    let (host, port) = authority.rsplit_once(':')?;
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty()
        || host.contains('/')
        || host.contains('@')
        || host.parse::<std::net::IpAddr>().is_ok()
    {
        return None;
    }
    Some((host, port.parse().ok()?))
}

async fn respond(stream: &mut TcpStream, status: u16, text: &str) -> Result<(), String> {
    let body = format!("{status} {text}\n");
    let response = format!(
        "HTTP/1.1 {status} {text}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
    Ok(())
}

// ---------------------------------------------------------------------------
// Unix pre-exec confinement (rlimits + process group everywhere,
// Landlock + seccomp on Linux).
// ---------------------------------------------------------------------------

#[cfg(unix)]
mod unix {
    use super::PluginResourceLimits;
    use std::path::Path;

    pub struct UnixSandbox {
        #[cfg(target_os = "linux")]
        linux: super::linux::LinuxSandbox,
    }

    impl UnixSandbox {
        pub fn prepare(
            plugin_dir: &Path,
            program: &Path,
            scratch_dir: &Path,
            proxy_port: u16,
        ) -> Result<Self, String> {
            #[cfg(target_os = "linux")]
            {
                Ok(Self {
                    linux: super::linux::LinuxSandbox::prepare(
                        plugin_dir,
                        program,
                        scratch_dir,
                        proxy_port,
                    )?,
                })
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (plugin_dir, program, scratch_dir, proxy_port);
                Ok(Self {})
            }
        }

        pub fn apply(
            &self,
            cmd: &mut tokio::process::Command,
            cpu_seconds: u64,
            limits: &PluginResourceLimits,
        ) {
            let limits = *limits;
            #[cfg(target_os = "linux")]
            let linux = self.linux.clone_for_child();
            // SAFETY: the closure runs in the forked child before
            // exec. It only calls async-signal-safe libc functions
            // on data prepared before the fork; it does not allocate
            // (the seccomp program and Landlock ruleset are built in
            // the parent, only two constants are patched in place).
            unsafe {
                cmd.pre_exec(move || {
                    if libc::setsid() < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    set_limit(libc::RLIMIT_CPU, cpu_seconds, cpu_seconds + 1)?;
                    set_limit(
                        libc::RLIMIT_FSIZE,
                        limits.max_file_bytes,
                        limits.max_file_bytes,
                    )?;
                    set_limit(libc::RLIMIT_CORE, 0, 0)?;
                    #[cfg(target_os = "linux")]
                    set_limit(
                        libc::RLIMIT_AS,
                        limits.max_address_space_bytes,
                        limits.max_address_space_bytes,
                    )?;
                    // Never raise the inherited open-file ceiling.
                    let mut current: libc::rlimit = std::mem::zeroed();
                    if libc::getrlimit(libc::RLIMIT_NOFILE, &mut current) == 0 {
                        let soft = (current.rlim_cur as u64).min(limits.max_open_files);
                        set_limit(libc::RLIMIT_NOFILE, soft, soft)?;
                    }
                    #[cfg(target_os = "linux")]
                    if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    #[cfg(target_os = "linux")]
                    linux.restrict_self()?;
                    Ok(())
                });
            }
        }
    }

    #[cfg(target_os = "linux")]
    type RlimitResource = libc::__rlimit_resource_t;
    #[cfg(not(target_os = "linux"))]
    type RlimitResource = libc::c_int;

    fn set_limit(resource: RlimitResource, soft: u64, hard: u64) -> std::io::Result<()> {
        let limit = libc::rlimit {
            rlim_cur: soft as libc::rlim_t,
            rlim_max: hard as libc::rlim_t,
        };
        // SAFETY: plain setrlimit(2) with a stack struct.
        if unsafe { libc::setrlimit(resource, &limit) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;
    use std::sync::Arc;

    // Landlock syscall numbers (same on x86_64 and aarch64).
    const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
    const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
    const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;
    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1;
    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
    const LANDLOCK_RULE_NET_PORT: u32 = 2;

    // Filesystem access rights by ABI.
    const FS_EXECUTE: u64 = 1 << 0;
    const FS_WRITE_FILE: u64 = 1 << 1;
    const FS_READ_FILE: u64 = 1 << 2;
    const FS_READ_DIR: u64 = 1 << 3;
    const FS_REMOVE_DIR: u64 = 1 << 4;
    const FS_REMOVE_FILE: u64 = 1 << 5;
    const FS_MAKE_CHAR: u64 = 1 << 6;
    const FS_MAKE_DIR: u64 = 1 << 7;
    const FS_MAKE_REG: u64 = 1 << 8;
    const FS_MAKE_SOCK: u64 = 1 << 9;
    const FS_MAKE_FIFO: u64 = 1 << 10;
    const FS_MAKE_BLOCK: u64 = 1 << 11;
    const FS_MAKE_SYM: u64 = 1 << 12;
    const FS_REFER: u64 = 1 << 13; // ABI 2
    const FS_TRUNCATE: u64 = 1 << 14; // ABI 3
    const FS_IOCTL_DEV: u64 = 1 << 15; // ABI 5

    const NET_BIND_TCP: u64 = 1 << 0; // ABI 4
    const NET_CONNECT_TCP: u64 = 1 << 1; // ABI 4

    const SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0; // ABI 6
    const SCOPE_SIGNAL: u64 = 1 << 1; // ABI 6

    const READ_EXEC: u64 = FS_EXECUTE | FS_READ_FILE | FS_READ_DIR;

    #[repr(C)]
    #[derive(Default)]
    struct RulesetAttr {
        handled_access_fs: u64,
        handled_access_net: u64,
        scoped: u64,
    }

    #[repr(C)]
    struct PathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }

    #[repr(C)]
    struct NetPortAttr {
        allowed_access: u64,
        port: u64,
    }

    pub fn landlock_abi() -> Result<i64, String> {
        // SAFETY: version query with a null attribute pointer.
        let abi = unsafe {
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                std::ptr::null::<RulesetAttr>(),
                0usize,
                LANDLOCK_CREATE_RULESET_VERSION,
            )
        };
        if abi < 0 {
            return Err(format!(
                "Landlock is unavailable on this kernel ({})",
                std::io::Error::last_os_error()
            ));
        }
        Ok(abi as i64)
    }

    pub fn page_size() -> u64 {
        // SAFETY: sysconf(_SC_PAGESIZE) has no side effects.
        let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if size > 0 { size as u64 } else { 4096 }
    }

    fn handled_fs(abi: i64) -> u64 {
        let mut handled = FS_EXECUTE
            | FS_WRITE_FILE
            | FS_READ_FILE
            | FS_READ_DIR
            | FS_REMOVE_DIR
            | FS_REMOVE_FILE
            | FS_MAKE_CHAR
            | FS_MAKE_DIR
            | FS_MAKE_REG
            | FS_MAKE_SOCK
            | FS_MAKE_FIFO
            | FS_MAKE_BLOCK
            | FS_MAKE_SYM;
        if abi >= 2 {
            handled |= FS_REFER;
        }
        if abi >= 3 {
            handled |= FS_TRUNCATE;
        }
        if abi >= 5 {
            handled |= FS_IOCTL_DEV;
        }
        handled
    }

    /// Prepared Landlock ruleset + seccomp program. The ruleset fd
    /// is created in the parent; the child only restricts itself.
    pub struct LinuxSandbox {
        ruleset_fd: Arc<RulesetFd>,
        seccomp: Arc<SeccompProgram>,
    }

    struct RulesetFd(i32);

    impl Drop for RulesetFd {
        fn drop(&mut self) {
            // SAFETY: fd owned by this struct.
            unsafe { libc::close(self.0) };
        }
    }

    pub struct ChildSandbox {
        ruleset_fd: i32,
        seccomp: Arc<SeccompProgram>,
    }

    impl LinuxSandbox {
        pub fn prepare(
            plugin_dir: &Path,
            program: &Path,
            scratch_dir: &Path,
            proxy_port: u16,
        ) -> Result<Self, String> {
            let abi = landlock_abi().map_err(|e| {
                format!(
                    "Refusing to run plugin without OS isolation: {e}. Plugin isolation needs a Linux kernel with Landlock ABI 4 or newer (kernel 6.7+)."
                )
            })?;
            if abi < 4 {
                return Err(format!(
                    "Refusing to run plugin without OS isolation: this kernel provides Landlock ABI {abi}, but plugin network isolation needs ABI 4 or newer (kernel 6.7+)."
                ));
            }
            let handled = handled_fs(abi);
            let attr = RulesetAttr {
                handled_access_fs: handled,
                handled_access_net: NET_BIND_TCP | NET_CONNECT_TCP,
                scoped: if abi >= 6 {
                    SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL
                } else {
                    0
                },
            };
            // The scoped field exists from ABI 6; pass only the
            // prefix older kernels know about.
            let attr_size = if abi >= 6 {
                std::mem::size_of::<RulesetAttr>()
            } else {
                16
            };
            // SAFETY: attr is a valid repr(C) struct of attr_size.
            let fd = unsafe {
                libc::syscall(
                    SYS_LANDLOCK_CREATE_RULESET,
                    &attr as *const RulesetAttr,
                    attr_size,
                    0u32,
                )
            };
            if fd < 0 {
                return Err(format!(
                    "Refusing to run plugin without OS isolation: failed creating Landlock ruleset ({})",
                    std::io::Error::last_os_error()
                ));
            }
            let ruleset = RulesetFd(fd as i32);

            let scratch_access = handled;
            add_path_rule(ruleset.0, scratch_dir, scratch_access, true)?;
            // The plugin may read and execute its own code, never
            // write to it (scratch space is the writable area).
            add_path_rule(ruleset.0, plugin_dir, READ_EXEC, true)?;
            // The resolved interpreter/binary itself, its directory
            // (sibling helpers) and a sibling lib directory for
            // version-manager installs (nvm, pyenv and similar).
            add_path_rule(ruleset.0, program, FS_EXECUTE | FS_READ_FILE, true)?;
            // Only a bin/sbin directory is granted as a whole: an
            // interpreter sitting directly in a home directory must
            // not turn that directory into readable plugin space.
            if let Some(dir) = program.parent()
                && dir
                    .file_name()
                    .is_some_and(|name| name == "bin" || name == "sbin")
            {
                add_path_rule(ruleset.0, dir, READ_EXEC, false)?;
                if let Some(prefix) = dir.parent()
                    && prefix != Path::new("/")
                {
                    add_path_rule(ruleset.0, &prefix.join("lib"), READ_EXEC, false)?;
                }
            }
            for dir in ["/usr", "/lib", "/lib64", "/bin", "/sbin"] {
                add_path_rule(ruleset.0, Path::new(dir), READ_EXEC, false)?;
            }
            // Only the /etc entries runtimes actually need (TLS roots,
            // resolver, timezone, user/group names). The rest of
            // /etc, and everything else on the filesystem, stays
            // unreachable.
            for path in [
                "/etc/ssl",
                "/etc/ca-certificates",
                "/etc/ca-certificates.conf",
                "/etc/resolv.conf",
                "/etc/hosts",
                "/etc/nsswitch.conf",
                "/etc/localtime",
                "/etc/passwd",
                "/etc/group",
                "/etc/ld.so.cache",
            ] {
                add_path_rule(
                    ruleset.0,
                    Path::new(path),
                    FS_READ_FILE | FS_READ_DIR,
                    false,
                )?;
            }
            let dev_access = FS_READ_FILE | FS_WRITE_FILE | if abi >= 5 { FS_IOCTL_DEV } else { 0 };
            for path in [
                "/dev/null",
                "/dev/zero",
                "/dev/full",
                "/dev/random",
                "/dev/urandom",
            ] {
                add_path_rule(ruleset.0, Path::new(path), dev_access, false)?;
            }
            if let Ok(node_path) = std::env::var("NODE_PATH") {
                for dir in node_path.split(':').filter(|d| !d.is_empty()) {
                    add_path_rule(ruleset.0, Path::new(dir), READ_EXEC, false)?;
                }
            }
            // The one network rule: connect to the egress proxy port.
            // No bind rule at all, so listening sockets are denied.
            let net_attr = NetPortAttr {
                allowed_access: NET_CONNECT_TCP,
                port: proxy_port as u64,
            };
            // SAFETY: valid ruleset fd and repr(C) attribute.
            let rc = unsafe {
                libc::syscall(
                    SYS_LANDLOCK_ADD_RULE,
                    ruleset.0,
                    LANDLOCK_RULE_NET_PORT,
                    &net_attr as *const NetPortAttr,
                    0u32,
                )
            };
            if rc < 0 {
                return Err(format!(
                    "Refusing to run plugin without OS isolation: failed adding Landlock network rule ({})",
                    std::io::Error::last_os_error()
                ));
            }
            Ok(Self {
                ruleset_fd: Arc::new(ruleset),
                seccomp: Arc::new(SeccompProgram::build()?),
            })
        }

        pub fn clone_for_child(&self) -> ChildSandbox {
            ChildSandbox {
                ruleset_fd: self.ruleset_fd.0,
                seccomp: self.seccomp.clone(),
            }
        }
    }

    fn add_path_rule(
        ruleset_fd: i32,
        path: &Path,
        allowed_access: u64,
        required: bool,
    ) -> Result<(), String> {
        let c_path = match CString::new(path.as_os_str().as_bytes()) {
            Ok(c) => c,
            Err(_) if !required => return Ok(()),
            Err(_) => {
                return Err(format!(
                    "Plugin sandbox path '{}' is invalid",
                    path.display()
                ));
            }
        };
        // SAFETY: open(2) on a NUL-terminated path, read-only.
        let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if fd < 0 {
            if required {
                return Err(format!(
                    "Refusing to run plugin without OS isolation: cannot open sandbox path '{}' ({})",
                    path.display(),
                    std::io::Error::last_os_error()
                ));
            }
            return Ok(());
        }
        let attr = PathBeneathAttr {
            allowed_access,
            parent_fd: fd,
        };
        // SAFETY: valid ruleset fd and repr(C) attribute.
        let rc = unsafe {
            libc::syscall(
                SYS_LANDLOCK_ADD_RULE,
                ruleset_fd,
                LANDLOCK_RULE_PATH_BENEATH,
                &attr as *const PathBeneathAttr,
                0u32,
            )
        };
        let errno = std::io::Error::last_os_error();
        // SAFETY: fd opened above, no longer needed after add_rule.
        unsafe { libc::close(fd) };
        if rc < 0 && required {
            return Err(format!(
                "Refusing to run plugin without OS isolation: failed adding Landlock rule for '{}' ({errno})",
                path.display()
            ));
        }
        Ok(())
    }

    impl ChildSandbox {
        /// Runs in the forked child before exec. No allocation: the
        /// seccomp filter is cloned in the parent and only the two
        /// own-pid constants are patched here, where the pid is known.
        pub fn restrict_self(&self) -> std::io::Result<()> {
            // SAFETY: landlock_restrict_self on the prepared ruleset.
            let rc = unsafe { libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, self.ruleset_fd, 0u32) };
            if rc < 0 {
                return Err(std::io::Error::last_os_error());
            }
            // SAFETY: closing the ruleset fd in the child.
            unsafe { libc::close(self.ruleset_fd) };
            self.seccomp.install()
        }
    }

    // -- seccomp ----------------------------------------------------

    const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
    const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SockFilter {
        code: u16,
        jt: u8,
        jf: u8,
        k: u32,
    }

    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    // BPF instruction classes used below.
    const BPF_LD_W_ABS: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS
    const BPF_ALU_AND_K: u16 = 0x54; // BPF_ALU | BPF_AND | BPF_K
    const BPF_JMP_JEQ_K: u16 = 0x15; // BPF_JMP | BPF_JEQ | BPF_K
    const BPF_JMP_JA: u16 = 0x05; // BPF_JMP | BPF_JA
    const BPF_RET_K: u16 = 0x06; // BPF_RET | BPF_K

    // seccomp_data offsets: nr, arch, instruction_pointer, args[6].
    const OFF_NR: u32 = 0;
    const OFF_ARCH: u32 = 4;
    const OFF_ARG0: u32 = 16;
    const OFF_ARG1: u32 = 24;

    #[cfg(target_arch = "x86_64")]
    const AUDIT_ARCH: u32 = 0xC000_003E;
    #[cfg(target_arch = "aarch64")]
    const AUDIT_ARCH: u32 = 0xC000_00B7;

    struct SeccompProgram {
        filter: Vec<SockFilter>,
        /// Indices of the own-pid constants patched in the child:
        /// (kill pid, kill -pid, tgkill pid).
        pid_patch: [usize; 3],
    }

    struct FilterBuilder {
        insns: Vec<SockFilter>,
    }

    impl FilterBuilder {
        fn emit(&mut self, code: u16, jt: u8, jf: u8, k: u32) -> usize {
            self.insns.push(SockFilter { code, jt, jf, k });
            self.insns.len() - 1
        }
        fn load(&mut self, offset: u32) {
            self.emit(BPF_LD_W_ABS, 0, 0, offset);
        }
        fn ret(&mut self, action: u32) {
            self.emit(BPF_RET_K, 0, 0, action);
        }
        fn errno(&mut self) {
            self.ret(SECCOMP_RET_ERRNO | libc::EPERM as u32);
        }
        /// Jump to `target` (absolute index) when A == k; the jump
        /// offset is patched by `patch_jump`.
        fn jeq(&mut self, k: u32) -> usize {
            self.emit(BPF_JMP_JEQ_K, 0, 0, k)
        }
        fn ja(&mut self) -> usize {
            self.emit(BPF_JMP_JA, 0, 0, 0)
        }
        fn patch_jump(&mut self, at: usize, target: usize) {
            let offset = target - at - 1;
            if self.insns[at].code == BPF_JMP_JA {
                self.insns[at].k = offset as u32;
            } else {
                self.insns[at].jt = offset as u8;
            }
        }
        fn here(&self) -> usize {
            self.insns.len()
        }
    }

    impl SeccompProgram {
        fn build() -> Result<Self, String> {
            #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
            {
                return Err(
                    "Refusing to run plugin without OS isolation: plugin sandbox supports x86_64 and aarch64 Linux only."
                        .to_string(),
                );
            }
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            {
                let mut b = FilterBuilder { insns: Vec::new() };
                // Wrong architecture (e.g. x32 compat) is fatal: the
                // syscall numbers below would mean something else.
                b.load(OFF_ARCH);
                let arch_ok = b.jeq(AUDIT_ARCH);
                b.ret(SECCOMP_RET_KILL_PROCESS);
                let after_arch = b.here();
                b.patch_jump(arch_ok, after_arch);

                // Syscalls denied outright. A few return ENOSYS
                // instead of EPERM so libc/runtimes fall back to the
                // older interface (clone, epoll) instead of failing:
                // glibc's pthread_create uses clone3 and only falls
                // back on ENOSYS.
                for (nr, errno) in denied_syscalls() {
                    b.load(OFF_NR);
                    let hit = b.jeq(nr);
                    let skip = b.ja();
                    let deny_at = b.here();
                    b.patch_jump(hit, deny_at);
                    b.ret(SECCOMP_RET_ERRNO | errno as u32);
                    let after = b.here();
                    b.patch_jump(skip, after);
                }

                // socket/socketpair: stream sockets in AF_UNIX,
                // AF_INET and AF_INET6 only. Datagram (DNS/UDP
                // exfiltration), raw and netlink sockets are denied;
                // TCP connect destinations are then confined by
                // Landlock to the egress proxy port.
                for nr in [libc::SYS_socket, libc::SYS_socketpair] {
                    b.load(OFF_NR);
                    let is_socket = b.jeq(nr as u32);
                    let skip = b.ja();
                    let check_at = b.here();
                    b.patch_jump(is_socket, check_at);
                    // domain in arg0
                    let mut domain_ok = Vec::new();
                    for domain in [libc::AF_UNIX, libc::AF_INET, libc::AF_INET6] {
                        b.load(OFF_ARG0);
                        domain_ok.push(b.jeq(domain as u32));
                    }
                    b.errno();
                    let type_at = b.here();
                    for at in domain_ok {
                        b.patch_jump(at, type_at);
                    }
                    // type in arg1, low nibble is the socket type
                    // (SOCK_NONBLOCK/SOCK_CLOEXEC live above it).
                    b.load(OFF_ARG1);
                    b.emit(BPF_ALU_AND_K, 0, 0, 0xf);
                    let stream_ok = b.jeq(libc::SOCK_STREAM as u32);
                    b.errno();
                    let after = b.here();
                    b.patch_jump(stream_ok, after);
                    b.patch_jump(skip, after);
                }

                // clone: no new namespaces. clone3 is denied above
                // so flag inspection cannot be bypassed through it;
                // glibc falls back to clone.
                b.load(OFF_NR);
                let is_clone = b.jeq(libc::SYS_clone as u32);
                let skip_clone = b.ja();
                let clone_at = b.here();
                b.patch_jump(is_clone, clone_at);
                b.load(OFF_ARG0);
                // CLONE_NEWNS|NEWCGROUP|NEWUTS|NEWIPC|NEWUSER|NEWPID|NEWNET
                b.emit(BPF_ALU_AND_K, 0, 0, 0x7e02_0000);
                let no_ns = b.jeq(0);
                b.errno();
                let after_clone = b.here();
                b.patch_jump(no_ns, after_clone);
                b.patch_jump(skip_clone, after_clone);

                // kill: only own pid, own process group (0) or
                // -own-pid. Constants patched in the child.
                b.load(OFF_NR);
                let is_kill = b.jeq(libc::SYS_kill as u32);
                let skip_kill = b.ja();
                let kill_at = b.here();
                b.patch_jump(is_kill, kill_at);
                let mut kill_ok = Vec::new();
                b.load(OFF_ARG0);
                kill_ok.push(b.jeq(0));
                b.load(OFF_ARG0);
                let kill_pid_at = b.jeq(0);
                kill_ok.push(kill_pid_at);
                b.load(OFF_ARG0);
                let kill_neg_pid_at = b.jeq(0);
                kill_ok.push(kill_neg_pid_at);
                b.errno();
                let after_kill = b.here();
                for at in kill_ok {
                    b.patch_jump(at, after_kill);
                }
                b.patch_jump(skip_kill, after_kill);

                // tgkill: only own thread group.
                b.load(OFF_NR);
                let is_tgkill = b.jeq(libc::SYS_tgkill as u32);
                let skip_tgkill = b.ja();
                let tgkill_at = b.here();
                b.patch_jump(is_tgkill, tgkill_at);
                b.load(OFF_ARG0);
                let tgkill_pid_at = b.jeq(0);
                b.errno();
                let after_tgkill = b.here();
                b.patch_jump(tgkill_pid_at, after_tgkill);
                b.patch_jump(skip_tgkill, after_tgkill);

                b.ret(SECCOMP_RET_ALLOW);
                Ok(Self {
                    filter: b.insns,
                    pid_patch: [kill_pid_at, kill_neg_pid_at, tgkill_pid_at],
                })
            }
        }

        fn install(&self) -> std::io::Result<()> {
            // Patch own-pid constants into a stack copy of the
            // filter header references: the filter Vec was cloned
            // into the child by fork, so mutating it here is safe
            // and allocation-free. The parent's copy is untouched
            // (copy-on-write).
            let pid = unsafe { libc::getpid() } as u32;
            let filter_ptr = self.filter.as_ptr() as *mut SockFilter;
            // SAFETY: indices recorded at build time; child-private
            // memory after fork.
            unsafe {
                (*filter_ptr.add(self.pid_patch[0])).k = pid;
                (*filter_ptr.add(self.pid_patch[1])).k = pid.wrapping_neg();
                (*filter_ptr.add(self.pid_patch[2])).k = pid;
            }
            let prog = SockFprog {
                len: self.filter.len() as u16,
                filter: self.filter.as_ptr(),
            };
            // SAFETY: PR_SET_SECCOMP with a valid filter program;
            // NO_NEW_PRIVS was set before this call.
            let rc = unsafe {
                libc::prctl(
                    libc::PR_SET_SECCOMP,
                    libc::SECCOMP_MODE_FILTER as libc::c_ulong,
                    &prog as *const SockFprog as libc::c_ulong,
                    0,
                    0,
                )
            };
            if rc < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        }
    }

    fn denied_syscalls() -> Vec<(u32, i32)> {
        let mut denied: Vec<(i64, i32)> = vec![
            (libc::SYS_ptrace, libc::EPERM),
            (libc::SYS_process_vm_readv, libc::EPERM),
            (libc::SYS_process_vm_writev, libc::EPERM),
            (libc::SYS_pidfd_getfd, libc::EPERM),
            (libc::SYS_pidfd_send_signal, libc::EPERM),
            (libc::SYS_tkill, libc::EPERM),
            (libc::SYS_mount, libc::EPERM),
            (libc::SYS_umount2, libc::EPERM),
            (libc::SYS_pivot_root, libc::EPERM),
            (libc::SYS_chroot, libc::EPERM),
            (libc::SYS_unshare, libc::EPERM),
            (libc::SYS_setns, libc::EPERM),
            (libc::SYS_clone3, libc::ENOSYS),
            (libc::SYS_bpf, libc::EPERM),
            (libc::SYS_perf_event_open, libc::EPERM),
            (libc::SYS_init_module, libc::EPERM),
            (libc::SYS_finit_module, libc::EPERM),
            (libc::SYS_delete_module, libc::EPERM),
            (libc::SYS_kexec_load, libc::EPERM),
            (libc::SYS_kexec_file_load, libc::EPERM),
            (libc::SYS_reboot, libc::EPERM),
            (libc::SYS_swapon, libc::EPERM),
            (libc::SYS_swapoff, libc::EPERM),
            (libc::SYS_acct, libc::EPERM),
            (libc::SYS_settimeofday, libc::EPERM),
            (libc::SYS_clock_settime, libc::EPERM),
            (libc::SYS_adjtimex, libc::EPERM),
            (libc::SYS_keyctl, libc::EPERM),
            (libc::SYS_add_key, libc::EPERM),
            (libc::SYS_request_key, libc::EPERM),
            (libc::SYS_open_by_handle_at, libc::EPERM),
            (libc::SYS_name_to_handle_at, libc::EPERM),
            (libc::SYS_io_uring_setup, libc::ENOSYS),
            (libc::SYS_io_uring_enter, libc::ENOSYS),
            (libc::SYS_io_uring_register, libc::ENOSYS),
            (libc::SYS_move_mount, libc::EPERM),
            (libc::SYS_open_tree, libc::EPERM),
            (libc::SYS_fsopen, libc::EPERM),
            (libc::SYS_fsconfig, libc::EPERM),
            (libc::SYS_fsmount, libc::EPERM),
            (libc::SYS_mount_setattr, libc::EPERM),
            (SYS_LANDLOCK_CREATE_RULESET, libc::EPERM),
            (SYS_LANDLOCK_ADD_RULE, libc::EPERM),
            (SYS_LANDLOCK_RESTRICT_SELF, libc::EPERM),
            (libc::SYS_seccomp, libc::EPERM),
            (libc::SYS_setsid, libc::EPERM),
            (libc::SYS_setpgid, libc::EPERM),
            (libc::SYS_setuid, libc::EPERM),
            (libc::SYS_setgid, libc::EPERM),
            (libc::SYS_setreuid, libc::EPERM),
            (libc::SYS_setregid, libc::EPERM),
            (libc::SYS_setresuid, libc::EPERM),
            (libc::SYS_setresgid, libc::EPERM),
            (libc::SYS_setfsuid, libc::EPERM),
            (libc::SYS_setfsgid, libc::EPERM),
            (libc::SYS_setgroups, libc::EPERM),
            (libc::SYS_capset, libc::EPERM),
            (libc::SYS_quotactl, libc::EPERM),
            (libc::SYS_syslog, libc::EPERM),
            (libc::SYS_vhangup, libc::EPERM),
            (libc::SYS_personality, libc::EPERM),
        ];
        #[cfg(target_arch = "x86_64")]
        denied.extend([
            (libc::SYS_ioperm, libc::EPERM),
            (libc::SYS_iopl, libc::EPERM),
            (libc::SYS_modify_ldt, libc::EPERM),
        ]);
        denied
            .into_iter()
            .map(|(nr, errno)| (nr as u32, errno))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_authority_parsing() {
        assert_eq!(
            parse_connect_authority("api.example.com:443"),
            Some(("api.example.com".to_string(), 443))
        );
        assert_eq!(
            parse_connect_authority("API.Example.COM.:443"),
            Some(("api.example.com".to_string(), 443))
        );
        assert_eq!(parse_connect_authority("127.0.0.1:443"), None);
        assert_eq!(parse_connect_authority("api.example.com"), None);
        assert_eq!(parse_connect_authority("user@api.example.com:443"), None);
    }

    #[tokio::test]
    async fn proxy_refuses_undeclared_host_and_plain_http() {
        let proxy = EgressProxy::start(vec!["api.example.com".to_string()])
            .await
            .unwrap();
        let auth = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("sampati:{}", proxy.token))
        );
        for (request, expected) in [
            (
                format!(
                    "CONNECT evil.example.com:443 HTTP/1.1\r\nHost: evil.example.com:443\r\nProxy-Authorization: {auth}\r\n\r\n"
                ),
                "403",
            ),
            (
                format!(
                    "CONNECT api.example.com:8443 HTTP/1.1\r\nHost: api.example.com:8443\r\nProxy-Authorization: {auth}\r\n\r\n"
                ),
                "403",
            ),
            (
                format!(
                    "GET http://api.example.com/ HTTP/1.1\r\nHost: api.example.com\r\nProxy-Authorization: {auth}\r\n\r\n"
                ),
                "405",
            ),
            (
                "CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\n\r\n"
                    .to_string(),
                "407",
            ),
        ] {
            let mut stream = TcpStream::connect(("127.0.0.1", proxy.port()))
                .await
                .unwrap();
            stream.write_all(request.as_bytes()).await.unwrap();
            let mut buf = Vec::new();
            let _ = stream.read_to_end(&mut buf).await;
            let text = String::from_utf8_lossy(&buf);
            assert!(
                text.contains(expected),
                "expected {expected} in proxy response: {text}"
            );
        }
    }
}
