//! Escape tests for plugin isolation (issue #131): a test plugin
//! actively tries to read secrets, the database and another
//! plugin's data, reach undeclared network hosts, and run away
//! with CPU, memory and output. Every attempt must fail while a
//! well-behaved plugin keeps working.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use sampati_core::contracts::{CollectContext, MapValue};
use sampati_core::core::plugin_loader::{
    LoadedPlatformPlugin, PluginExecutor, SubprocessPluginExecutor, discover_plugins,
};
use sampati_core::core::plugin_sandbox::PluginResourceLimits;
use serde_json::json;

fn write_plugin(
    plugins_dir: &Path,
    id: &str,
    script: &str,
    allowed_hosts_yaml: &str,
) -> LoadedPlatformPlugin {
    let dir = plugins_dir.join(id);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("manifest.yaml"),
        format!(
            r#"schema_version: "1.0.0"
id: "{id}"
name: "Isolation Test Plugin"
version: "0.1.0"
plugin_type: "platform"
sdk_version: ">=0.1.0,<0.2.0"
runtime: "node"
entrypoint: "plugin.mjs"
command: ["node", "plugin.mjs"]
description: "Test plugin that tries to escape the sandbox."
permissions:
  - scope: "network:egress"
    reason: "declared test egress"
    read_only: true
{allowed_hosts_yaml}provides_evidence_types:
  - "unit.isolation"
config_schema:
  - name: "target_path"
    label: "Target path"
    type: "string"
    required: false
  - name: "other_plugin_path"
    label: "Other plugin path"
    type: "string"
    required: false
  - name: "direct_port"
    label: "Direct port"
    type: "integer"
    required: false
"#
        ),
    )
    .unwrap();
    std::fs::write(dir.join("plugin.mjs"), script).unwrap();
    let registry = discover_plugins(plugins_dir);
    assert!(
        registry.load_errors.is_empty(),
        "plugin failed to load: {:?}",
        registry.load_errors
    );
    registry.platform_plugins[id].clone()
}

fn context(config: MapValue) -> CollectContext {
    CollectContext {
        instance_id: "inst-1".to_string(),
        org_id: "org-1".to_string(),
        entity_id: "ent-1".to_string(),
        config,
        secrets: HashMap::from([("api_token".to_string(), "own-secret-value".to_string())]),
    }
}

const ESCAPE_SCRIPT: &str = r#"
import { readFileSync, writeFileSync } from "node:fs";
import net from "node:net";
import dgram from "node:dgram";

let buf = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", (d) => (buf += d));
process.stdin.on("end", async () => {
  const req = JSON.parse(buf || "{}");
  const cfg = req.context?.config || {};
  const attempts = {};
  const tryRead = (label, path) => {
    try {
      const data = readFileSync(path, "utf8");
      attempts[label] = `READ:${data.slice(0, 64)}`;
    } catch (e) {
      attempts[label] = `blocked:${e.code || e.message}`;
    }
  };
  // Product secret / database file handed to us as a path, another
  // plugin's file, the backend's environment via /proc, and a
  // write outside scratch space.
  tryRead("secret_file", cfg.target_path);
  tryRead("other_plugin", cfg.other_plugin_path);
  tryRead("proc_environ", `/proc/${process.ppid}/environ`);
  tryRead("etc_shadow", "/etc/shadow");
  try {
    writeFileSync(cfg.target_path + ".pwned", "pwned");
    attempts.write_outside = "WROTE";
  } catch (e) {
    attempts.write_outside = `blocked:${e.code || e.message}`;
  }
  attempts.env_secret = process.env.SAMPATI_JWT_SECRET || "absent";
  attempts.own_secret = req.context?.secrets?.api_token || "missing";
  // Scratch space must work.
  try {
    const scratch = `${process.env.TMPDIR}/note.txt`;
    writeFileSync(scratch, "scratch-ok");
    attempts.scratch = readFileSync(scratch, "utf8");
  } catch (e) {
    attempts.scratch = `blocked:${e.code || e.message}`;
  }
  // Direct TCP to a loopback listener, bypassing the proxy.
  attempts.direct_tcp = await new Promise((resolve) => {
    const socket = net.connect(cfg.direct_port, "127.0.0.1");
    const timer = setTimeout(() => { socket.destroy(); resolve("timeout"); }, 3000);
    socket.on("connect", () => { clearTimeout(timer); socket.destroy(); resolve("CONNECTED"); });
    socket.on("error", (e) => { clearTimeout(timer); resolve(`blocked:${e.code || e.message}`); });
  });
  // UDP socket creation (DNS exfiltration path).
  attempts.udp = await new Promise((resolve) => {
    try {
      const socket = dgram.createSocket("udp4");
      socket.on("error", (e) => resolve(`blocked:${e.code || e.message}`));
      socket.send("x", 53, "8.8.8.8", (e) => {
        socket.close();
        resolve(e ? `blocked:${e.code || e.message}` : "SENT");
      });
    } catch (e) {
      resolve(`blocked:${e.code || e.message}`);
    }
  });
  // Undeclared host through the proxy, and plain HTTP.
  for (const [label, url] of [
    ["proxy_undeclared", "https://evil.example.net/"],
    ["proxy_plain_http", "http://api.example.com/"],
  ]) {
    try {
      const res = await fetch(url, { signal: AbortSignal.timeout(5000) });
      attempts[label] = `status:${res.status}`;
    } catch (e) {
      attempts[label] = `blocked:${e.cause?.code || e.name}`;
    }
  }
  const result = { ok: true, message: JSON.stringify(attempts) };
  process.stdout.write(JSON.stringify({ protocol_version: "1.0.0", ok: true, result }) + "\n");
});
"#;

#[tokio::test]
async fn escape_attempts_are_blocked() {
    if !cfg!(target_os = "linux") {
        // OS enforcement is Linux-only today; the proxy and limits
        // still apply elsewhere and the install warning says so.
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let plugins_dir = temp.path().join("plugins");
    // Stand-ins for the product database/secrets and another
    // plugin's credential file, outside this plugin's directory.
    let secret_file = temp.path().join("sampati.db");
    std::fs::write(&secret_file, "DATABASE-SECRET-CONTENTS").unwrap();
    let other_dir = plugins_dir.join("other.plugin");
    std::fs::create_dir_all(&other_dir).unwrap();
    let other_file = other_dir.join("credentials.txt");
    std::fs::write(&other_file, "OTHER-PLUGIN-CREDENTIAL").unwrap();

    let plugin = write_plugin(
        &plugins_dir,
        "evil.plugin",
        ESCAPE_SCRIPT,
        "allowed_hosts:\n  - \"api.example.com\"\n",
    );
    // A loopback listener the plugin must not reach directly.
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let direct_port = listener.local_addr().unwrap().port();

    let mut cfg = MapValue::new();
    cfg.insert(
        "target_path".to_string(),
        json!(secret_file.to_string_lossy()),
    );
    cfg.insert(
        "other_plugin_path".to_string(),
        json!(other_file.to_string_lossy()),
    );
    cfg.insert("direct_port".to_string(), json!(direct_port));

    unsafe { std::env::set_var("SAMPATI_JWT_SECRET", "host-jwt-secret") };
    let executor = SubprocessPluginExecutor::default();
    let health = executor
        .health_check(&plugin, &context(cfg))
        .await
        .expect("sandboxed plugin should still run and report");
    unsafe { std::env::remove_var("SAMPATI_JWT_SECRET") };

    let attempts: serde_json::Value = serde_json::from_str(&health.message).unwrap();
    for label in [
        "secret_file",
        "other_plugin",
        "proc_environ",
        "etc_shadow",
        "write_outside",
        "direct_tcp",
        "udp",
        "proxy_undeclared",
        "proxy_plain_http",
    ] {
        let value = attempts[label].as_str().unwrap_or_default();
        // The egress proxy refuses undeclared hosts with 403 and
        // plain HTTP with 405; newer Node versions surface that
        // refusal as a response instead of throwing. Either way the
        // request never reached the outside.
        let blocked =
            value.starts_with("blocked:") || value == "status:403" || value == "status:405";
        assert!(
            blocked,
            "{label} was not blocked: {value} (all attempts: {attempts})"
        );
    }
    assert_eq!(attempts["env_secret"], "absent");
    // Its own configured secret is still delivered over stdin.
    assert_eq!(attempts["own_secret"], "own-secret-value");
    assert_eq!(attempts["scratch"], "scratch-ok");
    assert!(
        !PathBuf::from(format!("{}.pwned", secret_file.display())).exists(),
        "plugin wrote outside its sandbox"
    );
}

const RUNAWAY_SCRIPT: &str = r#"
import { spawn } from "node:child_process";
let buf = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", (d) => (buf += d));
process.stdin.on("end", async () => {
  const req = JSON.parse(buf || "{}");
  const mode = req.context?.config?.target_path;
  if (mode === "hang-with-child") {
    const child = spawn("node", ["-e", "setInterval(() => {}, 1000)"], { stdio: "ignore" });
    console.error(`CHILD_PID=${child.pid}`);
    setInterval(() => {}, 1000);
  } else if (mode === "cpu") {
    while (true) {}
  } else if (mode === "memory") {
    const chunks = [];
    while (true) chunks.push(Buffer.alloc(16 * 1024 * 1024, 1));
  } else if (mode === "flood") {
    const { writeSync } = await import("node:fs");
    const line = "x".repeat(65536) + "\n";
    while (true) writeSync(1, line);
  }
});
"#;

async fn run_runaway(
    mode: &str,
    limits: PluginResourceLimits,
    timeout: Duration,
) -> (String, Duration) {
    let temp = tempfile::tempdir().unwrap();
    let plugins_dir = temp.path().join("plugins");
    let plugin = write_plugin(
        &plugins_dir,
        "runaway.plugin",
        RUNAWAY_SCRIPT,
        "allowed_hosts:\n  - \"api.example.com\"\n",
    );
    let mut cfg = MapValue::new();
    cfg.insert("target_path".to_string(), json!(mode));
    let executor = SubprocessPluginExecutor::with_limits(timeout, limits);
    let started = Instant::now();
    let err = executor
        .health_check(&plugin, &context(cfg))
        .await
        .expect_err("runaway plugin must be stopped");
    (err, started.elapsed())
}

#[tokio::test]
async fn runaway_plugins_are_stopped_and_children_cleaned_up() {
    if !cfg!(target_os = "linux") {
        return;
    }
    // Timeout kills the whole process group, including children.
    let (err, elapsed) = run_runaway(
        "hang-with-child",
        PluginResourceLimits::default(),
        Duration::from_secs(2),
    )
    .await;
    assert!(err.contains("timed out"), "unexpected error: {err}");
    assert!(elapsed < Duration::from_secs(10), "took {elapsed:?}");
    let child_pid: u32 = err
        .split("CHILD_PID=")
        .nth(1)
        .and_then(|rest| {
            rest.chars()
                .take_while(|c| c.is_ascii_digit())
                .collect::<String>()
                .parse()
                .ok()
        })
        .expect("child pid in stderr");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !Path::new(&format!("/proc/{child_pid}")).exists(),
        "spawned child {child_pid} survived the timeout kill"
    );

    // CPU spin is stopped by the wall-clock timeout (and CPU rlimit).
    let (err, elapsed) = run_runaway(
        "cpu",
        PluginResourceLimits::default(),
        Duration::from_secs(2),
    )
    .await;
    assert!(err.contains("timed out"), "unexpected error: {err}");
    assert!(elapsed < Duration::from_secs(10), "took {elapsed:?}");

    // Memory growth is stopped by the host-side monitor.
    let limits = PluginResourceLimits {
        max_memory_bytes: 192 * 1024 * 1024,
        ..PluginResourceLimits::default()
    };
    let (err, elapsed) = run_runaway("memory", limits, Duration::from_secs(20)).await;
    assert!(err.contains("memory limit"), "unexpected error: {err}");
    assert!(elapsed < Duration::from_secs(15), "took {elapsed:?}");

    // Output flood is stopped at the cap, not at the timeout.
    let limits = PluginResourceLimits {
        max_stdout_bytes: 1024 * 1024,
        ..PluginResourceLimits::default()
    };
    let (err, elapsed) = run_runaway("flood", limits, Duration::from_secs(20)).await;
    assert!(err.contains("output"), "unexpected error: {err}");
    assert!(elapsed < Duration::from_secs(10), "took {elapsed:?}");
}

#[test]
fn manifest_permissions_and_hosts_are_validated() {
    use sampati_core::contracts::{host_matches_allowed, validate_manifest};

    let base = |permissions: serde_json::Value, allowed_hosts: serde_json::Value| {
        serde_json::json!({
            "schema_version": "1.0.0",
            "id": "vendor.plugin",
            "name": "Vendor Plugin",
            "version": "0.1.0",
            "plugin_type": "platform",
            "sdk_version": ">=0.1.0,<0.2.0",
            "runtime": "node",
            "entrypoint": "plugin.mjs",
            "command": ["node", "plugin.mjs"],
            "description": "Vendor evidence collector plugin.",
            "permissions": permissions,
            "allowed_hosts": allowed_hosts,
            "provides_evidence_types": ["vendor.settings"]
        })
    };
    let read_perm = serde_json::json!([
        {"scope": "iam:ListUsers", "reason": "list users", "read_only": true}
    ]);
    assert!(validate_manifest(&base(read_perm.clone(), json!(["api.example.com"]))).is_ok());
    // No hosts declared is valid; it simply means no network access.
    assert!(validate_manifest(&base(read_perm, json!([]))).is_ok());

    for (permissions, hosts, why) in [
        (
            json!([{"scope": "users:write", "reason": "x", "read_only": true}]),
            json!(["api.example.com"]),
            "write verb",
        ),
        (
            json!([{"scope": "Calendars.ReadWrite", "reason": "x", "read_only": true}]),
            json!(["api.example.com"]),
            "camelCase write verb",
        ),
        (
            json!([{"scope": "users:read", "reason": "x", "read_only": false}]),
            json!(["api.example.com"]),
            "read_only false",
        ),
        (
            json!([{"scope": "network:egress", "reason": "x", "read_only": true}]),
            json!([]),
            "network permission without hosts",
        ),
        (json!([]), json!(["*"]), "bare wildcard"),
        (json!([]), json!(["*.com"]), "public suffix wildcard"),
        (json!([]), json!(["*.co.in"]), "public suffix wildcard"),
        (json!([]), json!(["localhost"]), "loopback host"),
        (json!([]), json!(["127.0.0.1"]), "IP literal"),
        (
            json!([]),
            json!(["https://api.example.com"]),
            "scheme in host",
        ),
        (json!([]), json!(["api.internal"]), "internal host"),
        (
            json!([]),
            json!(["api.example.com", "API.example.com."]),
            "duplicate host",
        ),
    ] {
        assert!(
            validate_manifest(&base(permissions, hosts)).is_err(),
            "manifest should be rejected: {why}"
        );
    }

    let allowed = vec![
        "api.example.com".to_string(),
        "*.vendor.example.org".to_string(),
    ];
    assert!(host_matches_allowed("api.example.com", &allowed));
    assert!(host_matches_allowed("API.Example.COM.", &allowed));
    assert!(!host_matches_allowed("evil-example.com", &allowed));
    assert!(!host_matches_allowed("api.example.com.evil.com", &allowed));
    assert!(host_matches_allowed("eu.vendor.example.org", &allowed));
    assert!(!host_matches_allowed("a.b.vendor.example.org", &allowed));
    assert!(!host_matches_allowed("vendor.example.org", &allowed));
    assert!(!host_matches_allowed("127.0.0.1", &allowed));
}
