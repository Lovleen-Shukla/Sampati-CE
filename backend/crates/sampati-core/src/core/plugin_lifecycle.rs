// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Plugin lifecycle safety helpers (issue #147): version comparison and
// SDK/schema compatibility, permission/configuration diffs shown before an
// update, strict connector configuration validation, connector evidence
// validation, and whole-tree integrity hashing. Pure functions where
// possible so every rule is unit-testable without a database or a plugin
// subprocess.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::path::Path;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::contracts::{
    ConfigField, ConfigFieldType, EvidenceBatch, EvidenceRecord, PluginManifest, V1_SCHEMA_VERSION,
    redact_string,
};

/// The plugin SDK version this build implements. Manifests declare a range
/// (for example `>=0.1.0,<0.2.0`); install refuses a plugin whose range
/// does not include this version instead of failing later at collect time.
pub const SUPPORTED_SDK_VERSION: &str = "0.1.0";

/// Hard caps for one connector collection. Evidence is stored immutably, so
/// an unbounded batch is both a disk and a trust problem.
pub const MAX_EVIDENCE_RECORDS_PER_BATCH: usize = 5_000;
pub const MAX_EVIDENCE_RECORD_BYTES: usize = 256 * 1024;
pub const MAX_EVIDENCE_BATCH_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_EVIDENCE_ERRORS: usize = 50;
pub const MAX_EVIDENCE_ERROR_CHARS: usize = 2_000;
/// Clock-skew allowance for connector timestamps.
pub const MAX_EVIDENCE_FUTURE_SKEW_MINUTES: i64 = 60;
/// Older than this is not connector evidence, it is a replay or a bug.
pub const MAX_EVIDENCE_AGE_DAYS: i64 = 730;

// ---------------------------------------------------------------------------
// Versions
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedVersion {
    parts: [u64; 3],
    prerelease: Vec<String>,
}

/// Parses `1`, `1.2`, `v1.2.3`, `1.2.3-beta.1+build`. Returns `None` for
/// anything else so callers can refuse to guess ordering.
fn parse_version(raw: &str) -> Option<ParsedVersion> {
    let trimmed = raw.trim().trim_start_matches('v');
    if trimmed.is_empty() {
        return None;
    }
    let without_build = trimmed.split('+').next()?;
    let (core, prerelease) = match without_build.split_once('-') {
        Some((core, pre)) => (core, pre.split('.').map(str::to_string).collect::<Vec<_>>()),
        None => (without_build, Vec::new()),
    };
    if prerelease.iter().any(|p| p.is_empty()) {
        return None;
    }
    let mut parts = [0u64; 3];
    let segments: Vec<&str> = core.split('.').collect();
    if segments.is_empty() || segments.len() > 3 {
        return None;
    }
    for (i, seg) in segments.iter().enumerate() {
        if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        parts[i] = seg.parse().ok()?;
    }
    Some(ParsedVersion { parts, prerelease })
}

/// SemVer ordering of `a` against `b`, or `None` when either side is not a
/// recognisable version. Callers must not treat `None` as "newer".
pub fn compare_versions(a: &str, b: &str) -> Option<Ordering> {
    let pa = parse_version(a)?;
    let pb = parse_version(b)?;
    if pa.parts != pb.parts {
        return Some(pa.parts.cmp(&pb.parts));
    }
    match (pa.prerelease.is_empty(), pb.prerelease.is_empty()) {
        (true, true) => Some(Ordering::Equal),
        (true, false) => Some(Ordering::Greater),
        (false, true) => Some(Ordering::Less),
        (false, false) => {
            for i in 0..pa.prerelease.len().max(pb.prerelease.len()) {
                let (Some(x), Some(y)) = (pa.prerelease.get(i), pb.prerelease.get(i)) else {
                    return Some(pa.prerelease.len().cmp(&pb.prerelease.len()));
                };
                if x == y {
                    continue;
                }
                let ord = match (x.parse::<u64>(), y.parse::<u64>()) {
                    (Ok(nx), Ok(ny)) => nx.cmp(&ny),
                    (Ok(_), Err(_)) => Ordering::Less,
                    (Err(_), Ok(_)) => Ordering::Greater,
                    (Err(_), Err(_)) => x.cmp(y),
                };
                return Some(ord);
            }
            Some(Ordering::Equal)
        }
    }
}

/// True when `candidate` is strictly older than `installed`. Unparseable
/// versions return `false` here; the installer separately refuses an
/// unorderable version change without explicit acknowledgement.
pub fn is_downgrade(installed: &str, candidate: &str) -> bool {
    compare_versions(candidate, installed) == Some(Ordering::Less)
}

/// Checks a comma-separated SDK range (`>=0.1.0,<0.2.0`, `=0.1.0`, bare
/// `0.1.0`, `*`) against [`SUPPORTED_SDK_VERSION`].
pub fn sdk_range_allows(range: &str) -> Result<bool, String> {
    let range = range.trim();
    if range.is_empty() || range == "*" {
        return Ok(true);
    }
    for clause in range.split(',') {
        let clause = clause.trim();
        if clause.is_empty() || clause == "*" {
            continue;
        }
        let (op, version) = [">=", "<=", "!=", ">", "<", "=", "^", "~"]
            .iter()
            .find_map(|op| clause.strip_prefix(op).map(|v| (*op, v.trim())))
            .unwrap_or(("=", clause));
        let ord = compare_versions(SUPPORTED_SDK_VERSION, version).ok_or_else(|| {
            format!("Unrecognisable sdk_version range '{range}': cannot check compatibility")
        })?;
        let ok = match op {
            ">=" => ord != Ordering::Less,
            "<=" => ord != Ordering::Greater,
            ">" => ord == Ordering::Greater,
            "<" => ord == Ordering::Less,
            "=" => ord == Ordering::Equal,
            "!=" => ord != Ordering::Equal,
            // Caret/tilde are treated as "same major/minor line": the
            // supported version must be at least the declared floor and
            // below the next minor for 0.x SDKs, next major otherwise.
            "^" | "~" => {
                if ord == Ordering::Less {
                    false
                } else {
                    let floor = parse_version(version).expect("checked above");
                    let supported = parse_version(SUPPORTED_SDK_VERSION).expect("constant");
                    if floor.parts[0] == 0 {
                        supported.parts[0] == 0 && supported.parts[1] == floor.parts[1]
                    } else {
                        supported.parts[0] == floor.parts[0]
                    }
                }
            }
            _ => unreachable!(),
        };
        if !ok {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Schema + SDK compatibility gate run before any plugin files are moved
/// into place.
pub fn check_manifest_compatibility(manifest: &PluginManifest) -> Result<(), String> {
    if manifest.schema_version.trim() != V1_SCHEMA_VERSION {
        return Err(format!(
            "Plugin '{}' declares schema_version '{}', but this build supports '{}'. Update Sampati or install a compatible plugin version.",
            manifest.id, manifest.schema_version, V1_SCHEMA_VERSION
        ));
    }
    if !sdk_range_allows(&manifest.sdk_version)? {
        return Err(format!(
            "Plugin '{}' requires sdk_version '{}', but this build provides SDK {}. Update Sampati or install a compatible plugin version.",
            manifest.id, manifest.sdk_version, SUPPORTED_SDK_VERSION
        ));
    }
    Ok(())
}

/// Same gate for a marketplace version entry, checked before downloading
/// the archive.
pub fn check_sdk_range_compatibility(plugin_id: &str, sdk_version: &str) -> Result<(), String> {
    if !sdk_range_allows(sdk_version)? {
        return Err(format!(
            "Plugin '{plugin_id}' requires sdk_version '{sdk_version}', but this build provides SDK {SUPPORTED_SDK_VERSION}. Update Sampati or install a compatible plugin version."
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Update diffs
// ---------------------------------------------------------------------------

/// What an update changes about trust and configuration. Shown to the
/// admin before the update is applied; a non-empty diff needs explicit
/// acknowledgement.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PluginUpdateChanges {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions_added: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions_removed: Vec<String>,
    /// Scopes that were read-only and become writable.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions_escalated: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub config_fields_added: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub config_fields_removed: Vec<String>,
    /// `name: old -> new` for type/required/secret changes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub config_fields_changed: Vec<String>,
    /// Network hosts the update newly asks to contact. The sandbox
    /// proxy enforces this list, so additions need acknowledgement
    /// exactly like new permissions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_hosts_added: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_hosts_removed: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_types_added: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_types_removed: Vec<String>,
}

impl PluginUpdateChanges {
    pub fn is_empty(&self) -> bool {
        self.permissions_added.is_empty()
            && self.permissions_removed.is_empty()
            && self.permissions_escalated.is_empty()
            && self.config_fields_added.is_empty()
            && self.config_fields_removed.is_empty()
            && self.config_fields_changed.is_empty()
            && self.allowed_hosts_added.is_empty()
            && self.allowed_hosts_removed.is_empty()
            && self.evidence_types_added.is_empty()
            && self.evidence_types_removed.is_empty()
    }

    /// Human-readable lines for dialogs and error messages.
    pub fn summary_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for scope in &self.permissions_added {
            lines.push(format!("New permission requested: {scope}"));
        }
        for scope in &self.permissions_escalated {
            lines.push(format!("Permission becomes writable: {scope}"));
        }
        for scope in &self.permissions_removed {
            lines.push(format!("Permission no longer requested: {scope}"));
        }
        for field in &self.config_fields_added {
            lines.push(format!("New configuration field: {field}"));
        }
        for field in &self.config_fields_changed {
            lines.push(format!("Configuration field changed: {field}"));
        }
        for field in &self.config_fields_removed {
            lines.push(format!("Configuration field removed: {field}"));
        }
        for host in &self.allowed_hosts_added {
            lines.push(format!("New network host requested: {host}"));
        }
        for host in &self.allowed_hosts_removed {
            lines.push(format!("Network host no longer requested: {host}"));
        }
        for kind in &self.evidence_types_added {
            lines.push(format!("New evidence type provided: {kind}"));
        }
        for kind in &self.evidence_types_removed {
            lines.push(format!("Evidence type no longer provided: {kind}"));
        }
        lines
    }
}

fn config_field_shape(field: &ConfigField) -> String {
    format!(
        "type={:?}, required={}, secret={}",
        field.field_type,
        field.required,
        is_secret_field(field)
    )
}

/// Diffs the trust-relevant surface of two manifests of the same plugin.
pub fn diff_manifests(old: &PluginManifest, new: &PluginManifest) -> PluginUpdateChanges {
    let old_perms: HashMap<&str, bool> = old
        .permissions
        .iter()
        .map(|p| (p.scope.as_str(), p.read_only))
        .collect();
    let new_perms: HashMap<&str, bool> = new
        .permissions
        .iter()
        .map(|p| (p.scope.as_str(), p.read_only))
        .collect();

    let mut changes = PluginUpdateChanges::default();
    for (scope, read_only) in &new_perms {
        match old_perms.get(scope) {
            None => changes.permissions_added.push(scope.to_string()),
            Some(true) if !read_only => {
                changes.permissions_escalated.push(scope.to_string());
            }
            _ => {}
        }
    }
    for scope in old_perms.keys() {
        if !new_perms.contains_key(scope) {
            changes.permissions_removed.push(scope.to_string());
        }
    }

    let old_fields: HashMap<&str, &ConfigField> = old
        .config_schema
        .iter()
        .map(|f| (f.name.as_str(), f))
        .collect();
    let new_fields: HashMap<&str, &ConfigField> = new
        .config_schema
        .iter()
        .map(|f| (f.name.as_str(), f))
        .collect();
    for (name, field) in &new_fields {
        match old_fields.get(name) {
            None => changes.config_fields_added.push(name.to_string()),
            Some(old_field) if config_field_shape(old_field) != config_field_shape(field) => {
                changes.config_fields_changed.push(format!(
                    "{name}: {} -> {}",
                    config_field_shape(old_field),
                    config_field_shape(field)
                ));
            }
            _ => {}
        }
    }
    for name in old_fields.keys() {
        if !new_fields.contains_key(name) {
            changes.config_fields_removed.push(name.to_string());
        }
    }

    let old_hosts: HashSet<&str> = old.allowed_hosts.iter().map(String::as_str).collect();
    let new_hosts: HashSet<&str> = new.allowed_hosts.iter().map(String::as_str).collect();
    for host in &new_hosts {
        if !old_hosts.contains(host) {
            changes.allowed_hosts_added.push(host.to_string());
        }
    }
    for host in &old_hosts {
        if !new_hosts.contains(host) {
            changes.allowed_hosts_removed.push(host.to_string());
        }
    }

    let old_evidence: HashSet<&str> = old
        .provides_evidence_types
        .iter()
        .map(String::as_str)
        .collect();
    let new_evidence: HashSet<&str> = new
        .provides_evidence_types
        .iter()
        .map(String::as_str)
        .collect();
    for kind in &new_evidence {
        if !old_evidence.contains(kind) {
            changes.evidence_types_added.push(kind.to_string());
        }
    }
    for kind in &old_evidence {
        if !new_evidence.contains(kind) {
            changes.evidence_types_removed.push(kind.to_string());
        }
    }

    for list in [
        &mut changes.permissions_added,
        &mut changes.permissions_removed,
        &mut changes.permissions_escalated,
        &mut changes.config_fields_added,
        &mut changes.config_fields_removed,
        &mut changes.config_fields_changed,
        &mut changes.allowed_hosts_added,
        &mut changes.allowed_hosts_removed,
        &mut changes.evidence_types_added,
        &mut changes.evidence_types_removed,
    ] {
        list.sort();
    }
    changes
}

// ---------------------------------------------------------------------------
// Connector configuration validation
// ---------------------------------------------------------------------------

/// A field is secret when either declaration says so. Manifests in the
/// wild use `type: secret` without `secret: true` and vice versa; treating
/// only one as secret leaks credentials into plain config.
pub fn is_secret_field(field: &ConfigField) -> bool {
    field.secret || field.field_type == ConfigFieldType::Secret
}

fn validate_config_value(field: &ConfigField, value: &Value) -> Result<(), String> {
    let name = &field.name;
    match field.field_type {
        ConfigFieldType::String | ConfigFieldType::Textarea | ConfigFieldType::Secret => {
            let text = value
                .as_str()
                .ok_or_else(|| format!("Configuration field '{name}' must be a string"))?;
            if field.required && text.trim().is_empty() {
                return Err(format!("Configuration field '{name}' must not be empty"));
            }
            if text.len() > 16_384 {
                return Err(format!("Configuration field '{name}' is too large"));
            }
        }
        ConfigFieldType::Url => {
            let text = value
                .as_str()
                .ok_or_else(|| format!("Configuration field '{name}' must be a URL string"))?;
            let trimmed = text.trim();
            let authority = trimmed
                .strip_prefix("https://")
                .or_else(|| trimmed.strip_prefix("http://"))
                .ok_or_else(|| {
                    format!("Configuration field '{name}' must be an http(s) URL with a host")
                })?;
            let host = authority.split(['/', '?', '#']).next().unwrap_or_default();
            if host.is_empty() || host.contains(char::is_whitespace) {
                return Err(format!(
                    "Configuration field '{name}' must be an http(s) URL with a host"
                ));
            }
            if host.contains('@') {
                return Err(format!(
                    "Configuration field '{name}' must not embed credentials in the URL; use a secret field"
                ));
            }
        }
        ConfigFieldType::Integer => {
            let number = value
                .as_i64()
                .ok_or_else(|| format!("Configuration field '{name}' must be an integer"))?;
            if let Some(min) = field.min_value
                && number < min
            {
                return Err(format!(
                    "Configuration field '{name}' must be at least {min}"
                ));
            }
            if let Some(max) = field.max_value
                && number > max
            {
                return Err(format!(
                    "Configuration field '{name}' must be at most {max}"
                ));
            }
        }
        ConfigFieldType::Boolean => {
            if !value.is_boolean() {
                return Err(format!(
                    "Configuration field '{name}' must be true or false"
                ));
            }
        }
        ConfigFieldType::Select => {
            let text = value
                .as_str()
                .ok_or_else(|| format!("Configuration field '{name}' must be a string"))?;
            if !field.options.is_empty() && !field.options.iter().any(|o| o == text) {
                return Err(format!(
                    "Configuration field '{name}' must be one of: {}",
                    field.options.join(", ")
                ));
            }
        }
    }
    Ok(())
}

/// Strictly validates connector config + secrets against the manifest and
/// returns the sanitized config to persist (declared non-secret fields
/// only, defaults applied). Unknown fields, secret fields smuggled into
/// plain config, undeclared secrets, wrong types and missing required
/// values are all rejected instead of silently dropped or stored.
pub fn validate_instance_config(
    manifest: &PluginManifest,
    config: &Map<String, Value>,
    secrets: &HashMap<String, String>,
) -> Result<Map<String, Value>, String> {
    let declared: HashMap<&str, &ConfigField> = manifest
        .config_schema
        .iter()
        .map(|f| (f.name.as_str(), f))
        .collect();

    for key in config.keys() {
        match declared.get(key.as_str()) {
            None => {
                return Err(format!(
                    "Unknown configuration field '{key}' for plugin '{}'",
                    manifest.id
                ));
            }
            Some(field) if is_secret_field(field) => {
                return Err(format!(
                    "Secret field '{key}' must be sent as a secret, not plain configuration"
                ));
            }
            _ => {}
        }
    }
    for (key, value) in secrets {
        match declared.get(key.as_str()) {
            None => {
                return Err(format!(
                    "Unknown secret field '{key}' for plugin '{}'",
                    manifest.id
                ));
            }
            Some(field) if !is_secret_field(field) => {
                return Err(format!(
                    "Field '{key}' is not declared as a secret in plugin '{}'",
                    manifest.id
                ));
            }
            _ => {}
        }
        if value.len() > 16_384 {
            return Err(format!("Secret field '{key}' is too large"));
        }
    }

    let mut sanitized = Map::new();
    for field in &manifest.config_schema {
        if is_secret_field(field) {
            if field.required && secrets.get(&field.name).is_none_or(|s| s.trim().is_empty()) {
                return Err(format!("Missing required secret field '{}'", field.name));
            }
            continue;
        }
        if let Some(value) = config.get(&field.name) {
            if value.is_null() {
                if field.required {
                    return Err(format!(
                        "Missing required configuration field '{}'",
                        field.name
                    ));
                }
                continue;
            }
            validate_config_value(field, value)?;
            sanitized.insert(field.name.clone(), value.clone());
        } else if let Some(default) = &field.default {
            validate_config_value(field, default)?;
            sanitized.insert(field.name.clone(), default.clone());
        } else if field.required {
            return Err(format!(
                "Missing required configuration field '{}'",
                field.name
            ));
        }
    }
    Ok(sanitized)
}

// ---------------------------------------------------------------------------
// Connector evidence validation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct ValidatedEvidence {
    pub records: Vec<EvidenceRecord>,
    /// Secret-redacted errors, including one per dropped record.
    pub errors: Vec<String>,
    pub dropped: usize,
}

fn truncate_chars(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_string()
    } else {
        let cut: String = text.chars().take(max).collect();
        format!("{cut}…")
    }
}

/// Redacts known secrets (and known secret patterns) from connector error
/// text and caps its length before it is stored or returned.
pub fn redact_connector_error(error: &str, known_secrets: &[&str]) -> String {
    truncate_chars(
        &redact_string(error, known_secrets),
        MAX_EVIDENCE_ERROR_CHARS,
    )
}

fn evidence_record_problem(
    record: &EvidenceRecord,
    declared_types: &HashSet<&str>,
    now: DateTime<Utc>,
) -> Option<String> {
    if record.evidence_type.trim().is_empty() {
        return Some("evidence record has no evidence_type".to_string());
    }
    if !declared_types.contains(record.evidence_type.as_str()) {
        return Some(format!(
            "evidence_type '{}' is not declared in the plugin manifest provides_evidence_types",
            record.evidence_type
        ));
    }
    if record.resource_id.trim().is_empty() || record.resource_id.len() > 512 {
        return Some(format!(
            "evidence record of type '{}' has an empty or oversized resource_id",
            record.evidence_type
        ));
    }
    if record.resource_name.len() > 1_024 {
        return Some(format!(
            "evidence record '{}' has an oversized resource_name",
            record.resource_id
        ));
    }
    if record.collected_at > now + Duration::minutes(MAX_EVIDENCE_FUTURE_SKEW_MINUTES) {
        return Some(format!(
            "evidence record '{}' is timestamped in the future ({})",
            record.resource_id,
            record.collected_at.to_rfc3339()
        ));
    }
    if record.collected_at < now - Duration::days(MAX_EVIDENCE_AGE_DAYS) {
        return Some(format!(
            "evidence record '{}' is timestamped too far in the past ({})",
            record.resource_id,
            record.collected_at.to_rfc3339()
        ));
    }
    let size = serde_json::to_vec(record)
        .map(|v| v.len())
        .unwrap_or(usize::MAX);
    if size > MAX_EVIDENCE_RECORD_BYTES {
        return Some(format!(
            "evidence record '{}' exceeds the {} KB per-record limit",
            record.resource_id,
            MAX_EVIDENCE_RECORD_BYTES / 1024
        ));
    }
    None
}

/// Validates a connector batch before anything is stored: declared
/// evidence types only, sane timestamps, per-record and per-batch size
/// limits, and secret-redacted errors. Invalid records are dropped and
/// reported, never stored, so they cannot pass controls the plugin was
/// never declared for.
pub fn validate_evidence_batch(
    manifest: &PluginManifest,
    batch: EvidenceBatch,
    now: DateTime<Utc>,
    known_secrets: &[&str],
) -> ValidatedEvidence {
    let declared_types: HashSet<&str> = manifest
        .provides_evidence_types
        .iter()
        .map(String::as_str)
        .collect();

    let mut errors: Vec<String> = batch
        .errors
        .iter()
        .take(MAX_EVIDENCE_ERRORS)
        .map(|e| redact_connector_error(e, known_secrets))
        .collect();
    if batch.errors.len() > MAX_EVIDENCE_ERRORS {
        errors.push(format!(
            "…and {} more connector errors (truncated)",
            batch.errors.len() - MAX_EVIDENCE_ERRORS
        ));
    }

    let mut records = Vec::new();
    let mut dropped = 0usize;
    let mut total_bytes = 0usize;
    for (index, record) in batch.records.into_iter().enumerate() {
        if index >= MAX_EVIDENCE_RECORDS_PER_BATCH {
            dropped += 1;
            if errors.len() < MAX_EVIDENCE_ERRORS {
                errors.push(format!(
                    "evidence batch exceeds the {MAX_EVIDENCE_RECORDS_PER_BATCH}-record limit; extra records dropped"
                ));
            }
            continue;
        }
        if let Some(problem) = evidence_record_problem(&record, &declared_types, now) {
            dropped += 1;
            if errors.len() < MAX_EVIDENCE_ERRORS {
                errors.push(redact_connector_error(
                    &format!("Dropped invalid connector evidence: {problem}"),
                    known_secrets,
                ));
            }
            continue;
        }
        let size = serde_json::to_vec(&record).map(|v| v.len()).unwrap_or(0);
        if total_bytes + size > MAX_EVIDENCE_BATCH_BYTES {
            dropped += 1;
            if errors.len() < MAX_EVIDENCE_ERRORS {
                errors.push(format!(
                    "evidence batch exceeds the {} MB limit; extra records dropped",
                    MAX_EVIDENCE_BATCH_BYTES / (1024 * 1024)
                ));
            }
            continue;
        }
        total_bytes += size;
        records.push(record);
    }

    ValidatedEvidence {
        records,
        errors,
        dropped,
    }
}

// ---------------------------------------------------------------------------
// Integrity hashing
// ---------------------------------------------------------------------------

/// SHA-256 of the plugin manifest file, whichever spelling is present.
pub fn manifest_sha256_hex(plugin_dir: &Path) -> Result<String, String> {
    let manifest_path = if plugin_dir.join("manifest.yaml").is_file() {
        plugin_dir.join("manifest.yaml")
    } else if plugin_dir.join("manifest.yml").is_file() {
        plugin_dir.join("manifest.yml")
    } else {
        return Err("Missing manifest.yaml in plugin directory".to_string());
    };
    let bytes = std::fs::read(&manifest_path)
        .map_err(|e| format!("Failed reading manifest for SHA-256 verification: {e}"))?;
    Ok(hex::encode(Sha256::digest(&bytes)))
}

fn collect_tree_files(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, std::path::PathBuf)>,
) -> Result<(), String> {
    let entries =
        std::fs::read_dir(dir).map_err(|e| format!("Failed reading '{}': {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("Dir entry error: {e}"))?;
        let path = entry.path();
        let file_type = entry
            .file_type()
            .map_err(|e| format!("File type error: {e}"))?;
        let name = entry.file_name().to_string_lossy().to_string();
        // Interpreter caches are regenerated at runtime and are not part
        // of the installed artifact.
        if name == "__pycache__" || name.ends_with(".pyc") || name == ".DS_Store" {
            continue;
        }
        if file_type.is_symlink() {
            return Err(format!(
                "Symlink '{}' inside plugin directory is not allowed",
                path.display()
            ));
        }
        if file_type.is_dir() {
            collect_tree_files(root, &path, out)?;
        } else if file_type.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|e| format!("Path error: {e}"))?
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, path));
        }
    }
    Ok(())
}

/// Deterministic SHA-256 over every file in the plugin directory
/// (relative path + content hash, sorted). Recorded at install and
/// re-verified on sync and before collection, so tampering with any
/// plugin file — not just the manifest — is detected.
pub fn plugin_tree_sha256_hex(plugin_dir: &Path) -> Result<String, String> {
    let mut files = Vec::new();
    collect_tree_files(plugin_dir, plugin_dir, &mut files)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let mut hasher = Sha256::new();
    for (rel, path) in &files {
        let bytes =
            std::fs::read(path).map_err(|e| format!("Failed reading '{}': {e}", path.display()))?;
        hasher.update(rel.as_bytes());
        hasher.update([0u8]);
        hasher.update(Sha256::digest(&bytes));
        hasher.update([0u8]);
    }
    Ok(hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::{CollectionStatus, MapValue, PermissionDecl, PluginType};
    use serde_json::json;

    fn manifest() -> PluginManifest {
        serde_json::from_value(json!({
            "schema_version": "1.0.0",
            "id": "vendor.sample",
            "name": "Sample",
            "version": "1.0.0",
            "plugin_type": "platform",
            "sdk_version": ">=0.1.0,<0.2.0",
            "entrypoint": "plugin.mjs",
            "description": "Sample",
            "permissions": [{"scope": "users:read", "reason": "list", "read_only": true}],
            "provides_evidence_types": ["sample.users"],
            "config_schema": [
                {"name": "org_slug", "label": "Org", "type": "string", "required": true},
                {"name": "api_token", "label": "Token", "type": "secret", "required": true},
                {"name": "region", "label": "Region", "type": "select", "options": ["in", "eu"]},
                {"name": "port", "label": "Port", "type": "integer", "min_value": 1, "max_value": 65535},
                {"name": "base_url", "label": "URL", "type": "url"}
            ]
        }))
        .unwrap()
    }

    #[test]
    fn version_ordering_and_downgrade() {
        assert_eq!(compare_versions("1.2.0", "1.10.0"), Some(Ordering::Less));
        assert_eq!(compare_versions("v2.0.0", "2.0"), Some(Ordering::Equal));
        assert_eq!(
            compare_versions("1.0.0-beta.1", "1.0.0"),
            Some(Ordering::Less)
        );
        assert_eq!(compare_versions("latest", "1.0.0"), None);
        assert!(is_downgrade("2.0.0", "1.9.9"));
        assert!(!is_downgrade("1.0.0", "1.0.0"));
        assert!(!is_downgrade("1.0.0", "2.0.0"));
    }

    #[test]
    fn sdk_ranges() {
        assert!(sdk_range_allows(">=0.1.0,<0.2.0").unwrap());
        assert!(sdk_range_allows("0.1.0").unwrap());
        assert!(sdk_range_allows("*").unwrap());
        assert!(!sdk_range_allows(">=0.2.0").unwrap());
        assert!(!sdk_range_allows("<0.1.0").unwrap());
        assert!(!sdk_range_allows("^0.2.0").unwrap());
        assert!(sdk_range_allows("^0.1.0").unwrap());
        assert!(sdk_range_allows("not-a-range").is_err());
        let mut m = manifest();
        assert!(check_manifest_compatibility(&m).is_ok());
        m.sdk_version = ">=9.0.0".to_string();
        assert!(check_manifest_compatibility(&m).is_err());
        m.sdk_version = ">=0.1.0".to_string();
        m.schema_version = "2.0.0".to_string();
        assert!(check_manifest_compatibility(&m).is_err());
    }

    #[test]
    fn manifest_diff_covers_permissions_config_and_evidence() {
        let old = manifest();
        let mut new = manifest();
        new.permissions = vec![
            PermissionDecl {
                scope: "users:read".to_string(),
                reason: "list".to_string(),
                read_only: false,
            },
            PermissionDecl {
                scope: "billing:read".to_string(),
                reason: "invoices".to_string(),
                read_only: true,
            },
        ];
        new.allowed_hosts = vec!["api.example.com".into()];
        new.provides_evidence_types = vec!["sample.users".into(), "sample.billing".into()];
        new.config_schema.retain(|f| f.name != "port");
        let changes = diff_manifests(&old, &new);
        assert_eq!(changes.permissions_added, vec!["billing:read"]);
        assert_eq!(changes.permissions_escalated, vec!["users:read"]);
        assert_eq!(changes.allowed_hosts_added, vec!["api.example.com"]);
        assert!(
            changes
                .summary_lines()
                .iter()
                .any(|line| line.contains("api.example.com"))
        );
        assert_eq!(changes.evidence_types_added, vec!["sample.billing"]);
        assert_eq!(changes.config_fields_removed, vec!["port"]);
        assert!(!changes.is_empty());
        assert!(diff_manifests(&old, &old).is_empty());
    }

    #[test]
    fn strict_config_validation() {
        let m = manifest();
        let config: Map<String, Value> = serde_json::from_value(json!({
            "org_slug": "acme", "region": "in", "port": 443,
            "base_url": "https://example.com"
        }))
        .unwrap();
        let secrets = HashMap::from([("api_token".to_string(), "tok".to_string())]);
        assert!(validate_instance_config(&m, &config, &secrets).is_ok());

        // type: secret without secret: true is still a secret.
        let mut in_config = config.clone();
        in_config.insert("api_token".into(), json!("tok"));
        assert!(validate_instance_config(&m, &in_config, &secrets).is_err());
        // Unknown config and unknown secrets are rejected, not dropped.
        let mut unknown = config.clone();
        unknown.insert("surprise".into(), json!(1));
        assert!(validate_instance_config(&m, &unknown, &secrets).is_err());
        let bad_secrets = HashMap::from([
            ("api_token".to_string(), "tok".to_string()),
            ("org_slug".to_string(), "acme".to_string()),
        ]);
        assert!(validate_instance_config(&m, &config, &bad_secrets).is_err());
        // Missing required secret, bad select, out-of-range integer,
        // credential-bearing URL, wrong types.
        assert!(validate_instance_config(&m, &config, &HashMap::new()).is_err());
        for bad in [
            json!({"org_slug": "acme", "region": "us"}),
            json!({"org_slug": "acme", "port": 70000}),
            json!({"org_slug": "acme", "port": "443"}),
            json!({"org_slug": "acme", "base_url": "https://user:pass@example.com"}),
            json!({"org_slug": "acme", "base_url": "ftp://example.com"}),
            json!({"region": "in"}),
        ] {
            let cfg: Map<String, Value> = serde_json::from_value(bad).unwrap();
            assert!(
                validate_instance_config(&m, &cfg, &secrets).is_err(),
                "{cfg:?}"
            );
        }
    }

    fn record(evidence_type: &str, collected_at: DateTime<Utc>) -> EvidenceRecord {
        EvidenceRecord {
            schema_version: "1.0.0".to_string(),
            evidence_type: evidence_type.to_string(),
            resource_id: "r1".to_string(),
            resource_name: "Resource 1".to_string(),
            source_plugin_id: "vendor.sample".to_string(),
            collection_status: CollectionStatus::Complete,
            collected_at,
            raw: MapValue::new(),
            normalized: MapValue::new(),
            collection_error: None,
            content_hash: None,
        }
    }

    #[test]
    fn evidence_batch_validation() {
        let m = manifest();
        let now = Utc::now();
        let batch = EvidenceBatch {
            status: CollectionStatus::Complete,
            records: vec![
                record("sample.users", now),
                record("sample.undeclared", now),
                record("sample.users", now + Duration::days(2)),
                record("sample.users", now - Duration::days(3650)),
            ],
            errors: vec!["auth failed for token tok-super-secret".to_string()],
        };
        let validated = validate_evidence_batch(&m, batch, now, &["tok-super-secret"]);
        assert_eq!(validated.records.len(), 1);
        assert_eq!(validated.dropped, 3);
        assert!(
            validated
                .errors
                .iter()
                .all(|e| !e.contains("tok-super-secret")),
            "{:?}",
            validated.errors
        );
        assert_eq!(m.plugin_type, PluginType::Platform);
    }

    #[test]
    fn tree_hash_detects_any_file_change() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("manifest.yaml"), "id: x\n").unwrap();
        std::fs::write(dir.path().join("plugin.mjs"), "export {}\n").unwrap();
        let before = plugin_tree_sha256_hex(dir.path()).unwrap();
        assert_eq!(before, plugin_tree_sha256_hex(dir.path()).unwrap());
        std::fs::write(dir.path().join("plugin.mjs"), "export { evil: 1 }\n").unwrap();
        assert_ne!(before, plugin_tree_sha256_hex(dir.path()).unwrap());
        std::fs::create_dir_all(dir.path().join("__pycache__")).unwrap();
        std::fs::write(dir.path().join("__pycache__/x.pyc"), "cache").unwrap();
        let with_cache = plugin_tree_sha256_hex(dir.path()).unwrap();
        std::fs::write(dir.path().join("__pycache__/y.pyc"), "cache2").unwrap();
        assert_eq!(with_cache, plugin_tree_sha256_hex(dir.path()).unwrap());
    }
}
