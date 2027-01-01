use std::collections::{HashMap, HashSet};
use std::io::{Cursor, Read};
use std::path::{Component, Path, PathBuf};

use chrono::{DateTime, Utc};
use flate2::read::GzDecoder;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tar::{Archive, EntryType};
use zip::ZipArchive;

use crate::contracts::{PluginType, RuleEngine, RuntimeKind};
use crate::core::audit::append_audit_event;
use crate::core::plugin_lifecycle::{
    PluginUpdateChanges, check_manifest_compatibility, compare_versions, diff_manifests,
    is_downgrade, manifest_sha256_hex, plugin_tree_sha256_hex,
};
use crate::core::plugin_loader::{
    PluginRegistry, SyncSummary, discover_plugins, reconcile_compliance_plugins,
};
use crate::db::{now_iso, parse_dt};

const MAX_ARCHIVE_BYTES: usize = 50 * 1024 * 1024;
const MAX_UNPACKED_BYTES: u64 = 128 * 1024 * 1024;
const MAX_ARCHIVE_ENTRIES: usize = 4000;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PluginProvenance {
    #[serde(default)]
    pub repository_url: Option<String>,
    #[serde(default)]
    pub commit_sha: Option<String>,
    #[serde(default)]
    pub artifact_sha256: Option<String>,
    #[serde(default)]
    pub manifest_sha256: Option<String>,
    /// Whole-tree hash of the installed plugin directory, recorded at
    /// install and re-verified on sync and before collection.
    #[serde(default)]
    pub tree_sha256: Option<String>,
    #[serde(default)]
    pub verified_by: Option<String>,
    #[serde(default)]
    pub verified_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledPluginRecord {
    pub plugin_id: String,
    pub plugin_type: String,
    pub dir_name: String,
    pub source: String,
    pub enabled: bool,
    pub version: String,
    pub name: String,
    pub installed_by: String,
    pub installed_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub control_count: usize,
    pub removable: bool,
    /// `verified`, `baselined` (hash recorded on first sync) or
    /// `mismatch` (files changed since install; plugin disabled).
    #[serde(default)]
    pub integrity_status: String,
    /// Permission/configuration changes applied by this update, when the
    /// install was an update that changed them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_changes: Option<PluginUpdateChanges>,
    /// Non-fatal pack-integrity warnings for the user, for example local
    /// edits detected on disk or an update that preserved a disabled
    /// state. Empty when nothing needs attention.
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(flatten, default)]
    pub provenance: PluginProvenance,
}

pub fn sanitize_plugin_dir_name(plugin_id: &str) -> Result<String, String> {
    let cleaned: String = plugin_id
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('.').to_string();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        return Err("Invalid plugin id for directory name".to_string());
    }
    Ok(trimmed)
}

fn sanitize_archive_entry_path(raw: &Path) -> Result<PathBuf, String> {
    if raw.is_absolute() {
        return Err(format!(
            "Absolute path '{}' forbidden in plugin archive",
            raw.display()
        ));
    }
    let mut clean = PathBuf::new();
    for comp in raw.components() {
        match comp {
            Component::Normal(part) => {
                let s = part.to_string_lossy();
                if s.contains('\\') || s == ".." {
                    return Err(format!("Unsafe path component '{s}' in plugin archive"));
                }
                clean.push(part);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "Path traversal '{}' forbidden in plugin archive",
                    raw.display()
                ));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err("Empty archive path".to_string());
    }
    Ok(clean)
}

fn extract_tar_gz(bytes: &[u8], dest: &Path) -> Result<(), String> {
    let gz = GzDecoder::new(Cursor::new(bytes));
    let mut archive = Archive::new(gz);
    let entries = archive
        .entries()
        .map_err(|e| format!("Invalid tar.gz archive: {e}"))?;

    let mut total_unpacked: u64 = 0;
    let mut count: usize = 0;

    for entry_res in entries {
        count += 1;
        if count > MAX_ARCHIVE_ENTRIES {
            return Err("Plugin archive exceeds maximum file count limit".to_string());
        }
        let mut entry = entry_res.map_err(|e| format!("Failed reading tar entry: {e}"))?;
        let etype = entry.header().entry_type();
        let raw_path = entry
            .path()
            .map_err(|e| format!("Invalid tar entry path: {e}"))?
            .to_path_buf();

        if matches!(
            etype,
            EntryType::XHeader
                | EntryType::XGlobalHeader
                | EntryType::GNULongName
                | EntryType::GNULongLink
        ) {
            continue;
        }
        if matches!(
            etype,
            EntryType::Symlink
                | EntryType::Link
                | EntryType::Char
                | EntryType::Block
                | EntryType::Fifo
        ) {
            return Err(format!(
                "Unsupported special/link entry '{}' in plugin archive",
                raw_path.display()
            ));
        }

        let rel = match sanitize_archive_entry_path(&raw_path) {
            Ok(p) => p,
            Err(_) if raw_path == Path::new(".") || raw_path == Path::new("./") => continue,
            Err(e) => return Err(e),
        };
        let target = dest.join(&rel);

        if etype == EntryType::Directory {
            std::fs::create_dir_all(&target)
                .map_err(|e| format!("Failed creating plugin subdirectory: {e}"))?;
            continue;
        }
        if etype != EntryType::Regular && etype != EntryType::Continuous {
            continue;
        }

        let size = entry.header().size().unwrap_or(0);
        total_unpacked = total_unpacked.saturating_add(size);
        if total_unpacked > MAX_UNPACKED_BYTES {
            return Err("Plugin archive exceeds maximum unpacked size limit".to_string());
        }

        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("Failed creating parent directory: {e}"))?;
        }

        let mut buf = Vec::with_capacity(usize::try_from(size).unwrap_or(0).min(1024 * 1024));
        entry
            .by_ref()
            .take(MAX_UNPACKED_BYTES)
            .read_to_end(&mut buf)
            .map_err(|e| format!("Failed extracting '{}': {e}", rel.display()))?;
        std::fs::write(&target, &buf)
            .map_err(|e| format!("Failed writing '{}': {e}", rel.display()))?;

        #[cfg(unix)]
        if let Ok(mode) = entry.header().mode()
            && (mode & 0o111) != 0
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755));
        }
    }

    Ok(())
}

fn extract_zip(bytes: &[u8], dest: &Path) -> Result<(), String> {
    let mut archive =
        ZipArchive::new(Cursor::new(bytes)).map_err(|e| format!("Invalid ZIP archive: {e}"))?;
    if archive.len() > MAX_ARCHIVE_ENTRIES {
        return Err("ZIP archive exceeds maximum entry limit".to_string());
    }

    let mut total_unpacked: u64 = 0;
    for i in 0..archive.len() {
        let mut file = archive
            .by_index(i)
            .map_err(|e| format!("Failed reading ZIP entry: {e}"))?;
        let raw_name = file
            .name()
            .map_err(|e| format!("Invalid ZIP entry header: {e}"))?
            .into_owned();
        if file.is_symlink() {
            return Err(format!(
                "Symlink entry '{raw_name}' forbidden in plugin ZIP"
            ));
        }
        let rel = match sanitize_archive_entry_path(Path::new(&raw_name)) {
            Ok(p) => p,
            Err(_) if raw_name == "./" || raw_name == "." => continue,
            Err(e) => return Err(e),
        };
        let target = dest.join(&rel);

        if file.is_dir() {
            std::fs::create_dir_all(&target)
                .map_err(|e| format!("Failed creating ZIP dir: {e}"))?;
            continue;
        }

        total_unpacked = total_unpacked.saturating_add(file.size());
        if total_unpacked > MAX_UNPACKED_BYTES {
            return Err("Plugin ZIP exceeds maximum unpacked size limit".to_string());
        }

        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("Failed creating ZIP parent dir: {e}"))?;
        }

        let mut buf = Vec::new();
        file.by_ref()
            .take(MAX_UNPACKED_BYTES)
            .read_to_end(&mut buf)
            .map_err(|e| format!("Failed extracting '{}': {e}", rel.display()))?;
        std::fs::write(&target, &buf)
            .map_err(|e| format!("Failed writing '{}': {e}", rel.display()))?;

        #[cfg(unix)]
        if let Some(mode) = file.unix_mode()
            && (mode & 0o111) != 0
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755));
        }
    }

    Ok(())
}

fn find_plugin_root(staging: &Path) -> Result<PathBuf, String> {
    if staging.join("manifest.yaml").is_file() || staging.join("manifest.yml").is_file() {
        return Ok(staging.to_path_buf());
    }

    let dirs: Vec<PathBuf> = std::fs::read_dir(staging)
        .map_err(|e| format!("Failed reading extracted staging dir: {e}"))?
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .filter(|p| {
            p.is_dir()
                && p.file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| !n.starts_with('.') && n != "__MACOSX")
        })
        .collect();

    if dirs.len() == 1 {
        let single = &dirs[0];
        if single.join("manifest.yaml").is_file() || single.join("manifest.yml").is_file() {
            return Ok(single.clone());
        }
    }

    Err(
        "Plugin archive must contain 'manifest.yaml' at root or inside a single top-level directory"
            .to_string(),
    )
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dst)
        .map_err(|e| format!("Failed creating '{}': {e}", dst.display()))?;
    for entry in
        std::fs::read_dir(src).map_err(|e| format!("Failed reading '{}': {e}", src.display()))?
    {
        let entry = entry.map_err(|e| format!("Dir entry error: {e}"))?;
        let file_type = entry
            .file_type()
            .map_err(|e| format!("File type error: {e}"))?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        if file_type.is_symlink() {
            return Err("Symlinks are not allowed inside plugin directories".to_string());
        }
        if file_type.is_dir() {
            copy_dir_recursive(&src_path, &dst_path)?;
        } else if file_type.is_file() {
            std::fs::copy(&src_path, &dst_path)
                .map_err(|e| format!("Failed copying '{}': {e}", src_path.display()))?;
            #[cfg(unix)]
            if let Ok(meta) = std::fs::metadata(&src_path) {
                let _ = std::fs::set_permissions(&dst_path, meta.permissions());
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn upsert_installed_plugin_row(
    conn: &Connection,
    plugin_id: &str,
    plugin_type: &str,
    dir_name: &str,
    source: &str,
    version: &str,
    name: &str,
    actor: &str,
    control_count: usize,
    provenance: &PluginProvenance,
    existing: Option<&ExistingInstallRow>,
    update_changes: Option<PluginUpdateChanges>,
    warnings: Vec<String>,
) -> Result<InstalledPluginRecord, String> {
    let now = now_iso();
    // An update keeps the previous enabled state: a disabled plugin stays
    // disabled across updates until an admin explicitly re-enables it.
    let enabled = existing.map(|row| row.enabled).unwrap_or(true);
    let installed_by = existing
        .map(|row| row.installed_by.clone())
        .unwrap_or_else(|| actor.to_string());
    let installed_at = existing
        .map(|row| row.installed_at.clone())
        .unwrap_or_else(|| now.clone());
    conn.execute(
        "INSERT INTO installed_plugins (
            plugin_id, plugin_type, dir_name, source, enabled, version, name, installed_by, installed_at, updated_at,
            repository_url, commit_sha, artifact_sha256, manifest_sha256, tree_sha256, verified_by, verified_at
         )
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)
         ON CONFLICT(plugin_id) DO UPDATE SET
           plugin_type = excluded.plugin_type,
           dir_name = excluded.dir_name,
           source = excluded.source,
           enabled = excluded.enabled,
           version = excluded.version,
           name = excluded.name,
           updated_at = excluded.updated_at,
           repository_url = excluded.repository_url,
           commit_sha = excluded.commit_sha,
           artifact_sha256 = excluded.artifact_sha256,
           manifest_sha256 = excluded.manifest_sha256,
           tree_sha256 = excluded.tree_sha256,
           verified_by = excluded.verified_by,
           verified_at = excluded.verified_at",
        params![
            plugin_id,
            plugin_type,
            dir_name,
            source,
            if enabled { 1i64 } else { 0i64 },
            version,
            name,
            &installed_by,
            &installed_at,
            &now,
            &provenance.repository_url,
            &provenance.commit_sha,
            &provenance.artifact_sha256,
            &provenance.manifest_sha256,
            &provenance.tree_sha256,
            &provenance.verified_by,
            &provenance.verified_at,
        ],
    )
    .map_err(|e| format!("Failed persisting installed plugin metadata: {e}"))?;

    Ok(InstalledPluginRecord {
        plugin_id: plugin_id.to_string(),
        plugin_type: plugin_type.to_string(),
        dir_name: dir_name.to_string(),
        source: source.to_string(),
        enabled,
        version: version.to_string(),
        name: name.to_string(),
        installed_by,
        installed_at: parse_dt(&installed_at),
        updated_at: parse_dt(&now),
        control_count,
        removable: true,
        integrity_status: "verified".to_string(),
        update_changes,
        warnings,
        provenance: provenance.clone(),
    })
}

#[derive(Debug, Clone)]
struct ExistingInstallRow {
    version: String,
    enabled: bool,
    installed_by: String,
    installed_at: String,
    dir_name: String,
    source: String,
    provenance: PluginProvenance,
}

fn load_existing_install_row(
    conn: &Connection,
    plugin_id: &str,
) -> Result<Option<ExistingInstallRow>, String> {
    conn.query_row(
        "SELECT version, enabled, installed_by, installed_at, dir_name, source,
                repository_url, commit_sha, artifact_sha256, manifest_sha256, tree_sha256,
                verified_by, verified_at
         FROM installed_plugins WHERE plugin_id = ?1",
        params![plugin_id],
        |r| {
            Ok(ExistingInstallRow {
                version: r.get(0)?,
                enabled: r.get::<_, i64>(1)? != 0,
                installed_by: r.get(2)?,
                installed_at: r.get(3)?,
                dir_name: r.get(4)?,
                source: r.get(5)?,
                provenance: PluginProvenance {
                    repository_url: r.get(6)?,
                    commit_sha: r.get(7)?,
                    artifact_sha256: r.get(8)?,
                    manifest_sha256: r.get(9)?,
                    tree_sha256: r.get(10)?,
                    verified_by: r.get(11)?,
                    verified_at: r.get(12)?,
                },
            })
        },
    )
    .optional()
    .map_err(|e| format!("Failed querying installed plugin '{plugin_id}': {e}"))
}

/// Restores the pre-install database row after a failed update so the
/// database never describes files that were rolled back.
fn restore_install_row(
    conn: &Connection,
    plugin_id: &str,
    plugin_type: &str,
    name: &str,
    existing: Option<&ExistingInstallRow>,
) {
    match existing {
        Some(row) => {
            let _ = conn.execute(
                "UPDATE installed_plugins SET plugin_type = ?1, dir_name = ?2, source = ?3,
                        enabled = ?4, version = ?5, name = ?6, installed_by = ?7,
                        installed_at = ?8, repository_url = ?9, commit_sha = ?10,
                        artifact_sha256 = ?11, manifest_sha256 = ?12, tree_sha256 = ?13,
                        verified_by = ?14, verified_at = ?15
                 WHERE plugin_id = ?16",
                params![
                    plugin_type,
                    &row.dir_name,
                    &row.source,
                    if row.enabled { 1i64 } else { 0i64 },
                    &row.version,
                    name,
                    &row.installed_by,
                    &row.installed_at,
                    &row.provenance.repository_url,
                    &row.provenance.commit_sha,
                    &row.provenance.artifact_sha256,
                    &row.provenance.manifest_sha256,
                    &row.provenance.tree_sha256,
                    &row.provenance.verified_by,
                    &row.provenance.verified_at,
                    plugin_id,
                ],
            );
        }
        None => {
            let _ = conn.execute(
                "DELETE FROM installed_plugins WHERE plugin_id = ?1",
                params![plugin_id],
            );
        }
    }
}

#[derive(Debug, Default)]
struct StageInstallConstraints<'a> {
    require_pure_yaml: bool,
    expected_plugin_id: Option<&'a str>,
    expected_version: Option<&'a str>,
    expected_manifest_sha256: Option<&'a str>,
    /// Marketplace installs: the hosts the install warning showed.
    /// The archive manifest must declare exactly these, so what the
    /// admin approved is what the sandbox will allow.
    expected_allowed_hosts: Option<&'a [String]>,
    acknowledge_changes: bool,
    confirm_overwrite_local_edits: bool,
}

#[allow(clippy::too_many_arguments)]
fn commit_staged_plugin(
    staged_root: &Path,
    plugins_dir: &Path,
    conn: &Connection,
    source: &str,
    actor: &str,
    org_id: Option<&str>,
    entity_id: Option<&str>,
    provenance: &PluginProvenance,
    constraints: StageInstallConstraints<'_>,
) -> Result<(PluginRegistry, InstalledPluginRecord), String> {
    let validate_container = tempfile::tempdir()
        .map_err(|e| format!("Failed creating plugin validation staging dir: {e}"))?;
    let candidate_dir = validate_container.path().join("candidate");
    copy_dir_recursive(staged_root, &candidate_dir)?;

    let candidate_manifest_hash = manifest_sha256_hex(&candidate_dir)?;
    if let Some(expected_manifest_hash) = constraints.expected_manifest_sha256
        && !candidate_manifest_hash.eq_ignore_ascii_case(expected_manifest_hash)
    {
        return Err(format!(
            "Manifest integrity mismatch (expected {expected_manifest_hash}, got {candidate_manifest_hash})"
        ));
    }
    let candidate_tree_hash = plugin_tree_sha256_hex(&candidate_dir)?;

    let staged_registry = discover_plugins(validate_container.path());
    if let Some(err) = staged_registry.load_errors.get("candidate") {
        return Err(format!("Plugin package validation failed: {err}"));
    }

    let (manifest, plugin_type, control_count, candidate_framework) = if let Some(p) =
        staged_registry.platform_plugins.values().next()
    {
        if constraints.require_pure_yaml {
            return Err("YAML installer accepts compliance plugins only; use Archive Upload for platform plugins".to_string());
        }
        (p.manifest.clone(), "platform".to_string(), 0usize, None)
    } else if let Some(c) = staged_registry.compliance_plugins.values().next() {
        if constraints.require_pure_yaml
            && (c.manifest.runtime == Some(RuntimeKind::Node)
                || c.manifest.runtime == Some(RuntimeKind::Binary)
                || c.controls
                    .iter()
                    .any(|ctrl| ctrl.rule.engine == RuleEngine::Subprocess))
        {
            return Err(
                "YAML pack installer supports declarative YAML/manual rules only; upload an archive for subprocess compliance plugins"
                    .to_string(),
            );
        }
        (
            c.manifest.clone(),
            "compliance".to_string(),
            c.controls.len(),
            Some((
                c.manifest.framework.clone().unwrap_or_default(),
                c.effective_framework_version(),
                c.controls
                    .iter()
                    .map(|ctrl| {
                        (
                            ctrl.framework.clone(),
                            ctrl.framework_version.clone(),
                            ctrl.control_id.clone(),
                        )
                    })
                    .collect::<Vec<_>>(),
            )),
        )
    } else {
        return Err("No valid platform or compliance plugin found in package".to_string());
    };
    let plugin_id = manifest.id.clone();
    let version = manifest.version.clone();
    let name = manifest.name.clone();

    if let Some(expected_id) = constraints.expected_plugin_id
        && plugin_id != expected_id
    {
        return Err(format!(
            "Archive manifest id '{plugin_id}' does not match expected plugin_id '{expected_id}'"
        ));
    }
    if let Some(expected_ver) = constraints.expected_version
        && version != expected_ver
    {
        return Err(format!(
            "Archive manifest version '{version}' does not match pinned version '{expected_ver}'"
        ));
    }

    if let Some(expected_hosts) = constraints.expected_allowed_hosts {
        let normalize = |hosts: &[String]| {
            let mut normalized: Vec<String> = hosts
                .iter()
                .map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase())
                .collect();
            normalized.sort();
            normalized
        };
        if normalize(expected_hosts) != normalize(&manifest.allowed_hosts) {
            return Err(format!(
                "Archive manifest allowed_hosts {:?} do not match the Marketplace listing {:?} shown in the install warning; installation aborted",
                manifest.allowed_hosts, expected_hosts
            ));
        }
    }

    // SDK/schema compatibility is checked before anything on disk moves.
    check_manifest_compatibility(&manifest)?;

    std::fs::create_dir_all(plugins_dir)
        .map_err(|e| format!("Failed creating plugins directory: {e}"))?;

    let existing_row = load_existing_install_row(conn, &plugin_id)?;
    let current_registry = discover_plugins(plugins_dir);
    let old_manifest = current_registry
        .platform_plugins
        .get(&plugin_id)
        .map(|p| p.manifest.clone())
        .or_else(|| {
            current_registry
                .compliance_plugins
                .get(&plugin_id)
                .map(|c| c.manifest.clone())
        });
    let existing_version = existing_row
        .as_ref()
        .map(|row| row.version.clone())
        .or_else(|| old_manifest.as_ref().map(|m| m.version.clone()));

    let mut update_changes = None;
    if let Some(installed_version) = &existing_version {
        if is_downgrade(installed_version, &version) {
            return Err(format!(
                "Refusing to downgrade plugin '{plugin_id}' from {installed_version} to {version}. Downgrades are blocked; uninstall first if you really need the older version."
            ));
        }
        let changes = old_manifest
            .as_ref()
            .map(|old| diff_manifests(old, &manifest))
            .unwrap_or_default();
        let unorderable = installed_version != &version
            && compare_versions(&version, installed_version).is_none();
        if (!changes.is_empty() || unorderable) && !constraints.acknowledge_changes {
            let mut summary = changes.summary_lines();
            if unorderable {
                summary.push(format!(
                    "Version change {installed_version} -> {version} cannot be ordered automatically"
                ));
            }
            let payload = serde_json::json!({
                "plugin_id": plugin_id,
                "from_version": installed_version,
                "to_version": version,
                "changes": changes,
                "summary": summary,
            });
            return Err(format!("UPDATE_CHANGES_REQUIRE_ACK:{payload}"));
        }
        if !changes.is_empty() {
            update_changes = Some(changes);
        }
    }

    let dir_name = sanitize_plugin_dir_name(&plugin_id)?;
    let target_dir = plugins_dir.join(&dir_name);

    // Collision checks against what is already installed, before any
    // file is replaced: same id with a different plugin type or from a
    // different directory, another pack for the same framework +
    // version, or a control identifier another pack already provides.
    // None of these may silently overwrite the existing pack.
    for existing in current_registry.platform_plugins.values() {
        let existing_dir = existing
            .plugin_dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        if existing.manifest.id == plugin_id && plugin_type != "platform" {
            return Err(format!(
                "Plugin id '{plugin_id}' is already installed as a platform plugin; uninstall it before installing a {plugin_type} plugin with the same id"
            ));
        }
        if existing_dir == dir_name && existing.manifest.id != plugin_id {
            return Err(format!(
                "Plugin directory '{dir_name}' already contains plugin '{}'; uninstall it before installing '{plugin_id}'",
                existing.manifest.id
            ));
        }
        if existing.manifest.id == plugin_id && existing_dir != dir_name {
            return Err(format!(
                "Plugin '{plugin_id}' is already installed from directory '{existing_dir}'; uninstall that copy before installing it into '{dir_name}', so two copies never compete"
            ));
        }
    }
    for existing in current_registry.compliance_plugins.values() {
        let existing_dir = existing
            .plugin_dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        if existing.manifest.id == plugin_id && plugin_type != "compliance" {
            return Err(format!(
                "Plugin id '{plugin_id}' is already installed as a compliance pack; uninstall it before installing a {plugin_type} plugin with the same id"
            ));
        }
        if existing_dir == dir_name && existing.manifest.id != plugin_id {
            return Err(format!(
                "Plugin directory '{dir_name}' already contains pack '{}'; uninstall it before installing '{plugin_id}'",
                existing.manifest.id
            ));
        }
        if existing.manifest.id == plugin_id && existing_dir != dir_name {
            return Err(format!(
                "Pack '{plugin_id}' is already installed from directory '{existing_dir}'; uninstall that copy before installing it into '{dir_name}', so two copies never compete"
            ));
        }
        if existing.manifest.id != plugin_id
            && let Some((framework, framework_version, control_keys)) = &candidate_framework
        {
            let existing_framework = existing.manifest.framework.clone().unwrap_or_default();
            if existing_framework == *framework
                && existing.effective_framework_version() == *framework_version
            {
                return Err(format!(
                    "Duplicate framework pack: '{}' already provides framework '{}' version '{}'. Installing '{}' would overwrite its controls, so nothing was installed; uninstall the existing pack first if you want to replace it",
                    existing.manifest.id, framework, framework_version, plugin_id
                ));
            }
            for (fw, fw_version, control_id) in control_keys {
                if existing.controls.iter().any(|other| {
                    other.framework == *fw
                        && other.framework_version == *fw_version
                        && other.control_id == *control_id
                }) {
                    return Err(format!(
                        "Duplicate control identifier: control '{control_id}' (framework '{fw}' version '{fw_version}') is already provided by pack '{}'. Installing '{plugin_id}' would silently overwrite it, so nothing was installed",
                        existing.manifest.id
                    ));
                }
            }
        }
    }

    let mut warnings: Vec<String> = Vec::new();
    if let Some(row) = &existing_row {
        if row.version != version {
            warnings.push(format!(
                "Updated '{plugin_id}' from version {} to {version}; source and provenance now describe the new install.",
                row.version
            ));
        }
        if !row.enabled {
            warnings.push(format!(
                "'{plugin_id}' was disabled before this update and stays disabled; enable it explicitly when you are ready."
            ));
        }
    }

    // Local-edit guard: replacing a pack directory whose current files
    // differ from the recorded install hash (or whose contents were
    // never recorded) would destroy local edits without a trace.
    if target_dir.exists() {
        let current_hash = plugin_tree_sha256_hex(&target_dir).ok();
        let recorded_hash = existing_row
            .as_ref()
            .and_then(|row| row.provenance.tree_sha256.clone());
        let differs_from_candidate = current_hash.as_deref() != Some(candidate_tree_hash.as_str());
        let local_edits = differs_from_candidate
            && match (&recorded_hash, &current_hash) {
                (Some(recorded), Some(current)) => !recorded.eq_ignore_ascii_case(current),
                // No recorded baseline, or the directory can no longer
                // be hashed: the contents cannot be proven unedited.
                _ => true,
            };
        if local_edits {
            if !constraints.confirm_overwrite_local_edits {
                return Err(format!(
                    "Pack '{plugin_id}' has local edits on disk that this update would overwrite. Nothing was changed. Back up the pack directory if you need those edits, then retry with confirm_overwrite_local_edits set to true to replace them."
                ));
            }
            warnings.push(format!(
                "Local edits to '{plugin_id}' on disk were overwritten after explicit confirmation."
            ));
        }
    }

    // Staging and backup live inside the plugins directory (same
    // filesystem, so renames are atomic) and start with a dot so plugin
    // discovery skips them.
    let staging_dir = plugins_dir.join(format!(".staging-{dir_name}-{}", uuid::Uuid::new_v4()));
    let backup_dir = plugins_dir.join(format!(".backup-{dir_name}-{}", uuid::Uuid::new_v4()));

    let swap_result = (|| -> Result<(), String> {
        copy_dir_recursive(&candidate_dir, &staging_dir)?;
        // The copy itself is verified before it can become the install.
        if plugin_tree_sha256_hex(&staging_dir)? != candidate_tree_hash {
            return Err("Staged plugin copy failed integrity verification".to_string());
        }
        if target_dir.exists() {
            std::fs::rename(&target_dir, &backup_dir)
                .map_err(|e| format!("Failed moving previous plugin version aside: {e}"))?;
        }
        if let Err(err) = std::fs::rename(&staging_dir, &target_dir) {
            if backup_dir.exists() {
                let _ = std::fs::rename(&backup_dir, &target_dir);
            }
            return Err(format!("Failed activating staged plugin: {err}"));
        }
        Ok(())
    })();
    if let Err(err) = swap_result {
        let _ = std::fs::remove_dir_all(&staging_dir);
        return Err(err);
    }

    let mut final_provenance = provenance.clone();
    final_provenance.manifest_sha256 = Some(candidate_manifest_hash);
    final_provenance.tree_sha256 = Some(candidate_tree_hash);

    let db_result = (|| -> Result<(PluginRegistry, InstalledPluginRecord), String> {
        let rec = upsert_installed_plugin_row(
            conn,
            &plugin_id,
            &plugin_type,
            &dir_name,
            source,
            &version,
            &name,
            actor,
            control_count,
            &final_provenance,
            existing_row.as_ref(),
            update_changes.clone(),
            warnings,
        )?;
        let registry = discover_plugins(plugins_dir);
        if registry.load_errors.contains_key(&dir_name) {
            return Err(format!(
                "Installed plugin failed to load after activation: {}",
                registry.load_errors[&dir_name]
            ));
        }
        reconcile_compliance_plugins(conn, &registry)?;
        if let Some(oid) = org_id {
            append_audit_event(
                conn,
                oid,
                entity_id,
                actor,
                if source == "marketplace_unverified" {
                    "plugin.marketplace.install_unverified"
                } else if source == "marketplace" {
                    "plugin.marketplace.install"
                } else {
                    "plugin.install"
                },
                &plugin_id,
                serde_json::json!({
                    "plugin_type": plugin_type,
                    "source": source,
                    "version": version,
                    "previous_version": existing_version,
                    "enabled": rec.enabled,
                    "control_count": control_count,
                    "commit_sha": final_provenance.commit_sha,
                    "artifact_sha256": final_provenance.artifact_sha256,
                    "manifest_sha256": final_provenance.manifest_sha256,
                    "tree_sha256": final_provenance.tree_sha256,
                    "warnings": rec.warnings,
                }),
            )?;
        }
        Ok((registry, rec))
    })();

    match db_result {
        Ok((registry, rec)) => {
            let _ = std::fs::remove_dir_all(&backup_dir);
            Ok((registry, rec))
        }
        Err(err) => {
            // Roll the whole update back: previous files, previous row,
            // previous controls. A failed update never leaves a
            // half-installed plugin behind.
            let _ = std::fs::remove_dir_all(&target_dir);
            if backup_dir.exists() {
                let _ = std::fs::rename(&backup_dir, &target_dir);
            }
            restore_install_row(
                conn,
                &plugin_id,
                &plugin_type,
                old_manifest
                    .as_ref()
                    .map(|m| m.name.as_str())
                    .unwrap_or(&name),
                existing_row.as_ref(),
            );
            let restored_registry = discover_plugins(plugins_dir);
            let _ = reconcile_compliance_plugins(conn, &restored_registry);
            Err(format!(
                "Plugin install/update failed and the previous version was restored: {err}"
            ))
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn install_plugin_archive_from_source(
    plugins_dir: &Path,
    conn: &Connection,
    filename: &str,
    bytes: &[u8],
    actor: &str,
    org_id: Option<&str>,
    entity_id: Option<&str>,
    source: &str,
    provenance: &PluginProvenance,
    expected_plugin_id: Option<&str>,
    expected_version: Option<&str>,
    expected_manifest_sha256: Option<&str>,
    expected_allowed_hosts: Option<&[String]>,
    acknowledge_changes: bool,
    confirm_overwrite_local_edits: bool,
) -> Result<(PluginRegistry, InstalledPluginRecord), String> {
    if bytes.is_empty() {
        return Err("Plugin archive is empty".to_string());
    }
    if bytes.len() > MAX_ARCHIVE_BYTES {
        return Err(format!(
            "Plugin archive exceeds maximum compressed size of {} MB",
            MAX_ARCHIVE_BYTES / (1024 * 1024)
        ));
    }

    let extract_dir =
        tempfile::tempdir().map_err(|e| format!("Failed creating extraction staging dir: {e}"))?;
    let lower = filename.trim().to_ascii_lowercase();
    if lower.ends_with(".zip") {
        extract_zip(bytes, extract_dir.path())?;
    } else if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        extract_tar_gz(bytes, extract_dir.path())?;
    } else {
        return Err(
            "Unsupported archive format. Use a .tar.gz, .tgz, or .zip plugin bundle".to_string(),
        );
    }

    let plugin_root = find_plugin_root(extract_dir.path())?;
    let mut provenance = provenance.clone();
    if provenance.artifact_sha256.is_none() {
        provenance.artifact_sha256 = Some(hex::encode(Sha256::digest(bytes)));
    }
    commit_staged_plugin(
        &plugin_root,
        plugins_dir,
        conn,
        source,
        actor,
        org_id,
        entity_id,
        &provenance,
        StageInstallConstraints {
            require_pure_yaml: false,
            expected_plugin_id,
            expected_version,
            expected_manifest_sha256,
            expected_allowed_hosts,
            acknowledge_changes,
            confirm_overwrite_local_edits,
        },
    )
}

#[allow(clippy::too_many_arguments)]
pub fn install_plugin_archive(
    plugins_dir: &Path,
    conn: &Connection,
    filename: &str,
    bytes: &[u8],
    actor: &str,
    org_id: Option<&str>,
    entity_id: Option<&str>,
    acknowledge_changes: bool,
    confirm_overwrite_local_edits: bool,
) -> Result<(PluginRegistry, InstalledPluginRecord), String> {
    install_plugin_archive_from_source(
        plugins_dir,
        conn,
        filename,
        bytes,
        actor,
        org_id,
        entity_id,
        "ui_archive",
        &PluginProvenance::default(),
        None,
        None,
        None,
        None,
        acknowledge_changes,
        confirm_overwrite_local_edits,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn install_yaml_compliance_pack(
    plugins_dir: &Path,
    conn: &Connection,
    manifest_yaml: &str,
    controls_yaml: &str,
    laws: &[(String, String)],
    actor: &str,
    org_id: Option<&str>,
    entity_id: Option<&str>,
    acknowledge_changes: bool,
    confirm_overwrite_local_edits: bool,
) -> Result<(PluginRegistry, InstalledPluginRecord), String> {
    if manifest_yaml.trim().is_empty() || controls_yaml.trim().is_empty() {
        return Err("Both manifest.yaml and controls.yaml are required".to_string());
    }

    let staging =
        tempfile::tempdir().map_err(|e| format!("Failed creating YAML staging dir: {e}"))?;
    std::fs::write(staging.path().join("manifest.yaml"), manifest_yaml)
        .map_err(|e| format!("Failed writing staged manifest.yaml: {e}"))?;

    let controls_dir = staging.path().join("controls");
    std::fs::create_dir_all(&controls_dir)
        .map_err(|e| format!("Failed creating staged controls dir: {e}"))?;
    std::fs::write(controls_dir.join("controls.yaml"), controls_yaml)
        .map_err(|e| format!("Failed writing staged controls.yaml: {e}"))?;

    if !laws.is_empty() {
        let laws_dir = staging.path().join("laws");
        std::fs::create_dir_all(&laws_dir)
            .map_err(|e| format!("Failed creating staged laws dir: {e}"))?;
        for (raw_name, content) in laws {
            let safe_name: String = raw_name
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            let final_name = if safe_name.ends_with(".md") || safe_name.ends_with(".txt") {
                safe_name
            } else {
                format!("{safe_name}.md")
            };
            std::fs::write(laws_dir.join(final_name), content)
                .map_err(|e| format!("Failed writing law excerpt: {e}"))?;
        }
    }

    commit_staged_plugin(
        staging.path(),
        plugins_dir,
        conn,
        "ui_yaml",
        actor,
        org_id,
        entity_id,
        &PluginProvenance::default(),
        StageInstallConstraints {
            require_pure_yaml: true,
            acknowledge_changes,
            confirm_overwrite_local_edits,
            ..Default::default()
        },
    )
}

#[derive(Debug, Clone)]
struct ExistingInstalledMeta {
    dir_name: String,
    source: String,
    enabled: bool,
    installed_by: String,
    installed_at: String,
    version: String,
    provenance: PluginProvenance,
}

/// Integrity verdict for one discovered plugin against its recorded
/// hashes: `verified`, `baselined` (no hash recorded yet, or a bundled
/// filesystem pack whose version changed with the app — the current files
/// become the new baseline), or `mismatch` (same version, different files:
/// tampering, the plugin is disabled).
fn integrity_verdict(
    meta: Option<&ExistingInstalledMeta>,
    version: &str,
    manifest_hash: &str,
    tree_hash: &str,
) -> &'static str {
    let Some(meta) = meta else {
        return "baselined";
    };
    let recorded_manifest = meta.provenance.manifest_sha256.as_deref();
    let recorded_tree = meta.provenance.tree_sha256.as_deref();
    if recorded_manifest.is_none() && recorded_tree.is_none() {
        return "baselined";
    }
    let manifest_ok = recorded_manifest.is_none_or(|h| h.eq_ignore_ascii_case(manifest_hash));
    let tree_ok = recorded_tree.is_none_or(|h| h.eq_ignore_ascii_case(tree_hash));
    if manifest_ok && tree_ok {
        return "verified";
    }
    // Bundled packs ship with the app and are replaced on upgrade when
    // their version changes; that is a legitimate re-baseline, not
    // tampering. Marketplace/archive installs only change through the
    // installer, which records fresh hashes.
    if meta.source == "filesystem" && meta.version != version {
        return "baselined";
    }
    "mismatch"
}

pub fn sync_installed_plugins_table(
    plugins_dir: &Path,
    conn: &Connection,
    registry: &PluginRegistry,
) -> Result<Vec<InstalledPluginRecord>, String> {
    let mut existing_meta: HashMap<String, ExistingInstalledMeta> = HashMap::new();
    {
        let mut stmt = conn
            .prepare(
                "SELECT plugin_id, dir_name, source, enabled, installed_by, installed_at, version,
                        repository_url, commit_sha, artifact_sha256, manifest_sha256, tree_sha256,
                        verified_by, verified_at
                 FROM installed_plugins",
            )
            .map_err(|e| format!("Failed querying installed_plugins: {e}"))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    ExistingInstalledMeta {
                        dir_name: r.get(1)?,
                        source: r.get(2)?,
                        enabled: r.get::<_, i64>(3)? != 0,
                        installed_by: r.get(4)?,
                        installed_at: r.get(5)?,
                        version: r.get(6)?,
                        provenance: PluginProvenance {
                            repository_url: r.get(7)?,
                            commit_sha: r.get(8)?,
                            artifact_sha256: r.get(9)?,
                            manifest_sha256: r.get(10)?,
                            tree_sha256: r.get(11)?,
                            verified_by: r.get(12)?,
                            verified_at: r.get(13)?,
                        },
                    },
                ))
            })
            .map_err(|e| format!("Failed mapping installed_plugins: {e}"))?;
        for item in rows {
            let (pid, meta) = item.map_err(|e| format!("installed_plugins row error: {e}"))?;
            existing_meta.insert(pid, meta);
        }
    }

    let canon_root = std::fs::canonicalize(plugins_dir).ok();
    let now = now_iso();
    let mut active_ids = HashSet::new();
    let mut records = Vec::new();

    // (plugin_id, plugin_type, version, name, plugin_dir, control_count)
    let mut discovered: Vec<(String, String, String, String, PathBuf, usize)> = Vec::new();
    for p in registry.platform_plugins.values() {
        discovered.push((
            p.manifest.id.clone(),
            PluginType::Platform.as_str().to_string(),
            p.manifest.version.clone(),
            p.manifest.name.clone(),
            p.plugin_dir.clone(),
            0,
        ));
    }
    for c in registry.compliance_plugins.values() {
        discovered.push((
            c.manifest.id.clone(),
            PluginType::Compliance.as_str().to_string(),
            c.manifest.version.clone(),
            c.manifest.name.clone(),
            c.plugin_dir.clone(),
            c.controls.len(),
        ));
    }

    for (plugin_id, plugin_type, version, name, plugin_dir, control_count) in discovered {
        active_ids.insert(plugin_id.clone());
        let dir_name = plugin_dir
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(&plugin_id)
            .to_string();
        let meta =
            existing_meta
                .get(&plugin_id)
                .cloned()
                .unwrap_or_else(|| ExistingInstalledMeta {
                    dir_name: dir_name.clone(),
                    source: "filesystem".to_string(),
                    enabled: true,
                    installed_by: "system:discovery".to_string(),
                    installed_at: now.clone(),
                    version: version.clone(),
                    provenance: PluginProvenance::default(),
                });
        let removable = canon_root.as_ref().is_some_and(|root| {
            std::fs::canonicalize(&plugin_dir).is_ok_and(|c| c.starts_with(root))
        });

        // Re-verify plugin files against the hashes recorded at install.
        // A mismatch disables the plugin: tampered code must not keep
        // collecting evidence or passing controls.
        let manifest_hash = manifest_sha256_hex(&plugin_dir).unwrap_or_default();
        let tree_hash = plugin_tree_sha256_hex(&plugin_dir).unwrap_or_default();
        let verdict = if manifest_hash.is_empty() || tree_hash.is_empty() {
            "mismatch"
        } else {
            integrity_verdict(
                existing_meta.get(&plugin_id),
                &version,
                &manifest_hash,
                &tree_hash,
            )
        };
        let mut provenance = meta.provenance.clone();
        let mut enabled = meta.enabled;
        let mut warnings: Vec<String> = Vec::new();
        match verdict {
            "baselined" => {
                if meta.source == "filesystem"
                    && meta.version != version
                    && (meta.provenance.manifest_sha256.is_some()
                        || meta.provenance.tree_sha256.is_some())
                {
                    warnings.push(format!(
                        "Pack '{plugin_id}' changed on disk from version {} to {version}; provenance was refreshed to the new contents.",
                        meta.version
                    ));
                }
                provenance.manifest_sha256 = Some(manifest_hash);
                provenance.tree_sha256 = Some(tree_hash);
            }
            "mismatch" => {
                enabled = false;
                warnings.push(format!(
                    "Pack '{plugin_id}' files on disk differ from the recorded install hash at version {version}: local edits or tampering. It stays disabled and the recorded provenance was kept; reinstall the pack (confirming the overwrite) or restore the original files to clear this warning."
                ));
                eprintln!(
                    "Sampati: WARNING plugin '{plugin_id}' files do not match the hashes recorded at install; disabling it until it is reinstalled."
                );
            }
            _ => {}
        }

        conn.execute(
            "INSERT INTO installed_plugins (
                plugin_id, plugin_type, dir_name, source, enabled, version, name, installed_by, installed_at, updated_at,
                repository_url, commit_sha, artifact_sha256, manifest_sha256, tree_sha256, verified_by, verified_at
             )
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)
             ON CONFLICT(plugin_id) DO UPDATE SET
               plugin_type = excluded.plugin_type,
               dir_name = excluded.dir_name,
               enabled = excluded.enabled,
               version = excluded.version,
               name = excluded.name,
               updated_at = excluded.updated_at,
               manifest_sha256 = excluded.manifest_sha256,
               tree_sha256 = excluded.tree_sha256",
            params![
                &plugin_id,
                &plugin_type,
                &dir_name,
                &meta.source,
                if enabled { 1i64 } else { 0i64 },
                &version,
                &name,
                &meta.installed_by,
                &meta.installed_at,
                &now,
                &provenance.repository_url,
                &provenance.commit_sha,
                &provenance.artifact_sha256,
                &provenance.manifest_sha256,
                &provenance.tree_sha256,
                &provenance.verified_by,
                &provenance.verified_at,
            ],
        )
        .map_err(|e| format!("Failed syncing installed plugin '{plugin_id}': {e}"))?;

        records.push(InstalledPluginRecord {
            plugin_id,
            plugin_type,
            dir_name,
            source: meta.source,
            enabled,
            version,
            name,
            installed_by: meta.installed_by,
            installed_at: parse_dt(&meta.installed_at),
            updated_at: parse_dt(&now),
            control_count,
            removable,
            integrity_status: verdict.to_string(),
            update_changes: None,
            warnings,
            provenance,
        });
    }

    for (stale_id, meta) in &existing_meta {
        if !active_ids.contains(stale_id) && !plugins_dir.join(&meta.dir_name).exists() {
            // The pack directory is gone, so the record is stale. A
            // directory that still exists but failed to load keeps its
            // record (and integrity baseline); the load error is
            // surfaced separately instead of provenance being deleted.
            let _ = conn.execute(
                "DELETE FROM installed_plugins WHERE plugin_id = ?1",
                params![stale_id],
            );
        }
    }

    records.sort_by(|a, b| a.plugin_id.cmp(&b.plugin_id));
    Ok(records)
}

/// Re-verifies one plugin's files against its recorded hashes right
/// before it runs. On mismatch the plugin is disabled and an error is
/// returned, so tampered code never executes even if sync has not run
/// since the tampering.
pub fn verify_plugin_integrity(
    conn: &Connection,
    plugin_id: &str,
    plugin_dir: &Path,
) -> Result<(), String> {
    let row = load_existing_install_row(conn, plugin_id)?;
    let Some(row) = row else {
        return Ok(());
    };
    if row.provenance.manifest_sha256.is_none() && row.provenance.tree_sha256.is_none() {
        return Ok(());
    }
    let manifest_hash = manifest_sha256_hex(plugin_dir).unwrap_or_default();
    let tree_hash = plugin_tree_sha256_hex(plugin_dir).unwrap_or_default();
    let manifest_ok = row
        .provenance
        .manifest_sha256
        .as_deref()
        .is_none_or(|h| h.eq_ignore_ascii_case(&manifest_hash));
    let tree_ok = row
        .provenance
        .tree_sha256
        .as_deref()
        .is_none_or(|h| h.eq_ignore_ascii_case(&tree_hash));
    if manifest_ok && tree_ok {
        return Ok(());
    }
    let _ = conn.execute(
        "UPDATE installed_plugins SET enabled = 0, updated_at = ?1 WHERE plugin_id = ?2",
        params![now_iso(), plugin_id],
    );
    Err(format!(
        "Plugin '{plugin_id}' files do not match the hashes recorded at install and it has been disabled. Reinstall it from a trusted source to run it again."
    ))
}

#[allow(clippy::too_many_arguments)]
pub fn set_plugin_enabled(
    plugins_dir: &Path,
    conn: &Connection,
    registry: &PluginRegistry,
    plugin_id: &str,
    enabled: bool,
    actor: &str,
    org_id: &str,
    entity_id: &str,
) -> Result<(SyncSummary, usize), String> {
    sync_installed_plugins_table(plugins_dir, conn, registry)?;
    if enabled {
        // Re-enabling must not resurrect tampered files.
        if let Some(dir) = registry
            .platform_plugins
            .get(plugin_id)
            .map(|p| p.plugin_dir.clone())
            .or_else(|| {
                registry
                    .compliance_plugins
                    .get(plugin_id)
                    .map(|c| c.plugin_dir.clone())
            })
        {
            verify_plugin_integrity(conn, plugin_id, &dir)?;
        }
    }
    let updated = conn
        .execute(
            "UPDATE installed_plugins SET enabled = ?1, updated_at = ?2 WHERE plugin_id = ?3",
            params![if enabled { 1i64 } else { 0i64 }, now_iso(), plugin_id],
        )
        .map_err(|e| format!("Failed updating plugin enabled flag: {e}"))?;
    if updated == 0 {
        return Err(format!("Plugin '{plugin_id}' not found"));
    }

    let mut paused_instances = 0usize;
    if !enabled {
        paused_instances = conn
            .execute(
                "UPDATE plugin_instances SET enabled = 0, updated_at = ?1 WHERE plugin_id = ?2 AND enabled = 1",
                params![now_iso(), plugin_id],
            )
            .map_err(|e| format!("Failed pausing plugin instances: {e}"))?;
    }

    let summary = match reconcile_compliance_plugins(conn, registry) {
        Ok(summary) => summary,
        Err(err) => {
            // Never leave the enabled flag flipped when the controls
            // could not be reconciled to match it.
            let _ = conn.execute(
                "UPDATE installed_plugins SET enabled = ?1, updated_at = ?2 WHERE plugin_id = ?3",
                params![if enabled { 0i64 } else { 1i64 }, now_iso(), plugin_id],
            );
            return Err(err);
        }
    };
    append_audit_event(
        conn,
        org_id,
        Some(entity_id),
        actor,
        "plugin.toggle",
        plugin_id,
        serde_json::json!({ "enabled": enabled, "paused_instances": paused_instances }),
    )?;
    Ok((summary, paused_instances))
}

pub struct UninstallOutcome {
    pub registry: PluginRegistry,
    pub summary: SyncSummary,
    pub deleted_instances: usize,
    pub deleted_secrets: usize,
}

pub fn uninstall_plugin(
    plugins_dir: &Path,
    conn: &Connection,
    registry: &PluginRegistry,
    plugin_id: &str,
    actor: &str,
    org_id: &str,
    entity_id: &str,
) -> Result<UninstallOutcome, String> {
    let dir_on_disk = registry
        .platform_plugins
        .get(plugin_id)
        .map(|p| p.plugin_dir.clone())
        .or_else(|| {
            registry
                .compliance_plugins
                .get(plugin_id)
                .map(|c| c.plugin_dir.clone())
        })
        .ok_or_else(|| format!("Plugin '{plugin_id}' is not currently installed"))?;

    let canon_root = std::fs::canonicalize(plugins_dir)
        .map_err(|_| "Managed plugins directory does not exist".to_string())?;
    let canon_target = std::fs::canonicalize(&dir_on_disk)
        .map_err(|_| "Plugin directory missing on disk".to_string())?;
    if !canon_target.starts_with(&canon_root) || canon_target == canon_root {
        return Err(
            "Refusing to delete plugin directory outside managed SAMPATI_PLUGINS_DIR".to_string(),
        );
    }

    // Remove owned instances & encrypted secrets across tenants while leaving immutable evidence untouched
    let mut inst_stmt = conn
        .prepare(
            "SELECT id, org_id, entity_id, secret_refs FROM plugin_instances WHERE plugin_id = ?1",
        )
        .map_err(|e| format!("Failed querying instances for plugin uninstall: {e}"))?;
    let instances: Vec<(String, String, String, String)> = inst_stmt
        .query_map(params![plugin_id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })
        .map_err(|e| format!("Failed mapping instances: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("Failed collecting instances: {e}"))?;
    drop(inst_stmt);

    let deleted_instances = instances.len();
    let mut deleted_secrets = 0usize;
    for (iid, oid, eid, refs_json) in instances {
        let refs: HashMap<String, String> = serde_json::from_str(&refs_json).unwrap_or_default();
        for sid in refs.values() {
            deleted_secrets += conn
                .execute(
                    "DELETE FROM encrypted_secrets WHERE id = ?1 AND org_id = ?2 AND entity_id = ?3",
                    params![sid, &oid, &eid],
                )
                .unwrap_or(0);
        }
        conn.execute("DELETE FROM plugin_instances WHERE id = ?1", params![iid])
            .map_err(|e| format!("Failed removing plugin instance during uninstall: {e}"))?;
    }

    std::fs::remove_dir_all(&canon_target)
        .map_err(|e| format!("Failed removing plugin directory from disk: {e}"))?;

    conn.execute(
        "DELETE FROM installed_plugins WHERE plugin_id = ?1",
        params![plugin_id],
    )
    .map_err(|e| format!("Failed removing installed_plugins record: {e}"))?;

    let next_registry = discover_plugins(plugins_dir);
    let summary = reconcile_compliance_plugins(conn, &next_registry)?;

    append_audit_event(
        conn,
        org_id,
        Some(entity_id),
        actor,
        "plugin.uninstall",
        plugin_id,
        serde_json::json!({
            "pruned_controls": summary.pruned_controls,
            "pruned_chunks": summary.pruned_chunks,
            "deleted_instances": deleted_instances,
            "deleted_secrets": deleted_secrets,
        }),
    )?;

    Ok(UninstallOutcome {
        registry: next_registry,
        summary,
        deleted_instances,
        deleted_secrets,
    })
}
