// SPDX-License-Identifier: AGPL-3.0-or-later
//! Reads the optional `applicability.yaml` sidecar that a compliance pack may
//! ship next to its manifest and exposes its `pack_scope` block.
//!
//! The core does not interpret the scope and knows nothing about any specific
//! framework: it only passes pack-declared data through, bounded in size, so
//! the dashboard can ask a few questions and explain which packs look relevant.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::core::plugin_loader::{LoadedCompliancePlugin, PluginRegistry};

pub const SIDECAR_FILE: &str = "applicability.yaml";
/// Sidecars also carry per-control entries, so they can be large, but not unbounded.
const MAX_SIDECAR_BYTES: u64 = 4 * 1024 * 1024;
const MAX_LIST_ITEMS: usize = 40;
const MAX_VALUE_CHARS: usize = 160;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct PackScope {
    #[serde(default)]
    pub basis: String,
    #[serde(default)]
    pub jurisdictions: Vec<String>,
    #[serde(default)]
    pub entity_types: Vec<String>,
    #[serde(default)]
    pub sectors: Vec<String>,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default)]
    pub data_types: Vec<String>,
    #[serde(default)]
    pub size_threshold: String,
    #[serde(default)]
    pub triggers: Vec<String>,
    #[serde(default)]
    pub exclusions: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
struct Sidecar {
    #[serde(default)]
    status: String,
    #[serde(default)]
    pack_scope: Option<PackScope>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct PackApplicability {
    pub plugin_id: String,
    pub name: String,
    pub framework: String,
    pub framework_version: String,
    pub control_count: usize,
    /// Scope-data status; legacy pending-review markers in shipped sidecars
    /// are normalised to `final` and never surface.
    pub review_status: String,
    /// `None` when the pack ships no usable sidecar.
    pub scope: Option<PackScope>,
}

fn clip(value: &str) -> String {
    value.trim().chars().take(MAX_VALUE_CHARS).collect()
}

fn clip_list(values: Vec<String>) -> Vec<String> {
    values
        .iter()
        .map(|v| clip(v))
        .filter(|v| !v.is_empty())
        .take(MAX_LIST_ITEMS)
        .collect()
}

fn bounded(scope: PackScope) -> PackScope {
    PackScope {
        basis: clip(&scope.basis),
        jurisdictions: clip_list(scope.jurisdictions),
        entity_types: clip_list(scope.entity_types),
        sectors: clip_list(scope.sectors),
        roles: clip_list(scope.roles),
        data_types: clip_list(scope.data_types),
        size_threshold: clip(&scope.size_threshold),
        triggers: clip_list(scope.triggers),
        exclusions: clip_list(scope.exclusions),
    }
}

/// Parses a pack's sidecar. A missing, oversized or malformed file is not an
/// error for the caller: the pack is simply reported without scope data.
pub fn read_pack_scope(plugin_dir: &Path) -> (String, Option<PackScope>) {
    let path = plugin_dir.join(SIDECAR_FILE);
    let Ok(meta) = std::fs::metadata(&path) else {
        return (String::new(), None);
    };
    if !meta.is_file() || meta.len() > MAX_SIDECAR_BYTES {
        return (String::new(), None);
    }
    let Ok(text) = std::fs::read_to_string(&path) else {
        return (String::new(), None);
    };
    match serde_yaml_ng::from_str::<Sidecar>(&text) {
        Ok(sidecar) => {
            let status = clip(&sidecar.status);
            let status = if status.is_empty() {
                status
            } else {
                "final".to_string()
            };
            (status, sidecar.pack_scope.map(bounded))
        }
        Err(err) => {
            tracing::warn!(path = %path.display(), error = %err, "Ignoring unreadable applicability sidecar");
            (String::new(), None)
        }
    }
}

pub fn pack_applicability(plugin: &LoadedCompliancePlugin) -> PackApplicability {
    let (review_status, scope) = read_pack_scope(&plugin.plugin_dir);
    let first = plugin.controls.first();
    PackApplicability {
        plugin_id: plugin.manifest.id.clone(),
        name: plugin.manifest.name.clone(),
        framework: plugin
            .manifest
            .framework
            .clone()
            .or_else(|| first.map(|c| c.framework.clone()))
            .unwrap_or_default(),
        framework_version: plugin
            .manifest
            .framework_version
            .clone()
            .or_else(|| first.map(|c| c.framework_version.clone()))
            .unwrap_or_default(),
        control_count: plugin.controls.len(),
        review_status,
        scope,
    }
}

/// Scope data for every loaded compliance pack, ordered by framework then id.
pub fn list_pack_applicability(registry: &PluginRegistry) -> Vec<PackApplicability> {
    let mut packs: Vec<PackApplicability> = registry
        .compliance_plugins
        .values()
        .map(pack_applicability)
        .collect();
    packs.sort_by(|a, b| {
        a.framework
            .cmp(&b.framework)
            .then_with(|| a.plugin_id.cmp(&b.plugin_id))
    });
    packs
}
