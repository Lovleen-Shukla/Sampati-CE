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
    pack_scope: Option<PackScope>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct PackApplicability {
    pub plugin_id: String,
    pub name: String,
    pub framework: String,
    pub framework_version: String,
    pub control_count: usize,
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
pub fn read_pack_scope(plugin_dir: &Path) -> Option<PackScope> {
    let path = plugin_dir.join(SIDECAR_FILE);
    let Ok(meta) = std::fs::metadata(&path) else {
        return None;
    };
    if !meta.is_file() || meta.len() > MAX_SIDECAR_BYTES {
        return None;
    }
    let Ok(text) = std::fs::read_to_string(&path) else {
        return None;
    };
    match serde_yaml_ng::from_str::<Sidecar>(&text) {
        Ok(sidecar) => sidecar.pack_scope.map(bounded),
        Err(err) => {
            tracing::warn!(path = %path.display(), error = %err, "Ignoring unreadable applicability sidecar");
            None
        }
    }
}

/// Install/load-time validation for the optional sidecar. Reading scope
/// data stays forgiving (`read_pack_scope`), but a pack that ships a
/// malformed or oversized `applicability.yaml` must fail validation
/// before install instead of silently losing its declared scope.
pub fn validate_pack_sidecar(plugin_dir: &Path) -> Result<(), String> {
    let path = plugin_dir.join(SIDECAR_FILE);
    let meta = match std::fs::metadata(&path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(format!("applicability.yaml cannot be inspected: {err}"));
        }
    };
    if !meta.is_file() {
        return Err("applicability.yaml must be a regular file".to_string());
    }
    if meta.len() > MAX_SIDECAR_BYTES {
        return Err(format!(
            "applicability.yaml is {} bytes, over the {} byte limit; trim the sidecar before installing",
            meta.len(),
            MAX_SIDECAR_BYTES
        ));
    }
    let text = std::fs::read_to_string(&path)
        .map_err(|err| format!("applicability.yaml cannot be read as UTF-8 text: {err}"))?;
    let value: serde_yaml_ng::Value = serde_yaml_ng::from_str(&text)
        .map_err(|err| format!("applicability.yaml is malformed YAML: {err}"))?;
    if !value.is_mapping() {
        return Err("applicability.yaml must contain a YAML mapping at the top level".to_string());
    }
    serde_yaml_ng::from_str::<Sidecar>(&text).map_err(|err| {
        format!(
            "applicability.yaml pack_scope has the wrong shape (basis/size_threshold text, the rest lists of text): {err}"
        )
    })?;
    Ok(())
}

pub fn pack_applicability(plugin: &LoadedCompliancePlugin) -> PackApplicability {
    let scope = read_pack_scope(&plugin.plugin_dir);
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

/// Answers to the applicability wizard, as the dashboard sends them.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ApplicabilityAnswers {
    /// Region codes picked. `None` = not answered, `[]` = none of them.
    #[serde(default)]
    pub regions: Option<Vec<String>>,
    /// yes | no | unsure
    #[serde(default, rename = "personalData")]
    pub personal_data: Option<String>,
    /// yes | no | unsure
    #[serde(default, rename = "wantsStandard")]
    pub wants_standard: Option<String>,
}

impl ApplicabilityAnswers {
    pub fn is_complete(&self) -> bool {
        self.regions.is_some() && self.personal_data.is_some() && self.wants_standard.is_some()
    }

    /// Bounds and validates user-supplied answers before they are stored.
    pub fn validated(mut self) -> Result<Self, String> {
        for (label, value) in [
            ("personalData", &self.personal_data),
            ("wantsStandard", &self.wants_standard),
        ] {
            if let Some(v) = value
                && !matches!(v.as_str(), "yes" | "no" | "unsure")
            {
                return Err(format!("'{label}' must be yes, no or unsure"));
            }
        }
        if let Some(regions) = &mut self.regions {
            if regions.len() > 50 {
                return Err("At most 50 regions can be selected".to_string());
            }
            for region in regions.iter_mut() {
                *region = region.trim().to_ascii_uppercase();
                if region.is_empty()
                    || region.len() > 16
                    || !region
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                {
                    return Err(format!("Invalid region code '{region}'"));
                }
            }
            regions.sort();
            regions.dedup();
        }
        Ok(self)
    }
}

fn is_personal_data_type(data_type: &str) -> bool {
    // Mirror of the dashboard rule: "personal" must be a word of its
    // own and not negated by the word in front of it, so
    // `non_personal_data` does not count as personal data.
    const NEGATIONS: [&str; 5] = ["non", "not", "no", "without", "excluding"];
    let words: Vec<String> = data_type
        .to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_string)
        .collect();
    words.iter().enumerate().any(|(i, word)| {
        word == "personal" && (i == 0 || !NEGATIONS.contains(&words[i - 1].as_str()))
    })
}

/// Verdict for one pack against the answers. This mirrors the
/// dashboard's assessment so the posture denominator the server
/// computes matches the verdicts the user saw before applying them.
/// `unlikely` is the only verdict that excludes a pack from posture;
/// `unknown`, `check` and `optional` never hide a framework.
pub fn assess_verdict(pack: &PackApplicability, answers: &ApplicabilityAnswers) -> &'static str {
    let Some(scope) = &pack.scope else {
        return "unknown";
    };
    let regions: Vec<String> = scope
        .jurisdictions
        .iter()
        .map(|j| j.trim().to_string())
        .filter(|j| !j.is_empty())
        .collect();
    let geo_missing = regions.is_empty();
    let basis_missing = scope.basis.trim().is_empty();
    if geo_missing && basis_missing {
        return "unknown";
    }
    let picked: std::collections::HashSet<String> = answers
        .regions
        .clone()
        .unwrap_or_default()
        .iter()
        .map(|r| r.to_ascii_uppercase())
        .collect();
    let is_global = regions.iter().any(|j| j.eq_ignore_ascii_case("global"));
    let in_region = is_global
        || regions
            .iter()
            .any(|j| picked.contains(&j.to_ascii_uppercase()));
    if basis_missing {
        return if in_region { "check" } else { "unlikely" };
    }
    if scope.basis.to_ascii_lowercase().contains("voluntary") {
        if geo_missing {
            return "check";
        }
        if !in_region {
            return "unlikely";
        }
        return if answers.wants_standard.as_deref() == Some("yes") {
            "recommended"
        } else {
            "optional"
        };
    }
    if geo_missing {
        return "check";
    }
    if !in_region {
        return "unlikely";
    }
    if scope.data_types.iter().any(|d| is_personal_data_type(d)) {
        return match answers.personal_data.as_deref() {
            Some("yes") => "recommended",
            Some("no") => "unlikely",
            _ => "check",
        };
    }
    "check"
}

/// Verdict per framework plus the frameworks judged unlikely to apply.
pub fn assess_packs(
    packs: &[PackApplicability],
    answers: &ApplicabilityAnswers,
) -> (std::collections::BTreeMap<String, String>, Vec<String>) {
    let mut verdicts = std::collections::BTreeMap::new();
    let mut excluded = Vec::new();
    for pack in packs {
        if pack.framework.trim().is_empty() {
            continue;
        }
        let verdict = assess_verdict(pack, answers);
        // Two packs can declare the same framework; the framework is
        // excluded only when every pack for it is unlikely.
        match verdicts.get(&pack.framework) {
            Some(existing) if existing != "unlikely" => {}
            _ => {
                verdicts.insert(pack.framework.clone(), verdict.to_string());
            }
        }
    }
    for (framework, verdict) in &verdicts {
        if verdict == "unlikely" {
            excluded.push(framework.clone());
        }
    }
    (verdicts, excluded)
}
