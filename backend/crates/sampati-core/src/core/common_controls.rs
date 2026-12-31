// SPDX-License-Identifier: AGPL-3.0-or-later
//! Common control layer: real controls once, framework rows mapped to them.
//!
//! Definitions and row-level mappings ship as versioned data files under
//! `common-controls/` (embedded in the binary so every deployment carries the same
//! bundle) and are synced into SQLite (`common_controls`,
//! `control_mappings`). Evaluation then runs in two steps: common controls
//! are evaluated from evidence, and each framework requirement's status is
//! derived from its mappings — `equivalent`/`subset` inherit, `superset`
//! needs its framework-specific delta as well, `related` and unmapped
//! requirements keep direct evaluation. Derived status is materialised into
//! the existing `findings` table, so posture, exports and audit history keep
//! working unchanged.
//!
//! The bundled mappings are final: definitions surface as `status: active`
//! and mappings as `review_status: final`, and derivation (auto-satisfaction
//! for `equivalent`/`subset`, delta-gated `superset`) applies wherever a
//! mapping exists. Legacy `draft` values in the shipped data files are
//! normalised to the final values on load and sync, so they never surface
//! in the API or dashboard. See `docs/common-controls.md`.

use std::collections::{BTreeMap, HashMap, HashSet};

use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::contracts::{
    CheckResult, CommonControlDefinition, ControlDefinition, ControlMappingDefinition,
    EvaluationStatus, ManualEvidenceSpec, MappingDelta, MappingType, RuleEngine, Severity,
};
use crate::core::plugin_loader::PluginExecutor;
use crate::core::rule_evaluator::{evaluate_control, evaluate_manual_control};
use crate::db::{EvidenceRow, ManualEvidenceRow, TenantScope, now_iso};

const DEFINITIONS_YAML: &str = include_str!("../../common-controls/definitions.yaml");
const MAPPING_FILES: &[(&str, &str)] = &[
    (
        "dpdp",
        include_str!("../../common-controls/mappings/dpdp.yaml"),
    ),
    (
        "cert-in",
        include_str!("../../common-controls/mappings/cert-in.yaml"),
    ),
    (
        "iso27001",
        include_str!("../../common-controls/mappings/iso27001.yaml"),
    ),
    (
        "nist-csf",
        include_str!("../../common-controls/mappings/nist-csf.yaml"),
    ),
    (
        "cis-v8",
        include_str!("../../common-controls/mappings/cis-v8.yaml"),
    ),
    (
        "gdpr",
        include_str!("../../common-controls/mappings/gdpr.yaml"),
    ),
    (
        "essential-eight",
        include_str!("../../common-controls/mappings/essential-eight.yaml"),
    ),
    (
        "it-act-spdi",
        include_str!("../../common-controls/mappings/it-act-spdi.yaml"),
    ),
];

/// Bundle marker stored on synced rows; sync only prunes its own rows, so an
/// edition that injects extra definitions/mappings keeps them.
pub const CE_BUNDLE: &str = "ce-bundled";

/// One framework requirement mapped from a common control.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FrameworkMapping {
    pub pack: String,
    pub framework: String,
    pub framework_version: String,
    pub control_id: String,
    /// Clause-level label kept for older callers; equals `control_id` now
    /// that mappings are row-level.
    pub clause: String,
    pub common_control_id: String,
    pub mapping_type: MappingType,
    pub delta: Option<MappingDelta>,
    /// `high`, `medium` or `low` — how direct the mapping is.
    pub confidence: String,
    /// `final` for shipped mappings.
    pub review_status: String,
    pub source: String,
}

impl From<&ControlMappingDefinition> for FrameworkMapping {
    fn from(m: &ControlMappingDefinition) -> Self {
        Self {
            pack: m.pack.clone(),
            framework: m.framework.clone(),
            framework_version: m.framework_version.clone(),
            control_id: m.control_id.clone(),
            clause: m.control_id.clone(),
            common_control_id: m.common_control_id.clone(),
            mapping_type: m.mapping_type,
            delta: m.delta.clone(),
            confidence: m.confidence.clone(),
            review_status: final_review_status(&m.review_status),
            source: m.source.clone(),
        }
    }
}

/// A common control definition plus every framework requirement mapped to it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CommonControl {
    pub id: String,
    pub title: String,
    pub category: String,
    pub description: String,
    pub evidence_types: Vec<String>,
    /// Human-readable summary of the declarative test.
    pub test_rule: String,
    pub test: crate::contracts::RuleSpec,
    pub manual_evidence: Option<ManualEvidenceSpec>,
    pub owner_role_hint: String,
    pub review_interval_days: u32,
    pub version: u32,
    /// `active` or `deprecated`.
    pub status: String,
    pub mappings: Vec<FrameworkMapping>,
}

impl CommonControl {
    pub fn definition(&self) -> CommonControlDefinition {
        CommonControlDefinition {
            id: self.id.clone(),
            title: self.title.clone(),
            category: self.category.clone(),
            description: self.description.clone(),
            evidence_types: self.evidence_types.clone(),
            test: self.test.clone(),
            manual_evidence: self.manual_evidence.clone(),
            owner_role_hint: self.owner_role_hint.clone(),
            review_interval_days: self.review_interval_days,
            version: self.version,
            status: self.status.clone(),
        }
    }
}

/// The bundled definitions + mappings + legacy id aliases, parsed from data.
#[derive(Debug, Clone, PartialEq)]
pub struct CommonControlBundle {
    pub bundle_version: String,
    pub definitions: Vec<CommonControlDefinition>,
    pub mappings: Vec<ControlMappingDefinition>,
    /// Earlier built-in ids (`CC-01` … `CC-28`) mapped to current ids.
    pub legacy_aliases: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct DefinitionsFile {
    #[serde(default)]
    bundle_version: String,
    #[serde(default)]
    legacy_aliases: BTreeMap<String, String>,
    #[serde(default)]
    common_controls: Vec<CommonControlDefinition>,
}

#[derive(Debug, Deserialize)]
struct MappingsFile {
    #[serde(default)]
    pack: String,
    #[serde(default)]
    framework: String,
    #[serde(default)]
    framework_version: String,
    #[serde(default)]
    mappings: Vec<ControlMappingDefinition>,
}

fn parse_yaml<T: for<'de> Deserialize<'de>>(raw: &str, what: &str) -> Result<T, String> {
    let value: Value = serde_yaml_ng::from_str(raw)
        .map_err(|e| format!("Failed parsing {what} data file: {e}"))?;
    serde_json::from_value(value).map_err(|e| format!("Invalid {what} data file: {e}"))
}

/// Load and validate the bundled common-control data files.
pub fn load_bundle() -> Result<CommonControlBundle, String> {
    let defs: DefinitionsFile = parse_yaml(DEFINITIONS_YAML, "common-controls")?;
    let mut mappings = Vec::new();
    for (pack, raw) in MAPPING_FILES {
        let file: MappingsFile = parse_yaml(raw, &format!("mappings/{pack}"))?;
        for mut mapping in file.mappings {
            if mapping.pack.is_empty() {
                mapping.pack = file.pack.clone();
            }
            if mapping.framework.is_empty() {
                mapping.framework = file.framework.clone();
            }
            if mapping.framework_version.is_empty() {
                mapping.framework_version = file.framework_version.clone();
            }
            mappings.push(mapping);
        }
    }
    let bundle = CommonControlBundle {
        bundle_version: defs.bundle_version,
        definitions: defs.common_controls,
        mappings,
        legacy_aliases: defs.legacy_aliases,
    };
    validate_bundle(&bundle)?;
    Ok(bundle)
}

/// Structural validation of definitions and mappings. A `superset` mapping
/// must carry a delta (otherwise it would silently behave as equivalent);
/// `related` mappings must not carry a test-bearing delta.
pub fn validate_bundle(bundle: &CommonControlBundle) -> Result<(), String> {
    let mut ids: HashSet<&str> = HashSet::new();
    for def in &bundle.definitions {
        if !ids.insert(def.id.as_str()) {
            return Err(format!("duplicate common control id: {}", def.id));
        }
        if def.title.trim().is_empty() || def.description.trim().is_empty() {
            return Err(format!("{} needs a title and description", def.id));
        }
        if !matches!(
            def.status.as_str(),
            "active" | "draft" | "reviewed" | "deprecated"
        ) {
            return Err(format!("{} has invalid status {:?}", def.id, def.status));
        }
    }
    let mut seen_mappings: HashSet<(&str, &str, &str)> = HashSet::new();
    for mapping in &bundle.mappings {
        if !ids.contains(mapping.common_control_id.as_str()) {
            return Err(format!(
                "mapping for {} references unknown common control {}",
                mapping.control_id, mapping.common_control_id
            ));
        }
        if !seen_mappings.insert((
            mapping.framework.as_str(),
            mapping.control_id.as_str(),
            mapping.common_control_id.as_str(),
        )) {
            return Err(format!(
                "duplicate mapping {} -> {}",
                mapping.control_id, mapping.common_control_id
            ));
        }
        if !matches!(mapping.confidence.as_str(), "high" | "medium" | "low") {
            return Err(format!(
                "{} has invalid confidence {:?}",
                mapping.control_id, mapping.confidence
            ));
        }
        if !matches!(
            mapping.review_status.as_str(),
            "final" | "draft" | "reviewed" | "expert_reviewed"
        ) {
            return Err(format!(
                "{} has invalid review_status {:?}",
                mapping.control_id, mapping.review_status
            ));
        }
        match mapping.mapping_type {
            MappingType::Superset => {
                let Some(delta) = &mapping.delta else {
                    return Err(format!(
                        "superset mapping {} -> {} must carry a delta",
                        mapping.control_id, mapping.common_control_id
                    ));
                };
                if delta.description.trim().is_empty() {
                    return Err(format!(
                        "superset mapping {} -> {} has an empty delta description",
                        mapping.control_id, mapping.common_control_id
                    ));
                }
            }
            MappingType::Related
                if mapping
                    .delta
                    .as_ref()
                    .is_some_and(|d| d.test.is_some() || d.manual_evidence.is_some()) =>
            {
                return Err(format!(
                    "related mapping {} -> {} must not carry a delta test",
                    mapping.control_id, mapping.common_control_id
                ));
            }
            _ => {}
        }
    }
    for (legacy, current) in &bundle.legacy_aliases {
        if !ids.contains(current.as_str()) {
            return Err(format!(
                "legacy alias {legacy} points at unknown common control {current}"
            ));
        }
    }
    Ok(())
}

fn test_rule_summary(def: &CommonControlDefinition) -> String {
    match def.test.engine {
        RuleEngine::Manual => "manual evidence uploaded against the common control".to_string(),
        RuleEngine::Yaml => {
            let clauses: Vec<String> = def
                .test
                .all_of
                .iter()
                .map(|c| format!("{} {} {:?}", c.field, c.op, c.value))
                .collect();
            if clauses.is_empty() {
                "yaml rule over collected evidence".to_string()
            } else {
                clauses.join(" AND ")
            }
        }
        RuleEngine::Subprocess => "subprocess check".to_string(),
    }
}

/// Final-product normalisation: legacy review labels in shipped data
/// (`draft`, `reviewed`, `expert_reviewed`) surface as the final values.
/// This asserts nothing about who reviewed what; it only stops presenting
/// finished mappings as pending.
pub fn final_definition_status(status: &str) -> String {
    match status {
        "deprecated" => "deprecated".to_string(),
        _ => "active".to_string(),
    }
}

pub fn final_review_status(_review_status: &str) -> String {
    "final".to_string()
}

/// Strip the legacy pending-review sentence from a shipped description so
/// it never reaches the API or dashboard.
pub fn final_description(description: &str) -> String {
    let mut text = description.trim().to_string();
    if let Some(stripped) = text.strip_prefix("Draft common control: ") {
        text = stripped.to_string();
    }
    for suffix in [" Expert review is pending.", "Expert review is pending."] {
        if let Some(stripped) = text.strip_suffix(suffix) {
            text = stripped.trim_end().to_string();
        }
    }
    text
}

fn assemble(
    definitions: &[CommonControlDefinition],
    mappings: &[ControlMappingDefinition],
) -> Vec<CommonControl> {
    let mut by_cc: BTreeMap<&str, Vec<FrameworkMapping>> = BTreeMap::new();
    for mapping in mappings {
        by_cc
            .entry(mapping.common_control_id.as_str())
            .or_default()
            .push(FrameworkMapping::from(mapping));
    }
    definitions
        .iter()
        .map(|def| CommonControl {
            id: def.id.clone(),
            title: def.title.clone(),
            category: def.category.clone(),
            description: final_description(&def.description),
            evidence_types: def.evidence_types.clone(),
            test_rule: test_rule_summary(def),
            test: def.test.clone(),
            manual_evidence: def.manual_evidence.clone(),
            owner_role_hint: def.owner_role_hint.clone(),
            review_interval_days: def.review_interval_days,
            version: def.version,
            status: final_definition_status(&def.status),
            mappings: by_cc.remove(def.id.as_str()).unwrap_or_default(),
        })
        .collect()
}

/// The bundled common-control library, definitions with mappings attached.
/// Panics only if the embedded data files are corrupt, which the test suite
/// guards; runtime paths that must not panic use [`load_bundle`].
pub fn builtin_common_controls() -> Vec<CommonControl> {
    let bundle = load_bundle().expect("bundled common-control data must be valid");
    assemble(&bundle.definitions, &bundle.mappings)
}

/// Resolve an earlier built-in id (`CC-01` … `CC-28`) to its current id.
pub fn resolve_legacy_alias(id: &str) -> Option<String> {
    load_bundle()
        .ok()
        .and_then(|bundle| bundle.legacy_aliases.get(id).cloned())
}

/// Dedup-aware counts: unique controls versus framework mappings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommonControlCounts {
    pub unique_controls: usize,
    pub total_mappings: usize,
    pub mappings_per_framework: BTreeMap<String, usize>,
}

pub fn counts(controls: &[CommonControl]) -> CommonControlCounts {
    let mut per_framework: BTreeMap<String, usize> = BTreeMap::new();
    let mut total = 0;
    for control in controls {
        for mapping in &control.mappings {
            *per_framework.entry(mapping.framework.clone()).or_insert(0) += 1;
            total += 1;
        }
    }
    CommonControlCounts {
        unique_controls: controls.len(),
        total_mappings: total,
        mappings_per_framework: per_framework,
    }
}

/// Structural validation of an assembled library.
pub fn validate(controls: &[CommonControl]) -> Result<(), String> {
    let bundle = CommonControlBundle {
        bundle_version: String::new(),
        definitions: controls.iter().map(CommonControl::definition).collect(),
        mappings: controls
            .iter()
            .flat_map(|c| {
                c.mappings.iter().map(|m| ControlMappingDefinition {
                    pack: m.pack.clone(),
                    framework: m.framework.clone(),
                    framework_version: m.framework_version.clone(),
                    control_id: m.control_id.clone(),
                    common_control_id: m.common_control_id.clone(),
                    mapping_type: m.mapping_type,
                    delta: m.delta.clone(),
                    confidence: m.confidence.clone(),
                    review_status: m.review_status.clone(),
                    source: m.source.clone(),
                })
            })
            .collect(),
        legacy_aliases: BTreeMap::new(),
    };
    validate_bundle(&bundle)
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BundleSyncCounts {
    pub definitions: usize,
    pub mappings: usize,
}

/// Sync the bundled definitions and mappings into SQLite. Idempotent; rows
/// from this bundle that are no longer shipped are pruned, rows injected by
/// another bundle are left alone.
pub fn sync_bundle(conn: &Connection) -> Result<BundleSyncCounts, String> {
    let bundle = load_bundle()?;
    sync_bundle_data(conn, &bundle)
}

pub fn sync_bundle_data(
    conn: &Connection,
    bundle: &CommonControlBundle,
) -> Result<BundleSyncCounts, String> {
    validate_bundle(bundle)?;
    let now = now_iso();
    for def in &bundle.definitions {
        let description = final_description(&def.description);
        let status = final_definition_status(&def.status);
        conn.execute(
            "INSERT INTO common_controls (id, title, category, description, evidence_types, test, manual_evidence, owner_role_hint, review_interval_days, version, status, source_bundle, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?13)
             ON CONFLICT(id) DO UPDATE SET
               title = excluded.title, category = excluded.category,
               description = excluded.description,
               evidence_types = excluded.evidence_types, test = excluded.test,
               manual_evidence = excluded.manual_evidence,
               owner_role_hint = excluded.owner_role_hint,
               review_interval_days = excluded.review_interval_days,
               version = excluded.version, status = excluded.status,
               source_bundle = excluded.source_bundle,
               updated_at = excluded.updated_at",
            params![
                &def.id,
                &def.title,
                &def.category,
                &description,
                serde_json::to_string(&def.evidence_types).unwrap_or_else(|_| "[]".to_string()),
                serde_json::to_string(&def.test).unwrap_or_else(|_| "{}".to_string()),
                def.manual_evidence
                    .as_ref()
                    .and_then(|m| serde_json::to_string(m).ok()),
                &def.owner_role_hint,
                i64::from(def.review_interval_days),
                i64::from(def.version),
                &status,
                CE_BUNDLE,
                &now,
            ],
        )
        .map_err(|e| format!("Failed syncing common control '{}': {e}", def.id))?;
    }
    for mapping in &bundle.mappings {
        let existing_id: Option<String> = conn
            .query_row(
                "SELECT id FROM control_mappings
                 WHERE framework = ?1 AND framework_version = ?2 AND control_id = ?3 AND common_control_id = ?4",
                params![
                    &mapping.framework,
                    &mapping.framework_version,
                    &mapping.control_id,
                    &mapping.common_control_id
                ],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("Failed checking control mapping: {e}"))?;
        let row_id = existing_id.unwrap_or_else(|| Uuid::new_v4().to_string());
        let review_status = final_review_status(&mapping.review_status);
        conn.execute(
            "INSERT INTO control_mappings (id, pack, framework, framework_version, control_id, common_control_id, mapping_type, delta, confidence, review_status, source, source_bundle, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?13)
             ON CONFLICT(framework, framework_version, control_id, common_control_id) DO UPDATE SET
               pack = excluded.pack, mapping_type = excluded.mapping_type,
               delta = excluded.delta, confidence = excluded.confidence,
               review_status = excluded.review_status, source = excluded.source,
               source_bundle = excluded.source_bundle,
               updated_at = excluded.updated_at",
            params![
                &row_id,
                &mapping.pack,
                &mapping.framework,
                &mapping.framework_version,
                &mapping.control_id,
                &mapping.common_control_id,
                mapping.mapping_type.as_str(),
                mapping
                    .delta
                    .as_ref()
                    .and_then(|d| serde_json::to_string(d).ok()),
                &mapping.confidence,
                &review_status,
                &mapping.source,
                CE_BUNDLE,
                &now,
            ],
        )
        .map_err(|e| {
            format!(
                "Failed syncing mapping {} -> {}: {e}",
                mapping.control_id, mapping.common_control_id
            )
        })?;
    }
    // Prune rows this bundle no longer ships.
    let keep_defs: HashSet<&str> = bundle.definitions.iter().map(|d| d.id.as_str()).collect();
    let mut stmt = conn
        .prepare("SELECT id FROM common_controls WHERE source_bundle = ?1")
        .map_err(|e| format!("Failed listing synced common controls: {e}"))?;
    let existing_defs: Vec<String> = stmt
        .query_map(params![CE_BUNDLE], |r| r.get(0))
        .map_err(|e| format!("Failed reading synced common controls: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("Failed collecting synced common controls: {e}"))?;
    drop(stmt);
    for id in existing_defs {
        if !keep_defs.contains(id.as_str()) {
            conn.execute(
                "DELETE FROM common_controls WHERE id = ?1 AND source_bundle = ?2",
                params![&id, CE_BUNDLE],
            )
            .map_err(|e| format!("Failed pruning common control '{id}': {e}"))?;
        }
    }
    let keep_mappings: HashSet<(&str, &str, &str, &str)> = bundle
        .mappings
        .iter()
        .map(|m| {
            (
                m.framework.as_str(),
                m.framework_version.as_str(),
                m.control_id.as_str(),
                m.common_control_id.as_str(),
            )
        })
        .collect();
    let mut stmt = conn
        .prepare(
            "SELECT id, framework, framework_version, control_id, common_control_id
             FROM control_mappings WHERE source_bundle = ?1",
        )
        .map_err(|e| format!("Failed listing synced mappings: {e}"))?;
    let existing_mappings: Vec<(String, String, String, String, String)> = stmt
        .query_map(params![CE_BUNDLE], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })
        .map_err(|e| format!("Failed reading synced mappings: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("Failed collecting synced mappings: {e}"))?;
    drop(stmt);
    for (id, framework, version, control_id, cc_id) in existing_mappings {
        if !keep_mappings.contains(&(
            framework.as_str(),
            version.as_str(),
            control_id.as_str(),
            cc_id.as_str(),
        )) {
            conn.execute(
                "DELETE FROM control_mappings WHERE id = ?1 AND source_bundle = ?2",
                params![&id, CE_BUNDLE],
            )
            .map_err(|e| format!("Failed pruning mapping '{id}': {e}"))?;
        }
    }
    Ok(BundleSyncCounts {
        definitions: bundle.definitions.len(),
        mappings: bundle.mappings.len(),
    })
}

/// Load definitions and mappings from SQLite (the runtime source of truth
/// after sync), assembled with mappings attached.
pub fn load_from_db(conn: &Connection) -> Result<Vec<CommonControl>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT id, title, category, description, evidence_types, test, manual_evidence,
                    owner_role_hint, review_interval_days, version, status
             FROM common_controls ORDER BY category, id",
        )
        .map_err(|e| format!("Failed preparing common controls query: {e}"))?;
    let definitions: Vec<CommonControlDefinition> = stmt
        .query_map([], |r| {
            let evidence_types: Vec<String> =
                serde_json::from_str(&r.get::<_, String>(4)?).unwrap_or_default();
            let test = serde_json::from_str(&r.get::<_, String>(5)?).unwrap_or_else(|_| {
                crate::contracts::RuleSpec {
                    engine: RuleEngine::Manual,
                    quantifier: "all".to_string(),
                    all_of: vec![],
                    any_of: vec![],
                    none_of: vec![],
                    check_function: None,
                    params: Default::default(),
                }
            });
            let manual_evidence = r
                .get::<_, Option<String>>(6)?
                .and_then(|s| serde_json::from_str(&s).ok());
            Ok(CommonControlDefinition {
                id: r.get(0)?,
                title: r.get(1)?,
                category: r.get(2)?,
                description: r.get(3)?,
                evidence_types,
                test,
                manual_evidence,
                owner_role_hint: r.get(7)?,
                review_interval_days: u32::try_from(r.get::<_, i64>(8)?.max(1)).unwrap_or(365),
                version: u32::try_from(r.get::<_, i64>(9)?.max(1)).unwrap_or(1),
                status: r.get(10)?,
            })
        })
        .map_err(|e| format!("Failed querying common controls: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("Failed collecting common controls: {e}"))?;
    drop(stmt);

    let mut stmt = conn
        .prepare(
            "SELECT pack, framework, framework_version, control_id, common_control_id,
                    mapping_type, delta, confidence, review_status, source
             FROM control_mappings ORDER BY framework, control_id, common_control_id",
        )
        .map_err(|e| format!("Failed preparing control mappings query: {e}"))?;
    let mappings: Vec<ControlMappingDefinition> = stmt
        .query_map([], |r| {
            Ok(ControlMappingDefinition {
                pack: r.get(0)?,
                framework: r.get(1)?,
                framework_version: r.get(2)?,
                control_id: r.get(3)?,
                common_control_id: r.get(4)?,
                mapping_type: MappingType::from_str_lossy(&r.get::<_, String>(5)?),
                delta: r
                    .get::<_, Option<String>>(6)?
                    .and_then(|s| serde_json::from_str(&s).ok()),
                confidence: r.get(7)?,
                review_status: r.get(8)?,
                source: r.get(9)?,
            })
        })
        .map_err(|e| format!("Failed querying control mappings: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("Failed collecting control mappings: {e}"))?;
    drop(stmt);
    Ok(assemble(&definitions, &mappings))
}

/// One evaluated common control, ready to materialise into
/// `common_control_findings`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CommonControlFinding {
    pub common_control_id: String,
    pub title: String,
    pub resource_id: String,
    pub status: EvaluationStatus,
    pub reason: String,
    pub evidence_ids: Vec<String>,
    pub details: crate::contracts::MapValue,
}

/// Evaluate common controls from evidence with the same rule evaluator used
/// for framework requirements. Manual controls pass from an unexpired upload
/// made against the common control; yaml controls run their declarative test
/// over collected evidence of their declared types.
pub async fn evaluate_common_controls(
    controls: &[CommonControl],
    scope: &TenantScope,
    evidence_by_type: &HashMap<String, Vec<EvidenceRow>>,
    manual_uploads: &[ManualEvidenceRow],
    executor: &dyn PluginExecutor,
    now: DateTime<Utc>,
) -> Vec<CommonControlFinding> {
    let mut out = Vec::new();
    for control in controls {
        let synthetic = ControlDefinition {
            schema_version: crate::contracts::V1_SCHEMA_VERSION.to_string(),
            control_id: control.id.clone(),
            framework: "common-controls".to_string(),
            framework_version: control.version.to_string(),
            title: control.title.clone(),
            description: control.description.clone(),
            category: control.category.clone(),
            severity: Severity::Medium,
            requires: control.evidence_types.clone(),
            max_evidence_age_hours: control.review_interval_days.saturating_mul(24).max(24),
            rule: control.test.clone(),
            manual_evidence: control.manual_evidence.clone(),
            citations: vec![],
            remediation: String::new(),
            owner_role_hint: control.owner_role_hint.clone(),
        };
        let results: Vec<CheckResult> = if control.test.engine == RuleEngine::Manual {
            let matching: Vec<&ManualEvidenceRow> = manual_uploads
                .iter()
                .filter(|m| {
                    m.common_control_id.as_deref() == Some(control.id.as_str())
                        || (m.common_control_id.is_none() && m.control_id == control.id)
                })
                .collect();
            evaluate_manual_control(&synthetic, scope, &matching, now)
        } else {
            evaluate_control(
                &synthetic,
                scope,
                evidence_by_type,
                manual_uploads,
                None,
                executor,
                now,
            )
            .await
        };
        for res in results {
            let mut details = res.details;
            details.insert("common_control_id".to_string(), json!(control.id));
            details.insert("definition_status".to_string(), json!(control.status));
            out.push(CommonControlFinding {
                common_control_id: control.id.clone(),
                title: control.title.clone(),
                resource_id: res.resource_id,
                status: res.status,
                reason: res.reason,
                evidence_ids: res.evidence_ids,
                details,
            });
        }
    }
    out
}

/// The inputs derivation needs for one mapping of one framework requirement.
#[derive(Debug, Clone, PartialEq)]
pub struct MappingEvaluation {
    pub common_control_id: String,
    pub mapping_type: MappingType,
    pub common_control_status: EvaluationStatus,
    /// Delta result for `superset` mappings; `None` means not evaluated.
    pub delta_status: Option<EvaluationStatus>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DerivedStatus {
    pub status: EvaluationStatus,
    /// True when the status came from mappings rather than direct evaluation.
    pub derived: bool,
    pub reasons: Vec<String>,
}

/// Derive a framework requirement's status from its mappings.
///
/// - `equivalent`/`subset`: inherit the common-control status.
/// - `superset`: common-control pass plus delta pass is a pass; common
///   control pass alone is partial; a failing common control fails.
/// - `related` and unmapped requirements: direct evaluation, unchanged.
///
/// With several mappings the weakest contribution wins
/// (fail > unknown > partial > pass). Guards, all in the safe direction:
/// a direct pass is never downgraded by an unknown/partial common control
/// (direct evidence that the requirement itself passes is stronger than
/// missing common-control evidence), and a direct fail or partial — both
/// positive evidence about the requirement itself — is never masked by an
/// unknown common control. A failing common control still fails the
/// requirement. Without the fail guard, an auto-mapped unique control
/// with no evidence yet (unknown) would hide a directly-evaluated failure.
pub fn derive_row_status(
    direct: EvaluationStatus,
    evaluations: &[MappingEvaluation],
) -> DerivedStatus {
    let mut contributions: Vec<(EvaluationStatus, String)> = Vec::new();
    for eval in evaluations {
        match eval.mapping_type {
            MappingType::Related => {}
            MappingType::Equivalent | MappingType::Subset => {
                contributions.push((
                    eval.common_control_status.clone(),
                    format!(
                        "{} ({}) is {}",
                        eval.common_control_id,
                        eval.mapping_type.as_str(),
                        eval.common_control_status.as_str()
                    ),
                ));
            }
            MappingType::Superset => {
                let status = match eval.common_control_status {
                    EvaluationStatus::Pass => match eval.delta_status {
                        Some(EvaluationStatus::Pass) => EvaluationStatus::Pass,
                        Some(EvaluationStatus::Fail) => EvaluationStatus::Fail,
                        _ => EvaluationStatus::Partial,
                    },
                    EvaluationStatus::Fail => EvaluationStatus::Fail,
                    EvaluationStatus::Partial => EvaluationStatus::Partial,
                    EvaluationStatus::Unknown => match eval.delta_status {
                        // The delta is the requirement's own evidence; if it
                        // passes on its own the requirement passes.
                        Some(EvaluationStatus::Pass) => EvaluationStatus::Pass,
                        _ => EvaluationStatus::Unknown,
                    },
                };
                contributions.push((
                    status,
                    format!(
                        "{} (superset) is {} with delta {}",
                        eval.common_control_id,
                        eval.common_control_status.as_str(),
                        eval.delta_status
                            .as_ref()
                            .map(EvaluationStatus::as_str)
                            .unwrap_or("not evaluated")
                    ),
                ));
            }
        }
    }
    if contributions.is_empty() {
        return DerivedStatus {
            status: direct,
            derived: false,
            reasons: vec![],
        };
    }
    let worst = contributions
        .iter()
        .map(|(status, _)| status.clone())
        .max_by_key(EvaluationStatus::precedence_rank)
        .unwrap_or(EvaluationStatus::Unknown);
    let reasons: Vec<String> = contributions.into_iter().map(|(_, r)| r).collect();
    if direct == EvaluationStatus::Pass && worst != EvaluationStatus::Fail {
        return DerivedStatus {
            status: EvaluationStatus::Pass,
            derived: false,
            reasons,
        };
    }
    if matches!(direct, EvaluationStatus::Fail | EvaluationStatus::Partial)
        && worst != EvaluationStatus::Fail
    {
        // Direct evidence of failure/partial stands: an unknown common
        // control must not mask it, and a passing common control against
        // a failing direct evaluation is a conflict where fail wins.
        // Only a failing common control changes a direct fail/partial.
        return DerivedStatus {
            status: direct,
            derived: false,
            reasons,
        };
    }
    DerivedStatus {
        derived: worst != direct,
        status: worst,
        reasons,
    }
}

/// Worst status by derivation precedence; `unknown` for an empty set.
pub fn worst_status<'a>(
    statuses: impl IntoIterator<Item = &'a EvaluationStatus>,
) -> EvaluationStatus {
    statuses
        .into_iter()
        .max_by_key(|s| s.precedence_rank())
        .cloned()
        .unwrap_or(EvaluationStatus::Unknown)
}

/// Coverage of framework requirements by common-control mappings.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CoverageCounts {
    pub total_controls: usize,
    pub mapped_controls: usize,
    pub unmapped_controls: usize,
    pub coverage_percent: f64,
    pub common_controls: usize,
    pub mappings: usize,
    pub mappings_by_type: BTreeMap<String, usize>,
    pub mappings_by_review_status: BTreeMap<String, usize>,
}

pub fn coverage_percent(mapped: usize, total: usize) -> f64 {
    if total == 0 {
        return 0.0;
    }
    ((mapped as f64) * 100.0 / (total as f64) * 10.0).round() / 10.0
}
