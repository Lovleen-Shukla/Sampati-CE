use std::collections::{BTreeMap, HashMap};
use std::sync::LazyLock;

use chrono::{DateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

pub const V1_SCHEMA_VERSION: &str = "1.0.0";
pub const PROTOCOL_VERSION: &str = "1.0.0";

const MANIFEST_SCHEMA_JSON: &str = include_str!("../schemas/plugin-manifest.v1.schema.json");
const EVIDENCE_SCHEMA_JSON: &str = include_str!("../schemas/evidence-record.v1.schema.json");
const CONTROL_SCHEMA_JSON: &str = include_str!("../schemas/control-definition.v1.schema.json");
const COMMON_CONTROL_SCHEMA_JSON: &str = include_str!("../schemas/common-control.v1.schema.json");
const CONTROL_MAPPING_SCHEMA_JSON: &str = include_str!("../schemas/control-mapping.v1.schema.json");

pub type MapValue = BTreeMap<String, Value>;

const SENSITIVE_KEY_WORDS: &[&str] = &[
    "token",
    "secret",
    "password",
    "passwd",
    "api_key",
    "apikey",
    "private_key",
    "access_key",
    "client_secret",
    "authorization",
    "cookie",
    "credential",
    "bearer",
];

static SECRET_PATTERNS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    vec![
        Regex::new(r"AKIA[0-9A-Z]{16}").unwrap(),
        Regex::new(r"gh[pousr]_[A-Za-z0-9_]{20,}").unwrap(),
        Regex::new(r"github_pat_[A-Za-z0-9_]{20,}").unwrap(),
        Regex::new(r"xox[baprs]-[A-Za-z0-9-]{10,}").unwrap(),
        Regex::new(r"sk-[A-Za-z0-9_-]{20,}").unwrap(),
        Regex::new(r"AIza[0-9A-Za-z\-_]{30,}").unwrap(),
        Regex::new(r"-----BEGIN [A-Z ]*PRIVATE KEY-----").unwrap(),
        Regex::new(r"(?i)Bearer\s+[A-Za-z0-9\-._~+/]+=*").unwrap(),
    ]
});

fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    SENSITIVE_KEY_WORDS.iter().any(|word| lower.contains(word))
}

pub fn redact_string(value: &str, known_secrets: &[&str]) -> String {
    let mut out = value.to_string();
    for secret in known_secrets {
        if secret.len() >= 4 {
            out = out.replace(secret, "[REDACTED]");
        }
    }
    for pat in SECRET_PATTERNS.iter() {
        out = pat.replace_all(&out, "[REDACTED]").to_string();
    }
    out
}

pub fn redact_secrets_value(payload: &Value, known_secrets: &[&str]) -> Value {
    match payload {
        Value::String(s) => Value::String(redact_string(s, known_secrets)),
        Value::Array(arr) => Value::Array(
            arr.iter()
                .map(|item| redact_secrets_value(item, known_secrets))
                .collect(),
        ),
        Value::Object(map) => {
            let mut clean = Map::new();
            for (k, v) in map {
                if is_sensitive_key(k) {
                    clean.insert(k.clone(), Value::String("[REDACTED]".to_string()));
                } else {
                    clean.insert(k.clone(), redact_secrets_value(v, known_secrets));
                }
            }
            Value::Object(clean)
        }
        other => other.clone(),
    }
}

pub fn redact_map(map: &MapValue, known_secrets: &[&str]) -> MapValue {
    let val = Value::Object(map.iter().map(|(k, v)| (k.clone(), v.clone())).collect());
    match redact_secrets_value(&val, known_secrets) {
        Value::Object(clean) => clean.into_iter().collect(),
        _ => MapValue::new(),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PluginType {
    Platform,
    Compliance,
}

impl PluginType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Platform => "platform",
            Self::Compliance => "compliance",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeKind {
    Node,
    Binary,
    Yaml,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ConfigFieldType {
    String,
    Integer,
    Boolean,
    Select,
    Secret,
    Url,
    Textarea,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ConfigField {
    pub name: String,
    pub label: String,
    #[serde(rename = "type")]
    pub field_type: ConfigFieldType,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub secret: bool,
    #[serde(default)]
    pub default: Option<Value>,
    #[serde(default)]
    pub placeholder: Option<String>,
    #[serde(default)]
    pub options: Vec<String>,
    #[serde(default)]
    pub min_value: Option<i64>,
    #[serde(default)]
    pub max_value: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PermissionDecl {
    pub scope: String,
    pub reason: String,
    #[serde(default = "default_true")]
    pub read_only: bool,
}

fn default_true() -> bool {
    true
}
fn default_schema_version() -> String {
    V1_SCHEMA_VERSION.to_string()
}
fn default_sdk_version() -> String {
    ">=0.1.0,<0.2.0".to_string()
}
fn default_author() -> String {
    "Community".to_string()
}
fn default_license() -> String {
    "MIT".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PluginManifest {
    #[serde(default = "default_schema_version")]
    pub schema_version: String,
    pub id: String,
    pub name: String,
    pub version: String,
    pub plugin_type: PluginType,
    #[serde(default = "default_sdk_version")]
    pub sdk_version: String,
    pub entrypoint: String,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub runtime: Option<RuntimeKind>,
    pub description: String,
    #[serde(default = "default_author")]
    pub author: String,
    #[serde(default = "default_license")]
    pub license: String,
    #[serde(default)]
    pub homepage: Option<String>,
    #[serde(default)]
    pub is_reference_fixture: bool,
    #[serde(default)]
    pub permissions: Vec<PermissionDecl>,
    /// Outbound hostnames this plugin may contact over HTTPS. The
    /// sandbox egress proxy enforces this list; a plugin that
    /// declares no hosts gets no network access at all. Entries are
    /// bare hostnames, optionally with one leading `*.` single-label
    /// wildcard.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_hosts: Vec<String>,
    #[serde(default)]
    pub provides_evidence_types: Vec<String>,
    #[serde(default)]
    pub requires_evidence_types: Vec<String>,
    /// Common controls this plugin's evidence can satisfy, by stable ID
    /// (for example "IAM-07"). Optional; auto-mapping treats each entry as
    /// an exact-ID declaration. Omitted while empty so older consumers see
    /// no change.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provides_common_controls: Vec<String>,
    /// The plugin's declared control list. Auto-mapping matches each entry
    /// against the common control catalogue on install/sync: exact IDs map
    /// directly, strong text matches become suggested `related` mappings
    /// awaiting human confirmation (never auto-pass), weak matches wait in
    /// the review queue, and
    /// genuinely unique controls are added to the catalogue with this
    /// plugin recorded as their source. Optional; omitted while empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provides_controls: Vec<DeclaredPluginControl>,
    /// Compliance packs only: relative path inside the plugin directory to
    /// the file mapping this pack's control_id values to common controls.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mapping_file: Option<String>,
    /// Version range of the common-control definition set this plugin
    /// declares against (for example ">=1.0.0"). Optional.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub common_controls_version: Option<String>,
    #[serde(default)]
    pub framework: Option<String>,
    #[serde(default)]
    pub framework_version: Option<String>,
    #[serde(default)]
    pub config_schema: Vec<ConfigField>,
}

/// One control a plugin declares in `provides_controls`. `id` is
/// plugin-local; `common_control_id` is the author's exact assertion of
/// which catalogue control this is, when they know it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DeclaredPluginControl {
    pub id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub common_control_id: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub category: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keywords: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_types: Vec<String>,
}

/// Catalogue common-control ID format: category prefix + number, for
/// example "IAM-07". Same pattern the SDK manifest schema enforces.
pub fn is_common_control_id(id: &str) -> bool {
    let Some((prefix, number)) = id.split_once('-') else {
        return false;
    };
    (2..=4).contains(&prefix.len())
        && prefix.chars().all(|c| c.is_ascii_uppercase())
        && number.len() >= 2
        && number.chars().all(|c| c.is_ascii_digit())
        && id.len() <= 12
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CollectionStatus {
    Complete,
    Partial,
    Error,
}

impl CollectionStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Partial => "partial",
            Self::Error => "error",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s {
            "complete" => Self::Complete,
            "partial" => Self::Partial,
            _ => Self::Error,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EvaluationStatus {
    Pass,
    Fail,
    Partial,
    Unknown,
}

impl EvaluationStatus {
    pub fn from_str_lossy(s: &str) -> Self {
        match s {
            "pass" => Self::Pass,
            "fail" => Self::Fail,
            "partial" => Self::Partial,
            _ => Self::Unknown,
        }
    }

    /// Derivation precedence: fail > unknown > partial > pass. Higher is worse.
    pub fn precedence_rank(&self) -> u8 {
        match self {
            Self::Pass => 0,
            Self::Partial => 1,
            Self::Unknown => 2,
            Self::Fail => 3,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Partial => "partial",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EvidenceRecord {
    #[serde(default = "default_schema_version")]
    pub schema_version: String,
    pub evidence_type: String,
    pub resource_id: String,
    pub resource_name: String,
    pub source_plugin_id: String,
    #[serde(default = "default_collection_status")]
    pub collection_status: CollectionStatus,
    #[serde(default = "Utc::now")]
    pub collected_at: DateTime<Utc>,
    #[serde(default)]
    pub raw: MapValue,
    #[serde(default)]
    pub normalized: MapValue,
    #[serde(default)]
    pub collection_error: Option<String>,
    #[serde(default)]
    pub content_hash: Option<String>,
}

fn default_collection_status() -> CollectionStatus {
    CollectionStatus::Complete
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EvidenceBatch {
    #[serde(default = "default_collection_status")]
    pub status: CollectionStatus,
    #[serde(default)]
    pub records: Vec<EvidenceRecord>,
    #[serde(default)]
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HealthCheckResult {
    pub ok: bool,
    pub message: String,
    #[serde(default)]
    pub details: MapValue,
}

#[derive(Clone, Serialize, Deserialize, PartialEq)]
pub struct CollectContext {
    pub instance_id: String,
    pub org_id: String,
    pub entity_id: String,
    #[serde(default)]
    pub config: MapValue,
    #[serde(default)]
    pub secrets: HashMap<String, String>,
}

impl std::fmt::Debug for CollectContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut secret_fields: Vec<&String> = self.secrets.keys().collect();
        secret_fields.sort();
        f.debug_struct("CollectContext")
            .field("instance_id", &self.instance_id)
            .field("org_id", &self.org_id)
            .field("entity_id", &self.entity_id)
            .field("config", &self.config)
            .field("secret_fields", &secret_fields)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RuleClause {
    pub field: String,
    pub op: String,
    #[serde(default)]
    pub value: Option<Value>,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RuleEngine {
    Yaml,
    Manual,
    Subprocess,
}

fn default_quantifier() -> String {
    "all".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RuleSpec {
    pub engine: RuleEngine,
    #[serde(default = "default_quantifier")]
    pub quantifier: String,
    #[serde(default)]
    pub all_of: Vec<RuleClause>,
    #[serde(default)]
    pub any_of: Vec<RuleClause>,
    #[serde(default)]
    pub none_of: Vec<RuleClause>,
    #[serde(default)]
    pub check_function: Option<String>,
    #[serde(default)]
    pub params: MapValue,
}

/// Operators the deterministic YAML evaluator implements. A clause using
/// anything else is a definition error, never a silent pass or fail.
pub const KNOWN_RULE_OPS: [&str; 13] = [
    "exists",
    "not_exists",
    "eq",
    "neq",
    "gt",
    "gte",
    "lt",
    "lte",
    "in",
    "not_in",
    "contains",
    "not_contains",
    "regex",
];

/// Check that every field of a rule spec is one the selected engine will
/// actually honour, so a pack author is never misled by a field the
/// evaluator silently ignores (#135):
///
/// - `quantifier` must be `all` or `any`. For the YAML engine it
///   quantifies over resources (`all`: one result per resource; `any`:
///   a single result that passes when any resource passes). A manual
///   control is a single attested upload, so `any` has nothing to
///   quantify and is rejected. A subprocess plugin receives the whole
///   rule in its check context and must honour the quantifier itself.
/// - `check_function` and `params` belong to the subprocess engine,
///   which receives them in its check context. On YAML or manual rules
///   they would be ignored, so they are rejected; a subprocess rule
///   without a `check_function` is rejected too.
/// - Clauses (`all_of`/`any_of`/`none_of`) on a manual rule would be
///   ignored, so they are rejected. On a subprocess rule they are part
///   of the spec handed to the plugin.
/// - YAML clauses must name a field, use a known operator, and carry a
///   comparison value of the right shape; an empty YAML rule can never
///   pass and is rejected.
pub fn validate_rule_spec(rule: &RuleSpec) -> Result<(), String> {
    if !matches!(rule.quantifier.as_str(), "all" | "any") {
        return Err(format!(
            "Control rule quantifier '{}' is not supported; use 'all' or 'any'",
            rule.quantifier
        ));
    }
    let has_clauses =
        !(rule.all_of.is_empty() && rule.any_of.is_empty() && rule.none_of.is_empty());
    match rule.engine {
        RuleEngine::Yaml => {
            if rule.check_function.is_some() {
                return Err(
                    "Control rule sets check_function on a yaml rule, where it would be ignored; use engine 'subprocess' for check functions"
                        .to_string(),
                );
            }
            if !rule.params.is_empty() {
                return Err(
                    "Control rule sets params on a yaml rule, where they would be ignored; params are passed to subprocess check functions only"
                        .to_string(),
                );
            }
            if !has_clauses {
                return Err(
                    "Control rule has no clauses, so it cannot pass; fix the control definition"
                        .to_string(),
                );
            }
        }
        RuleEngine::Manual => {
            if rule.quantifier == "any" {
                return Err(
                    "Control rule sets quantifier 'any' on a manual rule; a manual control is a single attested upload, so there is nothing to quantify"
                        .to_string(),
                );
            }
            if has_clauses {
                return Err(
                    "Control rule sets clauses on a manual rule, where they would be ignored; use engine 'yaml' for clause checks"
                        .to_string(),
                );
            }
            if rule.check_function.is_some() || !rule.params.is_empty() {
                return Err(
                    "Control rule sets check_function/params on a manual rule, where they would be ignored"
                        .to_string(),
                );
            }
        }
        RuleEngine::Subprocess => {
            if rule
                .check_function
                .as_deref()
                .is_none_or(|f| f.trim().is_empty())
            {
                return Err(
                    "Control rule uses engine 'subprocess' without a check_function naming the plugin check to run"
                        .to_string(),
                );
            }
        }
    }
    if rule.engine == RuleEngine::Yaml {
        for clause in rule
            .all_of
            .iter()
            .chain(rule.any_of.iter())
            .chain(rule.none_of.iter())
        {
            if clause.field.trim().is_empty() {
                return Err("Control rule has a clause with no field".to_string());
            }
            if !KNOWN_RULE_OPS.contains(&clause.op.as_str()) {
                return Err(format!(
                    "Control rule uses unknown operator '{}' on field '{}'",
                    clause.op, clause.field
                ));
            }
            if !matches!(clause.op.as_str(), "exists" | "not_exists") && clause.value.is_none() {
                return Err(format!(
                    "Control rule clause on field '{}' (op '{}') has no comparison value",
                    clause.field, clause.op
                ));
            }
            if matches!(clause.op.as_str(), "in" | "not_in")
                && !clause.value.as_ref().is_some_and(Value::is_array)
            {
                return Err(format!(
                    "Control rule clause on field '{}' (op '{}') needs a list value",
                    clause.field, clause.op
                ));
            }
            if clause.op == "regex" {
                match clause.value.as_ref().and_then(Value::as_str) {
                    Some(pattern) if Regex::new(pattern).is_ok() => {}
                    _ => {
                        return Err(format!(
                            "Control rule clause on field '{}' has an invalid regex",
                            clause.field
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManualEvidenceSpec {
    #[serde(default = "default_accepted_types")]
    pub accepted_types: Vec<String>,
    pub guidance: String,
    #[serde(default = "default_review_days")]
    pub review_interval_days: u32,
}

fn default_accepted_types() -> Vec<String> {
    vec![
        "pdf".to_string(),
        "md".to_string(),
        "docx".to_string(),
        "txt".to_string(),
    ]
}
fn default_review_days() -> u32 {
    365
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LegalCitation {
    pub source: String,
    pub clause: String,
    #[serde(default)]
    pub excerpt: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub reviewed_by: Option<String>,
    #[serde(default)]
    pub reviewed_at: Option<String>,
}

fn default_max_age_hours() -> u32 {
    168
}
fn default_severity() -> Severity {
    Severity::Medium
}
fn default_category() -> String {
    "general".to_string()
}
fn default_owner_role() -> String {
    "admin".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ControlDefinition {
    #[serde(default = "default_schema_version")]
    pub schema_version: String,
    pub control_id: String,
    pub framework: String,
    pub framework_version: String,
    pub title: String,
    pub description: String,
    #[serde(default = "default_category")]
    pub category: String,
    #[serde(default = "default_severity")]
    pub severity: Severity,
    #[serde(default)]
    pub requires: Vec<String>,
    #[serde(default = "default_max_age_hours")]
    pub max_evidence_age_hours: u32,
    pub rule: RuleSpec,
    #[serde(default)]
    pub manual_evidence: Option<ManualEvidenceSpec>,
    #[serde(default)]
    pub citations: Vec<LegalCitation>,
    pub remediation: String,
    #[serde(default = "default_owner_role")]
    pub owner_role_hint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlsFile {
    #[serde(default)]
    pub controls: Vec<ControlDefinition>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckContext {
    pub control: ControlDefinition,
    #[serde(default)]
    pub evidence_by_type: HashMap<String, Vec<EvidenceRecord>>,
    #[serde(default)]
    pub params: MapValue,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CheckResult {
    pub control_id: String,
    pub resource_id: String,
    pub status: EvaluationStatus,
    pub reason: String,
    #[serde(default)]
    pub evidence_ids: Vec<String>,
    #[serde(default)]
    pub details: MapValue,
    /// Earliest timestamp at which backing evidence for a `Pass` result
    /// expires or exceeds `max_evidence_age_hours`. `None` for non-passing
    /// results or when not applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolMethod {
    Manifest,
    HealthCheck,
    Collect,
    EvaluateCheck,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtocolRequest {
    pub protocol_version: String,
    pub method: ProtocolMethod,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<CollectContext>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub check_request: Option<CheckContext>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtocolResponse {
    pub ok: bool,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub result: Option<Value>,
}

/// How a framework requirement relates to a common control.
///
/// - `equivalent`: satisfying the common control satisfies the requirement.
/// - `subset`: the requirement demands less than the common control, so a
///   common-control pass also passes the requirement.
/// - `superset`: the requirement demands more; a common-control pass alone
///   is only partial until the mapping delta also passes.
/// - `related`: informational only; never auto-passes.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MappingType {
    Equivalent,
    Subset,
    Superset,
    Related,
}

impl MappingType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Equivalent => "equivalent",
            Self::Subset => "subset",
            Self::Superset => "superset",
            Self::Related => "related",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s {
            "equivalent" => Self::Equivalent,
            "subset" => Self::Subset,
            "superset" => Self::Superset,
            _ => Self::Related,
        }
    }

    /// Whether a common-control result may be inherited by the requirement.
    pub fn inherits(&self) -> bool {
        matches!(self, Self::Equivalent | Self::Subset)
    }
}

fn default_review_interval_days() -> u32 {
    365
}
fn default_definition_version() -> u32 {
    1
}
fn default_definition_status() -> String {
    "active".to_string()
}
fn default_manual_test() -> RuleSpec {
    RuleSpec {
        engine: RuleEngine::Manual,
        quantifier: "all".to_string(),
        all_of: vec![],
        any_of: vec![],
        none_of: vec![],
        check_function: None,
        params: MapValue::new(),
    }
}

/// One real-world control, defined once and mapped to many framework
/// requirements. Definitions ship as versioned data, not code.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CommonControlDefinition {
    pub id: String,
    pub title: String,
    #[serde(default = "default_category")]
    pub category: String,
    pub description: String,
    #[serde(default)]
    pub evidence_types: Vec<String>,
    #[serde(default = "default_manual_test")]
    pub test: RuleSpec,
    #[serde(default)]
    pub manual_evidence: Option<ManualEvidenceSpec>,
    #[serde(default = "default_owner_role")]
    pub owner_role_hint: String,
    #[serde(default = "default_review_interval_days")]
    pub review_interval_days: u32,
    #[serde(default = "default_definition_version")]
    pub version: u32,
    /// `active` or `deprecated` (legacy `draft` data is normalised to
    /// `active` on load).
    #[serde(default = "default_definition_status")]
    pub status: String,
}

/// The framework-specific extra a `superset` requirement demands beyond the
/// common control. `evaluation: direct_row` means the delta is the
/// requirement's own direct evaluation; `rule`/`manual` carry their own spec.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MappingDelta {
    pub description: String,
    #[serde(default = "default_delta_evaluation")]
    pub evaluation: String,
    #[serde(default)]
    pub test: Option<RuleSpec>,
    #[serde(default)]
    pub manual_evidence: Option<ManualEvidenceSpec>,
}

fn default_delta_evaluation() -> String {
    "direct_row".to_string()
}

/// One framework requirement mapped to one common control. A requirement may
/// map to several common controls; a common control maps to many requirements.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ControlMappingDefinition {
    #[serde(default)]
    pub pack: String,
    #[serde(default)]
    pub framework: String,
    #[serde(default)]
    pub framework_version: String,
    pub control_id: String,
    pub common_control_id: String,
    pub mapping_type: MappingType,
    #[serde(default)]
    pub delta: Option<MappingDelta>,
    /// `high`, `medium` or `low` mapping confidence, shown to the user.
    pub confidence: String,
    #[serde(default)]
    pub source: String,
}

fn canonicalize_json(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut ordered = Map::new();
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for k in keys {
                ordered.insert(k.clone(), canonicalize_json(&map[k]));
            }
            Value::Object(ordered)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

pub fn compute_evidence_hash(
    evidence_type: &str,
    resource_id: &str,
    source_plugin_id: &str,
    collection_status: &str,
    raw: &MapValue,
    normalized: &MapValue,
) -> String {
    let payload = serde_json::json!({
        "collection_status": collection_status,
        "evidence_type": evidence_type,
        "normalized": canonicalize_json(&Value::Object(normalized.iter().map(|(k, v)| (k.clone(), v.clone())).collect())),
        "raw": canonicalize_json(&Value::Object(raw.iter().map(|(k, v)| (k.clone(), v.clone())).collect())),
        "resource_id": resource_id,
        "source_plugin_id": source_plugin_id,
    });
    let serialized = serde_json::to_string(&canonicalize_json(&payload)).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(serialized.as_bytes());
    hex::encode(hasher.finalize())
}

fn validate_schema(schema_raw: &str, val: &Value) -> Result<(), String> {
    let schema: Value = serde_json::from_str(schema_raw).expect("embedded schema valid");
    let validator = jsonschema::validator_for(&schema).expect("valid JSON schema");
    let errors: Vec<String> = validator
        .iter_errors(val)
        .map(|e| format!("{}: {}", e.instance_path(), e))
        .collect();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

pub fn validate_manifest(val: &Value) -> Result<PluginManifest, String> {
    validate_schema(MANIFEST_SCHEMA_JSON, val)?;
    let manifest: PluginManifest =
        serde_json::from_value(val.clone()).map_err(|e| format!("Invalid manifest: {e}"))?;
    for f in &manifest.config_schema {
        if f.secret && f.default.is_some() {
            return Err(format!("Secret field '{}' must not have a default", f.name));
        }
    }
    if manifest.id.trim().is_empty() || manifest.id.trim() != manifest.id {
        return Err(
            "Plugin manifest 'id' must be non-empty without surrounding whitespace".to_string(),
        );
    }
    if manifest.version.trim().is_empty() || manifest.version.trim() != manifest.version {
        return Err(
            "Plugin manifest 'version' must be non-empty without surrounding whitespace"
                .to_string(),
        );
    }
    if manifest.plugin_type == PluginType::Compliance {
        match manifest.framework.as_deref() {
            Some(framework) if !framework.trim().is_empty() && framework.trim() == framework => {}
            _ => {
                return Err(
                    "Compliance plugin manifest must declare a non-empty 'framework' without surrounding whitespace"
                        .to_string(),
                );
            }
        }
        // framework_version stays optional in the frozen schema for
        // older packs; when declared it must be usable, and the loader
        // checks it against every control (or, when absent, that all
        // controls share one framework_version).
        if let Some(version) = manifest.framework_version.as_deref()
            && (version.trim().is_empty() || version.trim() != version)
        {
            return Err(
                "Compliance plugin manifest 'framework_version' must be non-empty without surrounding whitespace"
                    .to_string(),
            );
        }
    }
    validate_permissions_and_hosts(&manifest)?;
    let mut declared_ids = std::collections::HashSet::new();
    for control in &manifest.provides_controls {
        if control.id.trim().is_empty() || control.title.trim().is_empty() {
            return Err("provides_controls entries need a non-empty 'id' and 'title'".to_string());
        }
        if !declared_ids.insert(control.id.as_str()) {
            return Err(format!(
                "provides_controls declares control id '{}' more than once",
                control.id
            ));
        }
        if let Some(cc_id) = &control.common_control_id
            && !is_common_control_id(cc_id)
        {
            return Err(format!(
                "provides_controls entry '{}' declares common_control_id '{cc_id}', which is not a catalogue ID like 'IAM-07'",
                control.id
            ));
        }
    }
    let mut seen_cc = std::collections::HashSet::new();
    for cc_id in &manifest.provides_common_controls {
        if !is_common_control_id(cc_id) {
            return Err(format!(
                "provides_common_controls entry '{cc_id}' is not a catalogue ID like 'IAM-07'"
            ));
        }
        if !seen_cc.insert(cc_id.as_str()) {
            return Err(format!(
                "provides_common_controls declares '{cc_id}' more than once"
            ));
        }
    }
    if let Some(mapping_file) = &manifest.mapping_file {
        if manifest.plugin_type != PluginType::Compliance {
            return Err(
                "mapping_file: only compliance packs can declare a mapping_file, because it maps the pack's own controls to common controls"
                    .to_string(),
            );
        }
        let path = std::path::Path::new(mapping_file);
        if mapping_file.trim().is_empty()
            || path.is_absolute()
            || path
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(format!(
                "mapping_file '{mapping_file}' must be a relative path inside the plugin directory"
            ));
        }
    }
    Ok(manifest)
}

/// Normalises a hostname or `allowed_hosts` entry for comparison:
/// lowercase, no trailing dot.
fn normalize_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// True when `host` is covered by an `allowed_hosts` declaration:
/// exact match, or a `*.example.com` entry matching exactly one
/// additional label (`api.example.com`, not `a.b.example.com` and
/// not `example.com` itself).
pub fn host_matches_allowed(host: &str, allowed_hosts: &[String]) -> bool {
    let host = normalize_host(host);
    if host.is_empty() || host.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    allowed_hosts.iter().any(|entry| {
        let entry = normalize_host(entry);
        if let Some(suffix) = entry.strip_prefix("*.") {
            host.len() > suffix.len() + 1
                && host.ends_with(suffix)
                && host[..host.len() - suffix.len()].ends_with('.')
                && !host[..host.len() - suffix.len() - 1].contains('.')
        } else {
            host == entry
        }
    })
}

/// Hostnames that must never be declared: loopback, private or
/// otherwise internal names, and wildcards over a public suffix.
fn validate_allowed_host(entry: &str) -> Result<String, String> {
    let normalized = normalize_host(entry);
    let host = normalized.strip_prefix("*.").unwrap_or(&normalized);
    if normalized.is_empty() || normalized == "*" {
        return Err(format!(
            "allowed_hosts entry '{entry}' must declare a specific hostname; '*' is not allowed"
        ));
    }
    if host.contains('*')
        || host.contains('/')
        || host.contains(':')
        || host.contains('@')
        || host.contains('_')
        || host.parse::<std::net::IpAddr>().is_ok()
    {
        return Err(format!(
            "allowed_hosts entry '{entry}' must be a hostname only (no scheme, port, path, userinfo or IP literal)"
        ));
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2
        || labels.iter().any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        || labels
            .last()
            .is_none_or(|tld| tld.len() < 2 || !tld.bytes().all(|b| b.is_ascii_alphabetic()))
    {
        return Err(format!(
            "allowed_hosts entry '{entry}' is not a valid public hostname"
        ));
    }
    const INTERNAL_SUFFIXES: &[&str] = &[
        ".local",
        ".internal",
        ".intranet",
        ".home",
        ".corp",
        ".lan",
        ".localhost",
        ".invalid",
        ".test",
    ];
    if host == "localhost"
        || INTERNAL_SUFFIXES
            .iter()
            .any(|suffix| host.ends_with(suffix))
    {
        return Err(format!(
            "allowed_hosts entry '{entry}' is a private, loopback or internal host"
        ));
    }
    // A wildcard must sit over a registrable domain, not a public
    // suffix: "*.com" and "*.co.in" would allow the whole internet
    // segment. This is a conservative suffix list, not a full
    // public-suffix database; exact hostnames are always preferred.
    if normalized.starts_with("*.") {
        const PUBLIC_SUFFIXES: &[&str] = &[
            "co.in",
            "com.in",
            "net.in",
            "org.in",
            "gov.in",
            "ac.in",
            "co.uk",
            "org.uk",
            "com.au",
            "net.au",
            "co.nz",
            "com.br",
            "com.cn",
            "com.tw",
            "co.jp",
            "co.kr",
            "com.mx",
            "com.sg",
            "com.hk",
            "co.za",
            "com.ar",
            "com.co",
            "com.pl",
            "com.tr",
            "github.io",
            "gitlab.io",
            "herokuapp.com",
            "appspot.com",
            "azurewebsites.net",
            "cloudfront.net",
            "s3.amazonaws.com",
        ];
        if labels.len() < 2 || PUBLIC_SUFFIXES.contains(&host) {
            return Err(format!(
                "allowed_hosts entry '{entry}' wildcards a public suffix; declare a registrable domain such as '*.example.com'"
            ));
        }
    }
    Ok(normalized)
}

/// Splits a permission scope into lowercase word tokens on
/// non-alphanumeric boundaries and camelCase transitions, so
/// `iam:ListUsers`, `users:read` and `Calendars.ReadWrite` can be
/// checked for write/admin verbs.
fn scope_tokens(scope: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut previous_lower = false;
    for ch in scope.chars() {
        if !ch.is_ascii_alphanumeric() {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            previous_lower = false;
            continue;
        }
        if ch.is_ascii_uppercase() && previous_lower && !current.is_empty() {
            tokens.push(std::mem::take(&mut current));
        }
        previous_lower = ch.is_ascii_lowercase() || ch.is_ascii_digit();
        current.push(ch.to_ascii_lowercase());
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

/// Declared permissions and allowed hosts are enforced, not just
/// displayed: permissions must be read-only with no write/admin
/// verb, network permissions need declared hosts, and every
/// declared host must be a specific public hostname. A plugin with
/// no `allowed_hosts` gets no network access from the sandbox.
fn validate_permissions_and_hosts(manifest: &PluginManifest) -> Result<(), String> {
    const WRITE_VERBS: &[&str] = &[
        "write",
        "create",
        "update",
        "delete",
        "remove",
        "admin",
        "administrator",
        "manage",
        "put",
        "post",
        "patch",
        "insert",
        "modify",
        "edit",
        "send",
        "full",
        "owner",
        "contributor",
        "execute",
        "invoke",
        "upload",
        "publish",
        "grant",
        "revoke",
    ];
    let mut seen_scopes = std::collections::HashSet::new();
    let mut needs_network = false;
    for permission in &manifest.permissions {
        if !permission.read_only {
            return Err(format!(
                "Permission '{}' declares read_only: false; Sampati plugins are read-only",
                permission.scope
            ));
        }
        if !seen_scopes.insert(permission.scope.as_str()) {
            return Err(format!(
                "Permission '{}' is declared more than once",
                permission.scope
            ));
        }
        let tokens = scope_tokens(&permission.scope);
        if let Some(verb) = tokens.iter().find(|t| WRITE_VERBS.contains(&t.as_str())) {
            return Err(format!(
                "Permission '{}' contains the write/admin verb '{verb}'; Sampati plugins may only declare read-only permissions",
                permission.scope
            ));
        }
        if tokens.iter().any(|t| t == "network" || t == "egress") {
            needs_network = true;
        }
    }
    let mut seen_hosts = std::collections::HashSet::new();
    for entry in &manifest.allowed_hosts {
        let normalized = validate_allowed_host(entry)?;
        if !seen_hosts.insert(normalized) {
            return Err(format!("allowed_hosts declares '{entry}' more than once"));
        }
    }
    if needs_network && manifest.allowed_hosts.is_empty() {
        return Err(
            "A network/egress permission requires allowed_hosts with the specific hostnames this plugin contacts; undeclared network access is blocked by the sandbox"
                .to_string(),
        );
    }
    Ok(())
}

pub fn validate_control(val: &Value) -> Result<ControlDefinition, String> {
    validate_schema(CONTROL_SCHEMA_JSON, val)?;
    let control: ControlDefinition =
        serde_json::from_value(val.clone()).map_err(|e| format!("Invalid control: {e}"))?;
    if control.schema_version != V1_SCHEMA_VERSION {
        return Err(format!(
            "Control '{}' declares schema_version '{}', but this build only understands '{}'",
            control.control_id, control.schema_version, V1_SCHEMA_VERSION
        ));
    }
    validate_rule_spec(&control.rule)
        .map_err(|e| format!("Control '{}': {e}", control.control_id))?;
    Ok(control)
}

pub fn validate_evidence(val: &Value) -> Result<EvidenceRecord, String> {
    validate_schema(EVIDENCE_SCHEMA_JSON, val)?;
    serde_json::from_value(val.clone()).map_err(|e| format!("Invalid evidence record: {e}"))
}

pub fn validate_common_control(val: &Value) -> Result<CommonControlDefinition, String> {
    validate_schema(COMMON_CONTROL_SCHEMA_JSON, val)?;
    let def: CommonControlDefinition =
        serde_json::from_value(val.clone()).map_err(|e| format!("Invalid common control: {e}"))?;
    validate_rule_spec(&def.test).map_err(|e| format!("Common control '{}': {e}", def.id))?;
    Ok(def)
}

pub fn validate_control_mapping(val: &Value) -> Result<ControlMappingDefinition, String> {
    validate_schema(CONTROL_MAPPING_SCHEMA_JSON, val)?;
    let def: ControlMappingDefinition =
        serde_json::from_value(val.clone()).map_err(|e| format!("Invalid control mapping: {e}"))?;
    if let Some(delta) = &def.delta
        && let Some(test) = &delta.test
    {
        validate_rule_spec(test).map_err(|e| format!("Mapping for '{}': {e}", def.control_id))?;
    }
    Ok(def)
}
