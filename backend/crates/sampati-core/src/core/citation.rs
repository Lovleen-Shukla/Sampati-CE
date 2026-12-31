// SPDX-License-Identifier: AGPL-3.0-or-later
//! Citation architecture: common controls + citation IDs.
//!
//! Sampati ships its own wording (common-control objectives, test
//! procedures, evidence lists) plus factual citation IDs pointing at
//! framework clauses (for example `ISO/IEC 27001:2022 A.5.15`,
//! `SOC 2 CC6.1`, `NIST SP 800-53 AC-2`). Verbatim text of proprietary
//! standards is never shipped; it is allowed only for public-domain or
//! verified open-licence sources, enforced by [`validate_clause_text`].
//! Tier gating is by crosswalk breadth: CE exposes exactly the eight
//! bundled frameworks, EE unlocks 60+. Evidence, owners and tests key to
//! common controls, so a CE-to-EE upgrade adds clauses and mappings only
//! and already-passing common controls satisfy the new clauses with zero
//! migration. No paid OEM mapping feed is used at launch; the feed
//! plug-in point at the bottom of this module is a documented stub.
//!
//! This module is an engineering pattern, not legal advice; lawyer
//! review of the licensing posture is pending.

use std::collections::HashSet;

use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};

use crate::contracts::MappingType;
use crate::db::now_iso;

/// Product tier for crosswalk breadth gating.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    /// Community Edition: crosswalk for the eight bundled frameworks.
    Ce,
    /// Enterprise Edition: crosswalk for 60+ frameworks.
    Ee,
}

impl Tier {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ce => "ce",
            Self::Ee => "ee",
        }
    }
}

/// Licensing class of a framework's published text. Unknown or unverified
/// terms are `PendingVerification` and are treated as proprietary:
/// verbatim text stays blocked until the licence is actually checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LicenseType {
    /// Public-domain work (for example NIST publications, FedRAMP).
    PublicDomain,
    /// Verified open licence permitting redistribution.
    OpenLicense,
    /// Public law / government direction (citation + own paraphrase).
    PublicLaw,
    /// Proprietary standard (ISO, AICPA, PCI, CIS, ...): citation only.
    Proprietary,
    /// Terms not yet verified: citation only until checked.
    PendingVerification,
}

impl LicenseType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::PublicDomain => "public_domain",
            Self::OpenLicense => "open_license",
            Self::PublicLaw => "public_law",
            Self::Proprietary => "proprietary",
            Self::PendingVerification => "pending_verification",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s {
            "public_domain" => Self::PublicDomain,
            "open_license" => Self::OpenLicense,
            "public_law" => Self::PublicLaw,
            "proprietary" => Self::Proprietary,
            _ => Self::PendingVerification,
        }
    }

    /// Whether verbatim clause text may be stored/shipped for this class.
    /// Only public-domain and verified open-licence sources qualify.
    pub fn allows_verbatim(&self) -> bool {
        matches!(self, Self::PublicDomain | Self::OpenLicense)
    }
}

/// One framework/pack's citation metadata. Unknown values stay `None`
/// (pending) and are never invented; `last_reviewed_at` is set only when
/// independent expert review has actually happened.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FrameworkMetadata {
    pub framework: String,
    /// Pack directory/id that carries this framework, when bundled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack: Option<String>,
    pub standard_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_reviewed_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub official_source_url: Option<String>,
    pub is_public_domain: bool,
    pub license_type: LicenseType,
    /// Lowest tier whose crosswalk includes this framework.
    pub tier: Tier,
}

impl FrameworkMetadata {
    /// Verbatim clause text is allowed only for public-domain frameworks
    /// or a verified open licence. Everything else is citation-only.
    pub fn allows_verbatim(&self) -> bool {
        self.is_public_domain || self.license_type.allows_verbatim()
    }
}

/// The eight CE frameworks, in pack order. Values are honest as of
/// 31 Dec 2026: expert review is pending for every pack, so
/// `last_reviewed_at` is `None`; Essential Eight redistribution terms are
/// unverified, so it is `PendingVerification` (verbatim blocked) rather
/// than asserted open.
pub fn ce_framework_metadata() -> Vec<FrameworkMetadata> {
    let ce = |framework: &str,
              pack: &str,
              standard_version: &str,
              official_source_url: &str,
              is_public_domain: bool,
              license_type: LicenseType| FrameworkMetadata {
        framework: framework.to_string(),
        pack: Some(pack.to_string()),
        standard_version: standard_version.to_string(),
        last_reviewed_at: None,
        official_source_url: Some(official_source_url.to_string()),
        is_public_domain,
        license_type,
        tier: Tier::Ce,
    };
    vec![
        ce(
            "DPDP",
            "dpdp",
            "Act 2023; Rules 2025",
            "https://www.meity.gov.in",
            true,
            LicenseType::PublicLaw,
        ),
        ce(
            "CERT-In",
            "cert-in",
            "2022",
            "https://www.cert-in.org.in",
            true,
            LicenseType::PublicLaw,
        ),
        ce(
            "ISO/IEC 27001",
            "iso27001",
            "2022 + Amd 1:2024",
            "https://www.iso.org",
            false,
            LicenseType::Proprietary,
        ),
        ce(
            "NIST CSF",
            "nist-csf",
            "2.0",
            "https://www.nist.gov",
            true,
            LicenseType::PublicDomain,
        ),
        ce(
            "CIS Controls",
            "cis-v8",
            "8.1",
            "https://www.cisecurity.org",
            false,
            LicenseType::Proprietary,
        ),
        ce(
            "GDPR",
            "gdpr",
            "2016/679",
            "https://eur-lex.europa.eu",
            true,
            LicenseType::PublicLaw,
        ),
        ce(
            "Essential Eight",
            "essential-eight",
            "ASD Essential Eight Maturity Model (Nov 2023)",
            "https://www.cyber.gov.au",
            false,
            LicenseType::PendingVerification,
        ),
        ce(
            "IT-SPDI",
            "it-act-spdi",
            "2011",
            "https://www.meity.gov.in",
            true,
            LicenseType::PublicLaw,
        ),
    ]
}

/// Exactly the frameworks whose crosswalk CE exposes.
pub fn ce_frameworks() -> Vec<String> {
    ce_framework_metadata()
        .into_iter()
        .map(|m| m.framework)
        .collect()
}

/// Tier gate: CE sees only the eight bundled frameworks' crosswalk; EE
/// unlocks every framework (60+). The gate is breadth, never redacted
/// text. Frameworks registered by EE carry `tier: ee` metadata; in CE any
/// framework outside the eight is simply not visible.
pub fn crosswalk_visible(tier: Tier, framework: &str) -> bool {
    match tier {
        Tier::Ee => true,
        Tier::Ce => ce_framework_metadata()
            .iter()
            .any(|m| m.framework == framework),
    }
}

/// Filter a framework list to what a tier may see, preserving order.
pub fn visible_frameworks<'a>(tier: Tier, frameworks: &[&'a str]) -> Vec<&'a str> {
    frameworks
        .iter()
        .copied()
        .filter(|f| crosswalk_visible(tier, f))
        .collect()
}

/// One framework clause: a factual citation ID, plus verbatim text only
/// where the framework's licence allows it (public domain / verified
/// open licence). For proprietary frameworks `verbatim_text` must stay
/// `None`; the customer reads the clause in their own licensed copy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FrameworkClause {
    pub framework: String,
    pub standard_version: String,
    /// Factual clause identifier, for example `A.5.15`, `CC6.1`, `AC-2`.
    pub clause_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verbatim_text: Option<String>,
}

/// Enforce the citation rule: verbatim text is rejected unless the
/// framework is public domain or under a verified open licence. Unknown
/// frameworks (no metadata) are treated as proprietary.
pub fn validate_clause_text(
    metadata: Option<&FrameworkMetadata>,
    clause: &FrameworkClause,
) -> Result<(), String> {
    let has_text = clause
        .verbatim_text
        .as_deref()
        .is_some_and(|t| !t.trim().is_empty());
    if !has_text {
        return Ok(());
    }
    match metadata {
        Some(m) if m.allows_verbatim() => Ok(()),
        Some(m) => Err(format!(
            "verbatim text for {} clause {} is not allowed: license_type is {} \
             (citation ID only; customers use their own licensed copy)",
            clause.framework,
            clause.clause_id,
            m.license_type.as_str()
        )),
        None => Err(format!(
            "verbatim text for {} clause {} is not allowed: no framework \
             metadata on record, so the licence is unverified (citation ID only)",
            clause.framework, clause.clause_id
        )),
    }
}

/// Seed/refresh the eight CE framework metadata rows. Idempotent; rows
/// registered by another bundle (EE frameworks) are left alone.
pub fn seed_framework_metadata(conn: &Connection) -> Result<usize, String> {
    let now = now_iso();
    let rows = ce_framework_metadata();
    for m in &rows {
        conn.execute(
            "INSERT INTO framework_metadata (framework, pack, standard_version, \
             last_reviewed_at, official_source_url, is_public_domain, \
             license_type, tier, source_bundle, created_at, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'ce-bundled', ?9, ?9) \
             ON CONFLICT(framework) DO UPDATE SET \
               pack = excluded.pack, \
               standard_version = excluded.standard_version, \
               official_source_url = excluded.official_source_url, \
               is_public_domain = excluded.is_public_domain, \
               license_type = excluded.license_type, \
               tier = excluded.tier, updated_at = excluded.updated_at \
             WHERE framework_metadata.source_bundle = 'ce-bundled'",
            params![
                m.framework,
                m.pack,
                m.standard_version,
                m.last_reviewed_at,
                m.official_source_url,
                i64::from(m.is_public_domain),
                m.license_type.as_str(),
                m.tier.as_str(),
                now,
            ],
        )
        .map_err(|e| format!("seeding framework metadata for {}: {e}", m.framework))?;
    }
    Ok(rows.len())
}

/// Read framework metadata visible to a tier, CE eight first.
pub fn list_framework_metadata(
    conn: &Connection,
    tier: Tier,
) -> Result<Vec<FrameworkMetadata>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT framework, pack, standard_version, last_reviewed_at, \
             official_source_url, is_public_domain, license_type, tier \
             FROM framework_metadata ORDER BY framework",
        )
        .map_err(|e| format!("preparing framework metadata query: {e}"))?;
    let rows = stmt
        .query_map([], |row| {
            Ok(FrameworkMetadata {
                framework: row.get(0)?,
                pack: row.get(1)?,
                standard_version: row.get(2)?,
                last_reviewed_at: row.get(3)?,
                official_source_url: row.get(4)?,
                is_public_domain: row.get::<_, i64>(5)? != 0,
                license_type: LicenseType::from_str_lossy(&row.get::<_, String>(6)?),
                tier: if row.get::<_, String>(7)? == "ee" {
                    Tier::Ee
                } else {
                    Tier::Ce
                },
            })
        })
        .map_err(|e| format!("querying framework metadata: {e}"))?;
    let mut out = Vec::new();
    for row in rows {
        let m = row.map_err(|e| format!("reading framework metadata row: {e}"))?;
        if crosswalk_visible(tier, &m.framework) {
            out.push(m);
        }
    }
    Ok(out)
}

/// Insert one framework clause after the verbatim guard. This is the only
/// write path for `framework_clauses`, so proprietary text cannot land in
/// the table through it.
pub fn insert_framework_clause(conn: &Connection, clause: &FrameworkClause) -> Result<(), String> {
    let metadata = list_framework_metadata(conn, Tier::Ee)?
        .into_iter()
        .find(|m| m.framework == clause.framework);
    validate_clause_text(metadata.as_ref(), clause)?;
    let now = now_iso();
    conn.execute(
        "INSERT INTO framework_clauses (framework, standard_version, clause_id, \
         verbatim_text, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?5) \
         ON CONFLICT(framework, standard_version, clause_id) DO UPDATE SET \
           verbatim_text = excluded.verbatim_text, updated_at = excluded.updated_at",
        params![
            clause.framework,
            clause.standard_version,
            clause.clause_id,
            clause.verbatim_text,
            now,
        ],
    )
    .map_err(|e| format!("inserting framework clause {}: {e}", clause.clause_id))?;
    Ok(())
}

/// CE-to-EE upgrade satisfaction: given the common controls already
/// passing (evidence/owners/tests are keyed to them) and the mappings of a
/// newly unlocked framework, which clause citations are satisfied with
/// zero migration? Equivalent/subset mappings inherit the pass; superset
/// stays partial until its delta passes; related never auto-passes. A
/// clause mapped from several common controls needs every inheriting
/// mapping to pass.
pub fn satisfied_clauses<'a>(
    passing_common_controls: &HashSet<&str>,
    mappings: &[(&'a str, &str, MappingType)],
) -> Vec<&'a str> {
    let mut clause_ok: Vec<(&str, bool)> = Vec::new();
    for (clause_id, common_control_id, mapping_type) in mappings {
        if !mapping_type.inherits() {
            continue;
        }
        let passes = passing_common_controls.contains(common_control_id);
        match clause_ok.iter_mut().find(|(c, _)| c == clause_id) {
            Some((_, ok)) => *ok = *ok && passes,
            None => clause_ok.push((clause_id, passes)),
        }
    }
    clause_ok
        .into_iter()
        .filter(|(_, ok)| *ok)
        .map(|(c, _)| c)
        .collect()
}

/// OEM mapping-feed plug-in point (documented stub, not implemented).
///
/// No paid OEM feed (for example UCF) is used at launch and no feed data
/// is bundled. If a licensed feed is adopted later, it implements this
/// trait and its clauses/mappings land in the same `framework_clauses` /
/// `control_clause_mappings` shape with `source = oem:<feed>`; verbatim
/// text still passes [`validate_clause_text`]. Adopting a feed is a
/// licensing + config decision, not a schema change.
pub trait OemControlFeed {
    /// Feed identifier recorded as mapping provenance, e.g. `oem:<name>`.
    fn feed_id(&self) -> &str;
    /// Fetch clause citations for one framework. Implementations must
    /// return citation IDs, plus verbatim text only where the feed
    /// licence and framework metadata both allow it.
    fn fetch_clauses(&self, framework: &str) -> Result<Vec<FrameworkClause>, String>;
}

/// OEM feed configuration. Disabled by default; there is no bundled feed
/// implementation in CE, so enabling this alone does nothing.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct OemFeedConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub feed_id: Option<String>,
}
