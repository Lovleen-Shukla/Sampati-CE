// SPDX-License-Identifier: AGPL-3.0-or-later
//! Citation architecture: verbatim text blocked for proprietary
//! frameworks, CE tier gate exposes exactly eight frameworks, and a
//! CE-to-EE upgrade satisfies newly unlocked clauses from already-passing
//! common controls with zero migration.

use std::collections::HashSet;

use sampati_core::contracts::MappingType;
use sampati_core::core::citation::{
    FrameworkClause, LicenseType, Tier, ce_framework_metadata, crosswalk_visible,
    insert_framework_clause, list_framework_metadata, satisfied_clauses, seed_framework_metadata,
    validate_clause_text, visible_frameworks,
};
use sampati_core::db::Database;

fn clause(framework: &str, clause_id: &str, verbatim: Option<&str>) -> FrameworkClause {
    FrameworkClause {
        framework: framework.to_string(),
        standard_version: "test".to_string(),
        clause_id: clause_id.to_string(),
        verbatim_text: verbatim.map(str::to_string),
    }
}

#[test]
fn verbatim_blocked_for_proprietary_and_pending_frameworks() {
    let metadata = ce_framework_metadata();
    let by_name = |name: &str| metadata.iter().find(|m| m.framework == name);

    // ISO/IEC 27001 and CIS Controls are proprietary: citation ID only.
    for name in ["ISO/IEC 27001", "CIS Controls"] {
        let m = by_name(name).expect("CE framework metadata");
        assert_eq!(m.license_type, LicenseType::Proprietary);
        assert!(!m.is_public_domain);
        assert!(
            validate_clause_text(Some(m), &clause(name, "A.5.15", Some("copied prose"))).is_err(),
            "{name} verbatim text must be blocked"
        );
        // The citation ID alone is always fine.
        assert!(validate_clause_text(Some(m), &clause(name, "A.5.15", None)).is_ok());
    }

    // Essential Eight terms are unverified: treated as proprietary.
    let e8 = by_name("Essential Eight").expect("CE framework metadata");
    assert_eq!(e8.license_type, LicenseType::PendingVerification);
    assert!(
        validate_clause_text(Some(e8), &clause("Essential Eight", "ML1-1", Some("x"))).is_err()
    );

    // Unknown framework (no metadata): unverified, blocked.
    assert!(validate_clause_text(None, &clause("SOC 2", "CC6.1", Some("x"))).is_err());
    assert!(validate_clause_text(None, &clause("SOC 2", "CC6.1", None)).is_ok());
}

#[test]
fn verbatim_allowed_only_for_public_domain() {
    let metadata = ce_framework_metadata();
    let nist = metadata
        .iter()
        .find(|m| m.framework == "NIST CSF")
        .expect("CE framework metadata");
    assert!(nist.is_public_domain);
    assert_eq!(nist.license_type, LicenseType::PublicDomain);
    assert!(
        validate_clause_text(
            Some(nist),
            &clause("NIST CSF", "PR.AA-01", Some("public text"))
        )
        .is_ok()
    );
}

#[test]
fn verbatim_guard_enforced_on_insert() {
    let db = Database::open_in_memory().unwrap();
    let conn = db.lock();
    seed_framework_metadata(&conn).unwrap();
    // Proprietary verbatim cannot land in framework_clauses.
    assert!(
        insert_framework_clause(&conn, &clause("ISO/IEC 27001", "A.5.15", Some("prose"))).is_err()
    );
    // Citation-only and public-domain rows insert fine.
    insert_framework_clause(&conn, &clause("ISO/IEC 27001", "A.5.15", None)).unwrap();
    insert_framework_clause(&conn, &clause("NIST CSF", "PR.AA-01", Some("public text"))).unwrap();
}

#[test]
fn ce_tier_gate_exposes_exactly_eight_frameworks() {
    let metadata = ce_framework_metadata();
    assert_eq!(metadata.len(), 8);
    for m in &metadata {
        assert_eq!(m.tier, Tier::Ce);
        assert!(crosswalk_visible(Tier::Ce, &m.framework), "{}", m.framework);
        // Honest metadata: expert review pending, never invented.
        assert!(m.last_reviewed_at.is_none(), "{}", m.framework);
        assert!(m.official_source_url.is_some(), "{}", m.framework);
        assert!(!m.standard_version.is_empty(), "{}", m.framework);
    }
    // EE-only frameworks are invisible in CE, visible in EE (60+ breadth).
    for ee_only in ["SOC 2", "PCI DSS", "NIST SP 800-53", "COBIT"] {
        assert!(!crosswalk_visible(Tier::Ce, ee_only), "{ee_only}");
        assert!(crosswalk_visible(Tier::Ee, ee_only), "{ee_only}");
    }
    let all = ["DPDP", "SOC 2", "ISO/IEC 27001", "PCI DSS"];
    assert_eq!(
        visible_frameworks(Tier::Ce, &all),
        vec!["DPDP", "ISO/IEC 27001"]
    );
    assert_eq!(visible_frameworks(Tier::Ee, &all).len(), 4);
}

#[test]
fn seeded_metadata_lists_eight_in_ce() {
    let db = Database::open_in_memory().unwrap();
    let conn = db.lock();
    assert_eq!(seed_framework_metadata(&conn).unwrap(), 8);
    // Idempotent re-seed.
    assert_eq!(seed_framework_metadata(&conn).unwrap(), 8);
    let listed = list_framework_metadata(&conn, Tier::Ce).unwrap();
    assert_eq!(listed.len(), 8);
    let iso = listed
        .iter()
        .find(|m| m.framework == "ISO/IEC 27001")
        .expect("ISO metadata seeded");
    assert_eq!(iso.standard_version, "2022 + Amd 1:2024");
    assert_eq!(iso.license_type, LicenseType::Proprietary);
}

#[test]
fn upgrade_satisfaction_zero_migration() {
    // In CE the user already passes IAM-07 and LOG-01 (evidence, owners
    // and tests keyed to the common controls). EE unlocks SOC 2: its
    // equivalent/subset clauses are satisfied immediately, superset stays
    // partial until its delta passes, related never auto-passes, and a
    // clause needing two common controls needs both.
    let passing: HashSet<&str> = ["IAM-07", "LOG-01"].into_iter().collect();
    let mappings = [
        ("CC6.1", "IAM-07", MappingType::Equivalent),
        ("CC6.6", "IAM-07", MappingType::Subset),
        ("CC7.2", "LOG-01", MappingType::Superset),
        ("CC7.3", "LOG-01", MappingType::Related),
        ("CC6.3", "IAM-07", MappingType::Equivalent),
        ("CC6.3", "DAT-01", MappingType::Equivalent),
        ("CC8.1", "CHG-01", MappingType::Equivalent),
    ];
    let satisfied = satisfied_clauses(&passing, &mappings);
    assert_eq!(satisfied, vec!["CC6.1", "CC6.6"]);
}
