// SPDX-License-Identifier: AGPL-3.0-or-later
//! Plugin auto-mapping: exact IDs map directly, strong text matches become
//! draft `related` mappings awaiting review (never auto-pass), weak or
//! ambiguous matches wait in the review queue with no mapping, unique
//! controls join the catalogue with their source plugin, and a second
//! plugin reuses them instead of duplicating.

use sampati_core::contracts::{EvaluationStatus, MappingType, validate_manifest};
use sampati_core::core::auto_mapping::{
    IncomingControl, auto_map_controls, list_review_queue, plugin_sources, resolve_review_entry,
};
use sampati_core::core::common_controls::{MappingEvaluation, derive_row_status, load_from_db};
use sampati_core::db::Database;
use serde_json::json;

fn incoming(plugin: &str, control_id: &str, title: &str) -> IncomingControl {
    IncomingControl {
        plugin_id: plugin.to_string(),
        pack: plugin.to_string(),
        framework: format!("plugin:{plugin}"),
        framework_version: "1.0.0".to_string(),
        control_id: control_id.to_string(),
        title: title.to_string(),
        description: String::new(),
        category: String::new(),
        keywords: vec![],
        evidence_types: vec![],
        declared_common_control_id: None,
        declared_mapping_type: None,
    }
}

fn mapping_rows(
    conn: &rusqlite::Connection,
    framework: &str,
    control_id: &str,
) -> Vec<(String, String, String, String)> {
    let mut stmt = conn
        .prepare(
            "SELECT common_control_id, mapping_type, review_status, source
             FROM control_mappings WHERE framework = ?1 AND control_id = ?2
             ORDER BY common_control_id",
        )
        .unwrap();
    stmt.query_map(rusqlite::params![framework, control_id], |r| {
        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
    })
    .unwrap()
    .collect::<Result<Vec<_>, _>>()
    .unwrap()
}

#[test]
fn exact_id_declaration_auto_maps_as_equivalent_draft() {
    let db = Database::open_in_memory().unwrap();
    let conn = db.lock();
    let mut control = incoming("acme-connector", "mfa-check", "Admin MFA enforced");
    control.declared_common_control_id = Some("IAM-07".to_string());
    let summary = auto_map_controls(&conn, &[control]).unwrap();
    assert_eq!(summary.exact_mapped, 1);
    assert_eq!(summary.catalogue_added, 0);
    let rows = mapping_rows(&conn, "plugin:acme-connector", "mfa-check");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, "IAM-07");
    assert_eq!(rows[0].1, "equivalent");
    // Draft honesty: auto-mapped is not expert-reviewed.
    assert_eq!(rows[0].2, "draft");
    assert!(rows[0].3.contains("exact-id"));
    assert!(
        list_review_queue(&conn, Some("pending"))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn exact_id_not_in_catalogue_is_added_with_source_plugin() {
    let db = Database::open_in_memory().unwrap();
    let conn = db.lock();
    let mut control = incoming("acme-connector", "quantum-check", "Quantum key rotation");
    control.declared_common_control_id = Some("QNT-01".to_string());
    control.category = "network".to_string();
    let summary = auto_map_controls(&conn, &[control]).unwrap();
    assert_eq!(summary.catalogue_added, 1);
    assert_eq!(summary.exact_mapped, 1);
    let catalogue = load_from_db(&conn).unwrap();
    let added = catalogue.iter().find(|c| c.id == "QNT-01").unwrap();
    assert_eq!(added.title, "Quantum key rotation");
    assert_eq!(added.status, "draft");
    let sources = plugin_sources(&conn).unwrap();
    assert!(sources.contains(&(
        "QNT-01".to_string(),
        "acme-connector".to_string(),
        "quantum-check".to_string()
    )));
}

#[test]
fn strong_text_match_is_draft_related_and_never_auto_passes() {
    let db = Database::open_in_memory().unwrap();
    let conn = db.lock();
    // Identical normalised title to IAM-07, but no exact ID asserted.
    let control = incoming("beta-pack", "BETA-1", "MFA for privileged / remote access");
    let summary = auto_map_controls(&conn, &[control]).unwrap();
    assert_eq!(summary.strong_draft, 1);
    assert_eq!(summary.exact_mapped, 0);
    let rows = mapping_rows(&conn, "plugin:beta-pack", "BETA-1");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, "IAM-07");
    assert_eq!(rows[0].1, "related", "strong guess must not inherit");
    assert_eq!(rows[0].2, "draft");

    // The safety property: even if the common control passes, derivation
    // from a related mapping cannot pass the requirement.
    let derived = derive_row_status(
        EvaluationStatus::Unknown,
        &[MappingEvaluation {
            common_control_id: "IAM-07".to_string(),
            mapping_type: MappingType::Related,
            common_control_status: EvaluationStatus::Pass,
            delta_status: None,
        }],
    );
    assert_eq!(derived.status, EvaluationStatus::Unknown);
    assert!(!derived.derived);

    let queue = list_review_queue(&conn, Some("pending")).unwrap();
    assert_eq!(queue.len(), 1);
    assert_eq!(queue[0].reason, "strong_match");
    assert_eq!(queue[0].candidates[0].common_control_id, "IAM-07");
}

#[test]
fn weak_match_queues_for_review_with_no_mapping_row() {
    let db = Database::open_in_memory().unwrap();
    let conn = db.lock();
    // Shares some title tokens with catalogue controls but is not a
    // confident match for any of them.
    let mut control = incoming("gamma-pack", "GAMMA-9", "Encryption of data in transit");
    control.category = "data-protection".to_string();
    let summary = auto_map_controls(&conn, &[control]).unwrap();
    assert_eq!(summary.queued_for_review, 1);
    assert_eq!(summary.exact_mapped, 0);
    assert_eq!(summary.strong_draft, 0);
    assert_eq!(
        summary.catalogue_added, 0,
        "weak match must not add a near-duplicate"
    );
    assert!(
        mapping_rows(&conn, "plugin:gamma-pack", "GAMMA-9").is_empty(),
        "uncertain match must not create any mapping"
    );
    let queue = list_review_queue(&conn, Some("pending")).unwrap();
    assert_eq!(queue.len(), 1);
    assert!(matches!(
        queue[0].reason.as_str(),
        "weak_match" | "ambiguous_match"
    ));
    assert!(!queue[0].candidates.is_empty());
}

#[test]
fn unique_control_joins_catalogue_and_second_plugin_reuses_it() {
    let db = Database::open_in_memory().unwrap();
    let conn = db.lock();
    let mut first = incoming(
        "delta-plugin",
        "seal-check",
        "Holographic tamper seal verification for courier parcels",
    );
    first.category = "physical".to_string();
    first.description =
        "Courier parcels carry a holographic tamper seal checked on receipt.".to_string();
    let summary = auto_map_controls(&conn, &[first]).unwrap();
    assert_eq!(summary.catalogue_added, 1);
    let rows = mapping_rows(&conn, "plugin:delta-plugin", "seal-check");
    assert_eq!(rows.len(), 1);
    let new_id = rows[0].0.clone();
    assert!(
        new_id.starts_with("PHY-"),
        "category prefix id, got {new_id}"
    );
    assert_eq!(rows[0].1, "equivalent");
    let catalogue_before = load_from_db(&conn).unwrap().len();

    // A second plugin brings the same control (same title, no exact ID):
    // it must reuse the catalogue entry, not create a duplicate, and the
    // strong match still waits for human review before it can pass.
    let second = incoming(
        "epsilon-plugin",
        "parcel-seal",
        "Holographic tamper seal verification for courier parcels",
    );
    let summary = auto_map_controls(&conn, &[second]).unwrap();
    assert_eq!(
        summary.catalogue_added, 0,
        "second plugin must not duplicate"
    );
    assert_eq!(summary.strong_draft, 1);
    assert_eq!(summary.reused, 1);
    assert_eq!(load_from_db(&conn).unwrap().len(), catalogue_before);
    let rows = mapping_rows(&conn, "plugin:epsilon-plugin", "parcel-seal");
    assert_eq!(rows[0].0, new_id);

    // Approving the review entry upgrades it to an equivalent mapping and
    // records the second plugin as a source of the same control.
    let queue = list_review_queue(&conn, Some("pending")).unwrap();
    assert_eq!(queue.len(), 1);
    let resolved =
        resolve_review_entry(&conn, &queue[0].id, "approve", None, "admin@example.com").unwrap();
    assert_eq!(resolved.status, "approved");
    assert_eq!(
        resolved.resolved_common_control_id.as_deref(),
        Some(new_id.as_str())
    );
    let rows = mapping_rows(&conn, "plugin:epsilon-plugin", "parcel-seal");
    assert_eq!(rows[0].1, "equivalent");
    assert_eq!(rows[0].2, "reviewed");
    let sources = plugin_sources(&conn).unwrap();
    assert!(
        sources
            .iter()
            .any(|(cc, plugin, _)| cc == &new_id && plugin == "delta-plugin")
    );
    assert!(
        sources
            .iter()
            .any(|(cc, plugin, _)| cc == &new_id && plugin == "epsilon-plugin")
    );
}

#[test]
fn rerun_is_idempotent_and_rejection_is_final() {
    let db = Database::open_in_memory().unwrap();
    let conn = db.lock();
    let control = incoming("beta-pack", "BETA-1", "MFA for privileged / remote access");
    auto_map_controls(&conn, std::slice::from_ref(&control)).unwrap();
    let catalogue_len = load_from_db(&conn).unwrap().len();
    // Same plugin syncing again: no duplicate queue rows or mappings.
    auto_map_controls(&conn, std::slice::from_ref(&control)).unwrap();
    assert_eq!(list_review_queue(&conn, Some("pending")).unwrap().len(), 1);
    assert_eq!(mapping_rows(&conn, "plugin:beta-pack", "BETA-1").len(), 1);
    assert_eq!(load_from_db(&conn).unwrap().len(), catalogue_len);

    // Rejecting removes the draft mapping, and a later sync does not
    // resurrect the suggestion.
    let queue = list_review_queue(&conn, Some("pending")).unwrap();
    resolve_review_entry(&conn, &queue[0].id, "reject", None, "admin@example.com").unwrap();
    assert!(mapping_rows(&conn, "plugin:beta-pack", "BETA-1").is_empty());
    let summary = auto_map_controls(&conn, &[control]).unwrap();
    assert_eq!(summary.unchanged, 1);
    assert!(
        list_review_queue(&conn, Some("pending"))
            .unwrap()
            .is_empty()
    );
    assert!(mapping_rows(&conn, "plugin:beta-pack", "BETA-1").is_empty());
}

#[test]
fn create_unique_resolution_adds_control_to_catalogue() {
    let db = Database::open_in_memory().unwrap();
    let conn = db.lock();
    let mut control = incoming("gamma-pack", "GAMMA-9", "Encryption of data in transit");
    control.category = "data-protection".to_string();
    auto_map_controls(&conn, &[control]).unwrap();
    let queue = list_review_queue(&conn, Some("pending")).unwrap();
    assert_eq!(queue.len(), 1);
    let resolved = resolve_review_entry(
        &conn,
        &queue[0].id,
        "create_unique",
        None,
        "admin@example.com",
    )
    .unwrap();
    assert_eq!(resolved.status, "created_unique");
    let new_id = resolved.resolved_common_control_id.unwrap();
    assert!(new_id.starts_with("DAT-"), "got {new_id}");
    let rows = mapping_rows(&conn, "plugin:gamma-pack", "GAMMA-9");
    assert_eq!(rows[0].0, new_id);
    assert_eq!(rows[0].1, "equivalent");
}

#[test]
fn manifest_without_new_fields_still_valid_and_declared_controls_validate() {
    // Old manifest shape: no provides_controls / provides_common_controls /
    // mapping_file. Must keep validating exactly as before.
    let old = json!({
        "schema_version": "1.0.0",
        "id": "old-plugin",
        "name": "Old Plugin",
        "version": "1.0.0",
        "plugin_type": "platform",
        "entrypoint": "main.js",
        "description": "A plugin from before auto-mapping."
    });
    let manifest = validate_manifest(&old).unwrap();
    assert!(manifest.provides_controls.is_empty());
    assert!(manifest.provides_common_controls.is_empty());
    assert!(manifest.mapping_file.is_none());

    let new = json!({
        "schema_version": "1.0.0",
        "id": "new-plugin",
        "name": "New Plugin",
        "version": "1.0.0",
        "plugin_type": "platform",
        "entrypoint": "main.js",
        "description": "Declares its controls for auto-mapping.",
        "provides_common_controls": ["IAM-07"],
        "provides_controls": [
            {"id": "mfa", "title": "Admin MFA enforced", "common_control_id": "IAM-07"},
            {"id": "seal", "title": "Parcel seal check", "category": "physical",
             "keywords": ["tamper seal"]}
        ]
    });
    let manifest = validate_manifest(&new).unwrap();
    assert_eq!(manifest.provides_controls.len(), 2);

    // Duplicate declared ids and malformed catalogue ids are rejected with
    // a plain error naming the entry.
    let dup = json!({
        "schema_version": "1.0.0", "id": "dup-plugin", "name": "Dup Plugin",
        "version": "1.0.0", "plugin_type": "platform", "entrypoint": "main.js",
        "description": "Duplicate declared ids.",
        "provides_controls": [
            {"id": "same", "title": "One"},
            {"id": "same", "title": "Two"}
        ]
    });
    assert!(validate_manifest(&dup).unwrap_err().contains("same"));
    let bad_id = json!({
        "schema_version": "1.0.0", "id": "bad-plugin", "name": "Bad Plugin",
        "version": "1.0.0", "plugin_type": "platform", "entrypoint": "main.js",
        "description": "Malformed catalogue id.",
        "provides_controls": [
            {"id": "x", "title": "X", "common_control_id": "not-an-id"}
        ]
    });
    assert!(
        validate_manifest(&bad_id)
            .unwrap_err()
            .contains("not-an-id")
    );
}

#[test]
fn unknown_common_control_never_masks_direct_fail() {
    // An auto-added unique control has no evidence yet (unknown). That
    // must not hide a directly evaluated failure of the requirement.
    for direct in [EvaluationStatus::Fail, EvaluationStatus::Partial] {
        let derived = derive_row_status(
            direct.clone(),
            &[MappingEvaluation {
                common_control_id: "PHY-99".to_string(),
                mapping_type: MappingType::Equivalent,
                common_control_status: EvaluationStatus::Unknown,
                delta_status: None,
            }],
        );
        assert_eq!(derived.status, direct);
    }
    // Conflict: common control passes, direct evaluation fails. Fail wins.
    let derived = derive_row_status(
        EvaluationStatus::Fail,
        &[MappingEvaluation {
            common_control_id: "IAM-07".to_string(),
            mapping_type: MappingType::Equivalent,
            common_control_status: EvaluationStatus::Pass,
            delta_status: None,
        }],
    );
    assert_eq!(derived.status, EvaluationStatus::Fail);
}
