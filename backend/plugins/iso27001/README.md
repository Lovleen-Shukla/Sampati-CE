# ISO/IEC 27001:2022 ISMS Control Pack (incl. Amendment 1:2024) (Sampati)

**Not legal advice, not certification/assessment advice, and not a substitute for the official framework text.**

- Files: `manifest.yaml` (v0.3.0) + `controls/controls.yaml`
- **Count: 129 controls (68 yaml-rule, 61 manual-evidence). Before this audit: 119.**
- **Denominator: Annex A 93/93 (A.5 37, A.6 8, A.7 14, A.8 34) + Clauses 4-10. Pack total 129 = 93 + 26 prior clause controls (incl. 6.1.3(d) Statement of Applicability as its own control) + 10 added splits: 7.5.1/7.5.2/7.5.3, 9.2.1/9.2.2, 9.3.1/9.3.2/9.3.3, Amendment 1:2024 climate determinations at 4.1 and 4.2. Parent-clause controls retained, so pack total > leaf-subclause count; do not quote 129 as '129 ISO requirements'.**
- **Applicability:** Clauses 4-10 mandatory for ISMS conformity; Annex A is a reference set - inclusions/exclusions justified in the SoA, excluded controls must be disabled or they false-fail (no machine-readable applicability/SoA state in schema yet).
- **Licensed-text limit:** ISO/CIS text is copyrighted/licensed - this pack contains paraphrased titles/themes and exact clause/control citations only, no standard text reproduced. Obtain the licensed standard (ISO/CIS) or official publication (NIST/DoD) and verify numbering/wording there before any customer-facing completeness claim, SoA, or audit use. NIST publications are public; descriptions here are still paraphrases, not NIST requirement text.
- **Thresholds:** every control description labels applicability and states that evidence-age/review-interval values are **Sampati defaults, not framework requirements**, unless a numeric threshold is expressly stated in that description. Severity, owner hints and yaml evidence field names are VayuX drafting judgement / proposed evidence schema - plugins must emit exactly those fields before automated checks can pass; single-boolean fields are self-attestation until collectors exist.
- **Evidence/remediation:** each control names required evidence type(s), manual-upload guidance where manual, and remediation with owner + applicability decision + evidence refresh + re-test. Cross-references are cited per control where a parent/related framework exists; no citation was invented - uncertain numbering is flagged in Gaps.
- **Independent review pass (27 Dec 2026, Batch 2):** denominator ID-set machine-checked where an official/public list exists (NIST OSCAL for 800-53/800-171 Rev. 3 delta, annex/safeguard/subcategory sequences for ISO 27017/27018, CIS, CSF, CMMC<->800-171 Rev. 2 identity); duplicate control IDs and duplicate yaml evidence fields checked (fixes noted above where found); every control checked for exact citation, applicability, threshold labelling, evidence type present in manifest, manual guidance and remediation. Schema validation: see repository `tools/validate.py` run reported with this batch.

## Gaps / not covered
- ISO/IEC 27002 guidance not reproduced/mapped control-by-control; lettered sub-requirements inside clauses (e.g. 5.2 a-d, 6.1.3 a-e beyond SoA) not separately controlled; many yaml rules are single-boolean proposed evidence fields needing collectors.
- Applicability/SoA/baseline selection is prose in descriptions, not machine-readable data (schema has no applies_when) - scope/disable non-applicable controls per deployment or they will false-fail.
- Remediation text is partly templated from control themes; practitioner review per control still required before sale.

## Sources
- ISO/IEC 27001:2022 + Amendment 1:2024 (licensed); public clause-structure summaries for subclause numbering.

## Evidence plugins needed
access_control_config, asset_inventory, audit_record, backup_config, change_record, compliance_register, data_inventory, encryption_config, endpoint_config, hr_record, identity_config, incident_register, logging_config, network_config, physical_security_record, risk_register, security_config, security_policy, threat_intelligence, training_record, vendor_register, vulnerability_scan - or manual-upload flows for each type.

## Batch B gap-close (27 Dec 2026, licensed packs)
- **Before/after: 129 -> 137 controls (+8).** Added: lettered splits 5.2(a)-(d) and 6.1.3(a),(b),(c),(e) (6.1.3(d) SoA already existed). All additions are original paraphrases / citation IDs only; no licensed text reproduced. Each carries exact citation, applicability prose, evidence type, manual guidance, remediation, and law-vs-Sampati-default threshold labelling (evidence age/severity/owner are Sampati defaults unless scheme-stated in the description).
- Theme controls are labelled `[Theme]`/theme in title or citation and must not be counted in the framework denominator or marketed as framework requirements.
- **Legally impossible / not public-safe to enumerate further:** Remaining lettered sub-requirements inside other clauses and ISO/IEC 27002 guidance depth: licensed text required; paraphrase-only enumeration beyond public clause structure would risk inventing letter mapping.
- Validation: repository `tools/validate.py` after Batch B (see batch report); manifest version bumped and description updated with new total.

<!-- REVIEW-LESSONS:START -->
## Review-lessons update (27 Dec 2026)
- **Framework version (pack base):** 2022 + Amd 1:2024. ISO/IEC 27001:2022 + Amendment 1:2024; 93 Annex A + 26 clause + 18 splits = 137 raw
- **Counts (see ../COUNTING_RULES.md):** raw rows 137; unique dedup controls 137; enumerated 119; enumerated title-only 0; splits/sub-requirements 18; Sampati theme 0; obligation-level 0. Never quote raw rows as the framework denominator.
- **Legal status:** binding_if_adopted 137. Proposed/draft/not-yet-in-force duties are labelled per control (description + applicability.yaml) and are **not** counted as binding. Severity, owner, evidence-age and invented numeric thresholds are Sampati defaults unless a clause says regulatory.
- **Assurance:** yaml-boolean = attested, manual upload = evidence submitted pending review; neither is verified assurance (../ASSURANCE_LABELING.md). Evidence synonyms: ../EVIDENCE_REGISTRY.md.
- **Gaps:** see ../GAPS_AND_NEXT_STEPS.md (this pack) - licensed/restricted text, legal/CA/CS review, applicability enforcement and evidence-plugin field mapping remain.
<!-- REVIEW-LESSONS:END -->

## Severity and rule-depth counts

137 controls: 2 critical, 37 high, 77 medium, 21 low. Rule types: 69 manual-evidence, 68 YAML rules with two or more clauses, 0 single-clause YAML rules (measured count/percentage/retention checks). Severity is a Sampati triage default, not a framework value; the rating rationale, companion-clause fields (`coverage_percent`, `unapproved_exception_count`) and evaluator contract are documented in [docs/control-quality.md](../../../docs/control-quality.md).
