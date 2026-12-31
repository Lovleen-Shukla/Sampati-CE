# CIS Controls v8.1 Control Pack (IG1+IG2+IG3) (Sampati)

**Not legal advice, not certification/assessment advice, and not a substitute for the official framework text.**

- Files: `manifest.yaml` (v0.3.0) + `controls/controls.yaml`
- **Count: 153 controls (116 yaml-rule, 37 manual-evidence). Before this audit: 153.**
- **Denominator: 153/153 safeguards across 18 controls, sequence-verified per control (5,7,14,12,6,8,7,12,7,7,5,8,11,9,7,14,9,5) and IG-verified (IG1 56, IG2 74, IG3 23; cumulative IG1 56 / IG2 130 / IG3 153). No controls added/removed; FIX: duplicate evidence field unsupported_software_count on CIS-2.2/CIS-9.1 - CIS-9.1 now unsupported_browser_email_client_count.**
- **Applicability:** Safeguards apply at their cited Implementation Group; asset-class/security-function applicability per official CIS text.
- **Licensed-text limit:** ISO/CIS text is copyrighted/licensed - this pack contains paraphrased titles/themes and exact clause/control citations only, no standard text reproduced. Obtain the licensed standard (ISO/CIS) or official publication (NIST/DoD) and verify numbering/wording there before any customer-facing completeness claim, SoA, or audit use. NIST publications are public; descriptions here are still paraphrases, not NIST requirement text.
- **Thresholds:** every control description labels applicability and states that evidence-age/review-interval values are **Sampati defaults, not framework requirements**, unless a numeric threshold is expressly stated in that description. Severity, owner hints and yaml evidence field names are VayuX drafting judgement / proposed evidence schema - plugins must emit exactly those fields before automated checks can pass; single-boolean fields are self-attestation until collectors exist.
- **Evidence/remediation:** each control names required evidence type(s), manual-upload guidance where manual, and remediation with owner + applicability decision + evidence refresh + re-test. Cross-references are cited per control where a parent/related framework exists; no citation was invented - uncertain numbering is flagged in Gaps.
- **Independent review pass (27 Dec 2026, Batch 2):** denominator ID-set machine-checked where an official/public list exists (NIST OSCAL for 800-53/800-171 Rev. 3 delta, annex/safeguard/subcategory sequences for ISO 27017/27018, CIS, CSF, CMMC<->800-171 Rev. 2 identity); duplicate control IDs and duplicate yaml evidence fields checked (fixes noted above where found); every control checked for exact citation, applicability, threshold labelling, evidence type present in manifest, manual guidance and remediation. Schema validation: see repository `tools/validate.py` run reported with this batch.

## Gaps / not covered
- CIS-CAT/assessment-spec scoring and asset-class metadata not modelled; cadences in descriptions follow safeguard intent - verify against official v8.1 text before customer use (CIS text is licensed/registration-gated).
- Applicability/SoA/baseline selection is prose in descriptions, not machine-readable data (schema has no applies_when) - scope/disable non-applicable controls per deployment or they will false-fail.
- Remediation text is partly templated from control themes; practitioner review per control still required before sale.

## Sources
- CIS Critical Security Controls v8.1 (24 Jun 2024), Navigator/Implementation Groups pages; public safeguard listings.

## Evidence plugins needed
access_control_config, asset_inventory, backup_config, data_inventory, encryption_config, endpoint_config, identity_config, incident_register, logging_config, network_config, security_config, training_record, vendor_register, vulnerability_scan - or manual-upload flows for each type.

<!-- REVIEW-LESSONS:START -->
## Review-lessons update (27 Dec 2026)
- **Framework version (pack base):** 8.1. No newer edition verified at 27 Dec 2026; re-verify against the official source before sale.
- **Counts (see ../COUNTING_RULES.md):** raw rows 153; unique dedup controls 153; enumerated 153; enumerated title-only 0; splits/sub-requirements 0; Sampati theme 0; obligation-level 0. Never quote raw rows as the framework denominator.
- **Legal status:** binding_if_adopted 153. Proposed/draft/not-yet-in-force duties are labelled per control (description + applicability.yaml) and are **not** counted as binding. Severity, owner, evidence-age and invented numeric thresholds are Sampati defaults unless a clause says regulatory.
- **Assurance:** yaml-boolean = attested, manual upload = evidence submitted pending review; neither is verified assurance (../ASSURANCE_LABELING.md). Evidence synonyms: ../EVIDENCE_REGISTRY.md.
- **Gaps:** see ../GAPS_AND_NEXT_STEPS.md (this pack) - licensed/restricted text, legal/CA/CS review, applicability enforcement and evidence-plugin field mapping remain.
<!-- REVIEW-LESSONS:END -->

## Severity and rule-depth counts

153 controls: 6 critical, 43 high, 74 medium, 30 low. Rule types: 37 manual-evidence, 111 YAML rules with two or more clauses, 5 single-clause YAML rules (measured count/percentage/retention checks). Severity is a Sampati triage default, not a framework value; the rating rationale, companion-clause fields (`coverage_percent`, `unapproved_exception_count`) and evaluator contract are documented in [docs/control-quality.md](../../../docs/control-quality.md).
