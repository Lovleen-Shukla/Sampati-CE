# ASD Essential Eight Pack (v0.3.0)

- **Label:** 1:1 requirement-instance enumeration. Not legal advice. **Do not market as ASD-certified**; ASD does not certify implementations.
- **Controls:** 304 (before audit: 24 grouped controls, superseded; 304 yaml-rule, 0 manual-evidence)
- **Denominator:** ASD Essential Eight Maturity Model (Nov 2023) Appendix A ML1 = 48 rows, Appendix B ML2 = 107 rows, Appendix C ML3 = 149 rows; total 304 requirement-instances. Appendix D is a comparison repeat and is not double-counted. Rows repeated across levels are intentional because each maturity level is assessed as a package; meeting ML3 wording does not automatically evidence the ML1/ML2 row in Sampati.
- **Per-strategy counts (ML1/ML2/ML3):** patch applications 9/11/13; patch operating systems 8/8/16; MFA 7/19/23; restrict administrative privileges 7/20/29; application control 3/14/19; restrict Office macros 4/5/11; user application hardening 4/22/27; regular backups 6/8/11.
- **Applicability:** select target maturity level per organisation; ASD advises same level across all eight strategies before progressing, risk-based exceptions documented/approved with compensating controls. ML0 = ML1 not met (no rows).
- **Law vs default:** ASD model is guidance/policy baseline, not statute (contract/PSPF/regulatory mandates may make it binding - verify). Severity, owner, 720h evidence age and yaml field names are Sampati defaults. Paraphrased; ASD text governs.
- **Sources:** ASD Essential Eight Maturity Model (Nov 2023) https://www.cyber.gov.au/sites/default/files/2025-03/Essential%20Eight%20maturity%20model%20%28November%202023%29.pdf
- **Gaps:** ISM/IRAP controls beyond Essential Eight, OT/enterprise-mobility adaptation, assessor methodology, and any successor framework (reported ASD Essentials, Oct 2026 - verify on cyber.gov.au and transition dates) are not covered. Legacy exceptions need documented risk acceptance.
- **Cross-references:** australia-privacy APP 11 (security evidence overlap; E8 pass is not APP compliance).
- **Independent review pass (27 Dec 2026):** row counts reconciled per appendix/strategy (48+107+149=304), duplicate-ID and duplicate-row checks run, each row paraphrased with appendix/strategy/row citation. Reviewer was the drafting agent in a separate pass, not an ASD/IRAP assessor.
- **Evidence:** yaml fields are proposed Sampati payload fields; plugins/manual evidence mapping must emit them before automated checks can pass. A boolean self-attestation alone is weak evidence - assessors should require config/scan/log artefacts.

<!-- REVIEW-LESSONS:START -->
## Review-lessons update (27 Dec 2026)
- **Framework version (pack base):** ASD Essential Eight Maturity Model (Nov 2023). ASD Essential Eight Maturity Model (Nov 2023); ML1 48 + ML2 107 + ML3 149 = 304 instances, 152 unique titles
- **Counts (see ../COUNTING_RULES.md):** raw rows 304; unique dedup controls 152; enumerated 304; enumerated title-only 0; splits/sub-requirements 0; Sampati theme 0; obligation-level 0. Never quote raw rows as the framework denominator.
- **Legal status:** guidance_level_specific 304. Proposed/draft/not-yet-in-force duties are labelled per control (description + applicability.yaml) and are **not** counted as binding. Severity, owner, evidence-age and invented numeric thresholds are Sampati defaults unless a clause says regulatory.
- **Assurance:** yaml-boolean = attested, manual upload = evidence submitted pending review; neither is verified assurance (../ASSURANCE_LABELING.md). Evidence synonyms: ../EVIDENCE_REGISTRY.md.
- **Gaps:** see ../GAPS_AND_NEXT_STEPS.md (this pack) - licensed/restricted text, legal/CA/CS review, applicability enforcement and evidence-plugin field mapping remain.
<!-- REVIEW-LESSONS:END -->

## Severity and rule-depth counts

304 controls: 17 critical, 75 high, 123 medium, 89 low. Rule types: 0 manual-evidence, 304 YAML rules with two or more clauses, 0 single-clause YAML rules (measured count/percentage/retention checks). Severity is a Sampati triage default, not a framework value; the rating rationale, companion-clause fields (`coverage_percent`, `unapproved_exception_count`) and evaluator contract are documented in [docs/control-quality.md](../../../docs/control-quality.md).
