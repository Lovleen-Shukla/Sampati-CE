# Sampati IT Act / SPDI Pack

- **Label:** obligation-level. Not legal advice. **Not complete/certified; do not market as complete.**
- **Controls:** 39 (21 yaml-rule, 18 manual-evidence) in `controls/controls.yaml` (`controls:` wrapper, per-control `schema_version: 1.0.0`)
- **Framework/version:** IT-SPDI — 2011 SPDI Rules (sunset/transition: verify DPDP commencement)
- **Applicability:** conditional duties state applicability in the description; category/SDF/entity-conditional duties use manual evidence (incl. non-applicability declaration) until the schema supports machine-readable `applies_when`. Do not evaluate conditional controls as universal.
- **Thresholds:** numeric thresholds are regulatory only where the description/citation says so; Sampati defaults are labelled as such in the control description.
- **Manual evidence:** accepted types pdf/docx/xlsx/png; `max_evidence_age_hours` = `review_interval_days` x 24.
- **Sources (paraphrased, verify current official text):** IT Act ss.43A,72A,87; SPDI Rules 2011 G.S.R. 313(E) Rules 3-8; DPDP Act s.44(2) sunset/transition.
- **Gaps / next steps:** CROSS_REVIEW fixes: Rule 5(4)/(5)/(7)/(9) pinpoints, full Rule 3 categories, added s.72A, s.43A exposure, Rule 8 post-upgrade audit, Rule 4 policy-change and DPDP sunset controls; manifest/README carry sunset - do not sell as standalone current law after s.43A omission. Rule 8 approved codes beyond ISO 27001 not enumerated.
- Citations are clause/theme references for reviewer tracing, not verbatim text. Qualified lawyer/CA/auditor review required before sale or customer reliance.
- Evidence field names in yaml rules are proposed Sampati evidence payload fields; platform plugins/manual upload flows must be built or mapped to produce them. Evidence types: audit_report, consent_record, data_inventory, dsar_register, grievance_register, privacy_notice, retention_schedule, security_config, transfer_register.

## Completeness denominator & self-review (27 Dec 2026 audit)
- **Before/after:** 24 -> 36 controls (+12 obligation-level controls added in this audit; 21 yaml-rule / 15 manual-evidence total).
- **Denominator:** Official denominator: SPDI Rules 3-8 (6 operative rules) + IT Act ss.43A/72A. Covered: each operative rule and both sections at obligation level. Remaining limit: sunset/transition on DPDP commencement (s.43A omission) must be verified; do not sell as standalone future-proof pack.
- **Licensed/restricted limits:** paraphrase only, clause pinpoints only, no source text reproduced. Participant/restricted or licensed texts (where noted above) were not reproduced; verify against official Gazette/regulator/participant text before sale or customer reliance. Not legal advice; lawyer/CA/CS/auditor review required.
- **Threshold labelling:** law-mandated periods/limits are stated in the control; any other numeric target is labelled Sampati default in the control description. Applicability and cross-refs are stated per new control.
- **Independent self-review pass (27 Dec 2026):** re-checked new citations against official sources listed in this README (regulator/Gazette/CBIC/MCA/MeitY/CERT-In/SEBI/RBI/IRDAI/UIDAI/NPCI/DoT as applicable), checked unique IDs, evidence types against manifest, severity/remediation present, and deterministic-vs-manual choice. Known residual risks are in the denominator note above; no pack is marketed complete on this basis.


## Batch C gap-close (27 Dec 2026, public sources only)
- **Before/after:** 36 -> 39 controls (+3; 21 yaml-rule / 18 manual-evidence total). New controls are paraphrases with exact section/circular/rule pinpoint, applicability, evidence, remediation and law-vs-Sampati-default threshold labelling in each description.
- **Sources used:** SPDI Rules 2011 Rule 3 proviso; DPDP s.44(2) + commencement G.S.R.843(E) (sunset 13 May 2027).
- **Still restricted/non-public:** SPDI ceases 13 May 2027; accrued-liability/savings needs counsel opinion. No invented citations/duties; proposals/drafts/withdrawn directions are labelled as such where encoded.
- **Validation:** changed pack schema-validated (manifest + all controls) with `tools/validate.py` schemas; see coordinator run.

<!-- REVIEW-LESSONS:START -->
## Review-lessons update (27 Dec 2026)
- **Framework version (pack base):** 2011 (sunset check). SPDI Rules 2011; s.43A omission/sunset 13 May 2027 under DPDP s.44(2) - verify savings
- **Counts (see ../COUNTING_RULES.md):** raw rows 39; unique dedup controls 39; enumerated 0; enumerated title-only 0; splits/sub-requirements 0; Sampati theme 0; obligation-level 39. Never quote raw rows as the framework denominator.
- **Legal status:** binding_until_sunset 39. Proposed/draft/not-yet-in-force duties are labelled per control (description + applicability.yaml) and are **not** counted as binding. Severity, owner, evidence-age and invented numeric thresholds are Sampati defaults unless a clause says regulatory.
- **Assurance:** yaml-boolean = attested, manual upload = evidence submitted pending review; neither is verified assurance (../ASSURANCE_LABELING.md). Evidence synonyms: ../EVIDENCE_REGISTRY.md.
- **Gaps:** see ../GAPS_AND_NEXT_STEPS.md (this pack) - licensed/restricted text, legal/CA/CS review, applicability enforcement and evidence-plugin field mapping remain.
<!-- REVIEW-LESSONS:END -->

## Severity and rule-depth counts

39 controls: 3 critical, 23 high, 11 medium, 2 low. Rule types: 18 manual-evidence, 18 YAML rules with two or more clauses, 3 single-clause YAML rules (measured count/percentage/retention checks). Severity is a Sampati triage default, not a framework value; the rating rationale, companion-clause fields (`coverage_percent`, `unapproved_exception_count`) and evaluator contract are documented in [docs/control-quality.md](../../../docs/control-quality.md).
