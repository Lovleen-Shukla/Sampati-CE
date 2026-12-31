# Sampati DPDP Pack

- **Label:** obligation-level. Not legal advice. **Not complete/certified; do not market as complete.**
- **Controls:** 78 (40 yaml-rule, 38 manual-evidence) in `controls/controls.yaml` (`controls:` wrapper, per-control `schema_version: 1.0.0`)
- **Framework/version:** DPDP — Act 2023; Rules 2025 (core from 2027-05-13)
- **Applicability:** conditional duties state applicability in the description; category/SDF/entity-conditional duties use manual evidence (incl. non-applicability declaration) until the schema supports machine-readable `applies_when`. Do not evaluate conditional controls as universal.
- **Thresholds:** numeric thresholds are regulatory only where the description/citation says so; Sampati defaults are labelled as such in the control description.
- **Manual evidence:** accepted types pdf/docx/xlsx/png; `max_evidence_age_hours` = `review_interval_days` x 24.
- **Sources (paraphrased, verify current official text):** DPDP Act 2023; DPDP Rules 2025 G.S.R. 846(E) 13 Nov 2025, corrigendum G.S.R. 892(E) to verify; core commencement 13 May 2027, Consent Manager Rule 4 from 13 Nov 2026.
- **Gaps / next steps:** CROSS_REVIEW fixes: DPDP-06 English OR Eighth Schedule (no invented 2-language rule), DPDP-27 personal+traffic+logs vs erasure, DPDP-29 no invented 24h, DPDP-44 SDF manual/non-applicability, DPDP-53 Rule 23 authorised-person/non-disclosure, added Rule 16/7/14/15 controls. SDF notification, Rule 15 conditions and schedules still need lawyer pinpointing.
- Citations are clause/theme references for reviewer tracing, not verbatim text. Qualified lawyer/CA/auditor review required before sale or customer reliance.
- Evidence field names in yaml rules are proposed Sampati evidence payload fields; platform plugins/manual upload flows must be built or mapped to produce them. Evidence types: audit_report, breach_register, consent_record, data_inventory, dsar_register, grievance_register, privacy_notice, processor_register, retention_schedule, security_config, transfer_register.

## Completeness denominator & self-review (27 Dec 2026 audit)
- **Before/after:** 57 -> 75 controls (+18 obligation-level controls added in this audit; 40 yaml-rule / 35 manual-evidence total).
- **Denominator:** Official denominator: DPDP Act 44 sections + DPDP Rules 2025 (23 rules, 7 schedules) + Act Schedule on penalties — not every section creates a fiduciary obligation (Board/Appellate Tribunal machinery excluded). Covered: obligation-level controls across ss.3-17, 27-32 and Rules 3-16/23 themes plus schedules. NOT count-complete: Board procedure, penalty adjudication and future SDF/Rule-15 notifications require lawyer pinpointing against Gazette corrigendum.
- **Licensed/restricted limits:** paraphrase only, clause pinpoints only, no source text reproduced. Participant/restricted or licensed texts (where noted above) were not reproduced; verify against official Gazette/regulator/participant text before sale or customer reliance. Not legal advice; lawyer/CA/CS/auditor review required.
- **Threshold labelling:** law-mandated periods/limits are stated in the control; any other numeric target is labelled Sampati default in the control description. Applicability and cross-refs are stated per new control.
- **Independent self-review pass (27 Dec 2026):** re-checked new citations against official sources listed in this README (regulator/Gazette/CBIC/MCA/MeitY/CERT-In/SEBI/RBI/IRDAI/UIDAI/NPCI/DoT as applicable), checked unique IDs, evidence types against manifest, severity/remediation present, and deterministic-vs-manual choice. Known residual risks are in the denominator note above; no pack is marketed complete on this basis.


## Batch C gap-close (27 Dec 2026, public sources only)
- **Before/after:** 75 -> 78 controls (+3; 40 yaml-rule / 38 manual-evidence total). New controls are paraphrases with exact section/circular/rule pinpoint, applicability, evidence, remediation and law-vs-Sampati-default threshold labelling in each description.
- **Sources used:** DPDP Act/Rules 2025, corrigendum G.S.R.892(E), commencement G.S.R.843(E); MeitY DPDP pages (Board established, Consent Manager registration live).
- **Still restricted/non-public:** SDF notification, Rule 15 conditions and Board procedure require Gazette/lawyer pinpointing when notified. No invented citations/duties; proposals/drafts/withdrawn directions are labelled as such where encoded.
- **Validation:** changed pack schema-validated (manifest + all controls) with `tools/validate.py` schemas; see coordinator run.

<!-- REVIEW-LESSONS:START -->
## Review-lessons update (27 Dec 2026)
- **Framework version (pack base):** Act 2023; Rules 2025 (phased to 13 May 2027). Act 2023 + Rules 2025 (G.S.R. 846(E), corrigendum G.S.R. 892(E)); phased commencement 13 Nov 2025 / 13 Nov 2026 / 13 May 2027
- **Counts (see ../COUNTING_RULES.md):** raw rows 78; unique dedup controls 78; enumerated 0; enumerated title-only 0; splits/sub-requirements 0; Sampati theme 0; obligation-level 78. Never quote raw rows as the framework denominator.
- **Legal status:** binding_now 7, not_yet_in_force 71. Proposed/draft/not-yet-in-force duties are labelled per control (description + applicability.yaml) and are **not** counted as binding. Severity, owner, evidence-age and invented numeric thresholds are Sampati defaults unless a clause says regulatory.
- **Assurance:** yaml-boolean = attested, manual upload = evidence submitted pending review; neither is verified assurance (../ASSURANCE_LABELING.md). Evidence synonyms: ../EVIDENCE_REGISTRY.md.
- **Gaps:** see ../GAPS_AND_NEXT_STEPS.md (this pack) - licensed/restricted text, legal/CA/CS review, applicability enforcement and evidence-plugin field mapping remain.
<!-- REVIEW-LESSONS:END -->

## Review record

- **Named expert review: none recorded yet.** No lawyer, CA, CS or auditor
  review of this pack has been completed or signed off, and nothing in this
  pack should be read as claiming one. The dated passes above are internal
  self-review against public sources, which is not a substitute.
- **Still needed before customer reliance:** a named reviewer who knows the
  DPDP Act 2023 and DPDP Rules 2025 first-hand to check control wording,
  citations and severity against the Act and Rules, including commencement
  phasing, Significant Data Fiduciary duties and Rule 15 conditions when
  notified. Record the reviewer name, qualification, date and pack version
  reviewed here when that happens; until then this section stays as the
  honest record.

## Severity and rule-depth counts

78 controls: 11 critical, 46 high, 11 medium, 10 low. Rule types: 38 manual-evidence, 37 YAML rules with two or more clauses, 3 single-clause YAML rules (measured count/percentage/retention checks). Severity is a Sampati triage default, not a framework value; the rating rationale, companion-clause fields (`coverage_percent`, `unapproved_exception_count`) and evaluator contract are documented in [docs/control-quality.md](../../../docs/control-quality.md).
