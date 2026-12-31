# Sampati CERT-In Pack

- **Label:** obligation-level. Not legal advice. **Not complete/certified; do not market as complete.**
- **Controls:** 51 (22 yaml-rule, 29 manual-evidence) in `controls/controls.yaml` (`controls:` wrapper, per-control `schema_version: 1.0.0`)
- **Framework/version:** CERT-In — 2022 Directions
- **Applicability:** conditional duties state applicability in the description; category/SDF/entity-conditional duties use manual evidence (incl. non-applicability declaration) until the schema supports machine-readable `applies_when`. Do not evaluate conditional controls as universal.
- **Thresholds:** numeric thresholds are regulatory only where the description/citation says so; Sampati defaults are labelled as such in the control description.
- **Manual evidence:** accepted types pdf/docx/xlsx/png; `max_evidence_age_hours` = `review_interval_days` x 24.
- **Sources (paraphrased, verify current official text):** CERT-In Directions No.20(3)/2022-CERT-In 28 Apr 2022 under IT Act s.70B(6): https://www.cert-in.org.in/PDF/CERT-In_Directions_70B_28.04.2022.pdf (Annexure I 20 types, II PoC, III KYC).
- **Gaps / next steps:** CROSS_REVIEW fixes: Annexure I (xv) malicious and (xvi) fake mobile apps, (ix) SCADA/OT/wireless, (v) bots/cryptominers, (xix) 3D/4D printing now explicit; CERTIN-02 drift limit removed as invented; CERTIN-19 manual for FAQ log-location flexibility; applicability/format/PoC/subscriber/virtual-asset field controls added.
- Citations are clause/theme references for reviewer tracing, not verbatim text. Qualified lawyer/CA/auditor review required before sale or customer reliance.
- Evidence field names in yaml rules are proposed Sampati evidence payload fields; platform plugins/manual upload flows must be built or mapped to produce them. Evidence types: contact_register, incident_register, kyc_register, log_config, security_config, subscriber_register.

## Completeness denominator & self-review (27 Dec 2026 audit)
- **Before/after:** 35 -> 47 controls (+12 obligation-level controls added in this audit; 22 yaml-rule / 25 manual-evidence total).
- **Denominator:** Official denominator: 6 Directions (i)-(vi) + Annexure I (20 incident types) + Annexure II (PoC format) + Annexure III (KYC). Covered: all 6 Directions and all 3 annexures at obligation level. Remaining limit: incident-type sub-examples in FAQ are illustrative, not separately enumerated; sector reporting (RBI/SEBI/IRDAI) is cross-referenced, not duplicated.
- **Licensed/restricted limits:** paraphrase only, clause pinpoints only, no source text reproduced. Participant/restricted or licensed texts (where noted above) were not reproduced; verify against official Gazette/regulator/participant text before sale or customer reliance. Not legal advice; lawyer/CA/CS/auditor review required.
- **Threshold labelling:** law-mandated periods/limits are stated in the control; any other numeric target is labelled Sampati default in the control description. Applicability and cross-refs are stated per new control.
- **Independent self-review pass (27 Dec 2026):** re-checked new citations against official sources listed in this README (regulator/Gazette/CBIC/MCA/MeitY/CERT-In/SEBI/RBI/IRDAI/UIDAI/NPCI/DoT as applicable), checked unique IDs, evidence types against manifest, severity/remediation present, and deterministic-vs-manual choice. Known residual risks are in the denominator note above; no pack is marketed complete on this basis.


## Batch C gap-close (27 Dec 2026, public sources only)
- **Before/after:** 47 -> 51 controls (+4; 22 yaml-rule / 29 manual-evidence total). New controls are paraphrases with exact section/circular/rule pinpoint, applicability, evidence, remediation and law-vs-Sampati-default threshold labelling in each description.
- **Sources used:** CERT-In Directions 2022 + May 2022 FAQs; CERT-In advisories CIAD-2026-0062; SBOM/QBOM/CBOM/AIBOM/HBOM Technical Guidelines v2.0.
- **Still restricted/non-public:** Advisories/guidelines labelled guidance, not Directions; sector reporting cross-referenced. No invented citations/duties; proposals/drafts/withdrawn directions are labelled as such where encoded.
- **Validation:** changed pack schema-validated (manifest + all controls) with `tools/validate.py` schemas; see coordinator run.

<!-- REVIEW-LESSONS:START -->
## Review-lessons update (27 Dec 2026)
- **Framework version (pack base):** 2022. No newer edition verified at 27 Dec 2026; re-verify against the official source before sale.
- **Counts (see ../COUNTING_RULES.md):** raw rows 51; unique dedup controls 51; enumerated 0; enumerated title-only 0; splits/sub-requirements 0; Sampati theme 0; obligation-level 51. Never quote raw rows as the framework denominator.
- **Legal status:** binding_now 51. Proposed/draft/not-yet-in-force duties are labelled per control (description + applicability.yaml) and are **not** counted as binding. Severity, owner, evidence-age and invented numeric thresholds are Sampati defaults unless a clause says regulatory.
- **Assurance:** yaml-boolean = attested, manual upload = evidence submitted pending review; neither is verified assurance (../ASSURANCE_LABELING.md). Evidence synonyms: ../EVIDENCE_REGISTRY.md.
- **Gaps:** see ../GAPS_AND_NEXT_STEPS.md (this pack) - licensed/restricted text, legal/CA/CS review, applicability enforcement and evidence-plugin field mapping remain.
<!-- REVIEW-LESSONS:END -->

## Review record

- **Named expert review: none recorded yet.** No lawyer, CA, CS or auditor
  review of this pack has been completed or signed off, and nothing in this
  pack should be read as claiming one. The dated passes above are internal
  self-review against public sources, which is not a substitute.
- **Still needed before customer reliance:** a named reviewer who knows the
  CERT-In Directions 2022 first-hand to check control wording, citations and
  severity, including the six-hour incident reporting duty, the rolling
  180-day log retention duty and NIC/NPL time synchronisation. Record the
  reviewer name, qualification, date and pack version reviewed here when
  that happens; until then this section stays as the honest record.

## Severity and rule-depth counts

51 controls: 4 critical, 31 high, 15 medium, 1 low. Rule types: 29 manual-evidence, 17 YAML rules with two or more clauses, 5 single-clause YAML rules (measured count/percentage/retention checks). Severity is a Sampati triage default, not a framework value; the rating rationale, companion-clause fields (`coverage_percent`, `unapproved_exception_count`) and evaluator contract are documented in [docs/control-quality.md](../../../docs/control-quality.md).
