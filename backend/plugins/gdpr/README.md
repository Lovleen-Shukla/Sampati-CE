# GDPR Compliance Pack (v0.3.0)

**Not legal advice. Not certification. Do not market as complete or certified coverage.** Paraphrased controls; exact article/annex citations only, no source text reproduced.

- **Controls:** 118 (60 yaml-rule, 58 manual-evidence) in `controls/controls.yaml` (CE runtime format: top-level `controls:` list, `schema_version` per control, evaluator op `eq`); `manifest.yaml` Sampati v1.
- **Before/after this audit:** 52 -> 118 controls (+66).
- **Framework/version:** Regulation (EU) 2016/679
- **Denominator:** 118/118 Sampati obligation units identified in the 27 Dec 2026 article-by-article audit are controlled. The denominator is an obligation-unit count (one control per distinct duty, actor or annex item where duties differ), **not** a statutory article count and not a completeness guarantee: pre-existing grouped controls remain grouped where stated in Gaps, and non-operator provisions below are excluded by design.
- **Applicability:** every control description starts `Applicability: <actor/condition>.` Non-applicable controls must be marked not-applicable with reasons; applicability is prose, not machine-readable scoping data, so a pass is not legal compliance.
- **Law vs Sampati default:** duties, deadlines and thresholds in descriptions are paraphrased law/requirements text. Severity, owner hint, evidence age, review interval and yaml field names are Sampati defaults, not law, and are labelled as such in every description. Evidence field names are proposed Sampati payload fields; platform plugins/manual upload flows must emit them before automated checks can pass.
- **Evidence and remediation:** each control names its evidence type in `requires`, manual controls specify upload guidance, and remediation names owner, duty, evidence, non-applicability recording, cross-references and official-text verification.

## Article / annex coverage
Articles 2-49 decomposed by paragraph/point where duties differ (principles, bases, consent, special categories, rights incl. 12(7)-(8), controller/processor incl. 28(2)-(10), security, breach, DPIA, DPO, codes/certification, transfers incl. onward and 49 derogation), Articles 77-91 remedies/representation and specific situations, Article 95 ePrivacy interface. No annexes in GDPR.

## Excluded non-operator provisions
Article 1 subject-matter; Articles 50-76 international cooperation, supervisory authorities, cooperation/consistency and Board (authority duties, not operator controls); Articles 92-94, 96-99 delegated acts and final provisions.

## Gaps
- Member State derogations and child-consent ages, adequacy decisions list, SCC module selection, sector laws and ePrivacy national rules are not enumerated per country; verify EUR-Lex consolidated text and post-2026 procedural or omnibus changes before sale.
- Citations are clause references for reviewer tracing. A qualified lawyer/assessor for the jurisdiction and sector must review before sale or customer reliance.
- Evidence types needed: breach_register, compliance_register, consent_record, data_inventory, dpia_register, dsar_register, privacy_notice, retention_schedule, security_config, transfer_register, vendor_register.

## Sources (official, paraphrased)
- EUR-Lex official text: https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=CELEX:32016R0679

## Independent review pass (27 Dec 2026)
Second pass per pack checked: duplicate IDs/titles, every description has actor applicability and law-vs-default label, every remediation has evidence and cross-ref, citations are article/paragraph or annex-item level, evidence types exist in manifest, yaml fields unique, and questionable citations re-verified against official-text structure (fixes applied where found, e.g. correct article numbers, exact reporting deadlines and password-quality options). Schema validation: see repository `tools/validate.py` run for this batch.

<!-- REVIEW-LESSONS:START -->
## Review-lessons update (27 Dec 2026)
- **Framework version (pack base):** 2016/679. No newer edition verified at 27 Dec 2026; re-verify against the official source before sale.
- **Counts (see ../COUNTING_RULES.md):** raw rows 118; unique dedup controls 118; enumerated 0; enumerated title-only 0; splits/sub-requirements 0; Sampati theme 0; obligation-level 118. Never quote raw rows as the framework denominator.
- **Legal status:** binding_now 118. Proposed/draft/not-yet-in-force duties are labelled per control (description + applicability.yaml) and are **not** counted as binding. Severity, owner, evidence-age and invented numeric thresholds are Sampati defaults unless a clause says regulatory.
- **Assurance:** yaml-boolean = attested, manual upload = evidence submitted pending review; neither is verified assurance (../ASSURANCE_LABELING.md). Evidence synonyms: ../EVIDENCE_REGISTRY.md.
- **Gaps:** see ../GAPS_AND_NEXT_STEPS.md (this pack) - licensed/restricted text, legal/CA/CS review, applicability enforcement and evidence-plugin field mapping remain.
<!-- REVIEW-LESSONS:END -->

## Severity and rule-depth counts

118 controls: 8 critical, 82 high, 25 medium, 3 low. Rule types: 58 manual-evidence, 55 YAML rules with two or more clauses, 5 single-clause YAML rules (measured count/percentage/retention checks). Severity is a Sampati triage default, not a framework value; the rating rationale, companion-clause fields (`coverage_percent`, `unapproved_exception_count`) and evaluator contract are documented in [docs/control-quality.md](../../../docs/control-quality.md).
