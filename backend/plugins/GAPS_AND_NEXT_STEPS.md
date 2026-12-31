# Bundled pack gaps and next steps

No bundled pack is complete or certified, and none should be marketed as
such. This document collects the gaps every pack shares and the
pack-specific limits each pack README records, so the honest state of
the packs is visible in one place. Each pack README remains the detailed
source for its own denominator, sources and review notes.

## Gaps shared by all eight packs

- **Licensed / restricted text** — pack text is paraphrased with clause
  pinpoints only. Where a framework is licensed (for example
  ISO/IEC 27001) or a text is participant/restricted, the official text
  was not reproduced and remains authoritative.
- **Applicability enforcement** — conditional duties state their
  applicability in the description and `applicability.yaml`; until the
  schema supports machine-readable `applies_when` everywhere, conditional
  controls rely on manual evidence including non-applicability
  declarations and must not be evaluated as universal.
- **Evidence-plugin field mapping** — evidence field names in yaml rules
  are proposed Sampati payload fields. Platform plugins and manual
  upload flows must be built or mapped to produce them before automated
  checks can pass. See `EVIDENCE_REGISTRY.md` and
  `ASSURANCE_LABELING.md`.
- **Threshold labelling** — numeric thresholds are regulatory only where
  the description/citation says so; Sampati defaults are labelled as
  such and must stay labelled.

## Pack-specific limits

- `cert-in` — obligation-level. Incident-type sub-examples in the
  FAQs are illustrative and not separately enumerated; sector reporting
  (RBI/SEBI/IRDAI) is cross-referenced, not duplicated. Advisories and
  guidelines are guidance, not Directions, and are labelled that way.
- `cis-v8` — enumerated safeguards; uncertain numbering is flagged in
  the pack rather than invented. Binding only if adopted.
- `dpdp` — obligation-level. Most duties are not yet in force
  (7 binding now, 71 not yet in force at the last review); SDF
  notification, Rule 15 conditions and schedules still need lawyer
  pinpointing.
- `essential-eight` — requirement-instance enumeration. ISM/IRAP
  controls beyond the Essential Eight,
  OT/enterprise-mobility adaptation, assessor methodology and any
  successor framework are not covered. ASD does not certify
  implementations; do not market this pack as ASD-certified.
- `gdpr` — obligation-level. Each control names its evidence type and
  remediation; official-text verification remains part of review.
- `iso27001` — enumerated Annex A and clause items plus splits; the
  licensed standard text governs. Binding only if adopted.
- `it-act-spdi` — obligation-level with a sunset: do not sell as
  standalone current law after the s.43A omission. Rule 8 approved
  codes beyond ISO 27001 are not enumerated.
- `nist-csf` — enumerated subcategories; uncertain numbering is flagged
  rather than invented. Binding only if adopted.

## Next steps, in order

1. Machine-readable applicability (`applies_when`) so conditional
   duties are enforced by the engine instead of by declaration alone.
2. Evidence-plugin field mapping so automated rules attest from real
   artefacts instead of proposed payload fields.
3. Re-verify framework versions against official sources on each pack
   update, and update counts under `COUNTING_RULES.md` in the same
   change.
