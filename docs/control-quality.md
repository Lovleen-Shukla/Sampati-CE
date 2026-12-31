# Bundled control quality: severity, rule depth and evaluator contract

The eight bundled packs ship 986 controls. A control count only means
something if each control checks something meaningful at a believable
severity, so this page publishes what the packs actually contain and
the rules behind the ratings. Severity, owner hints, evidence ages and
numeric thresholds in the packs are Sampati defaults for triage, not
values set by any framework or law, unless a control says otherwise.
Control text is paraphrased in Sampati's own words with clause
citations for tracing; no licensed framework text is reproduced, and
no pack is presented as expert-reviewed or certified.

## Per-pack counts by severity and rule type

| Pack | Controls | Critical | High | Medium | Low | Manual | YAML 1 clause | YAML 2+ clauses |
|---|---|---|---|---|---|---|---|---|
| cert-in | 51 | 4 | 31 | 15 | 1 | 29 | 5 | 17 |
| cis-v8 | 153 | 6 | 43 | 74 | 30 | 37 | 5 | 111 |
| dpdp | 78 | 11 | 46 | 11 | 10 | 38 | 3 | 37 |
| essential-eight | 304 | 17 | 75 | 123 | 89 | 0 | 0 | 304 |
| gdpr | 118 | 8 | 82 | 25 | 3 | 58 | 5 | 55 |
| iso27001 | 137 | 2 | 37 | 77 | 21 | 69 | 0 | 68 |
| it-act-spdi | 39 | 3 | 23 | 11 | 2 | 18 | 3 | 18 |
| nist-csf | 106 | 5 | 34 | 58 | 9 | 64 | 1 | 41 |
| **Total** | **986** | **56** | **371** | **394** | **165** | **313** | **22** | **651** |

Before this rebalance the totals were 235 critical, 483 high, 266
medium and 2 low, and 612 of the 673 YAML rules were a single clause.
Now 56 controls (6%) are critical, 165 (17%) are low, and the 22
remaining single-clause YAML rules are measured checks (an overdue
count, a coverage percentage, a retention period), not booleans.
Manual controls (313) pass only on an attested, unexpired upload of an
accepted type; they are evidence submitted for review, not verified
assurance.

## What severity means

Severity is the triage priority of a **failing** control:

- **Critical** — failure directly enables a breach or unlawful
  processing, misses a statutory reporting deadline, or destroys
  recovery (for example breach notification, lawful basis, MFA for
  administrative access, tested backups).
- **High** — a baseline safeguard or core legal duty whose absence
  materially raises risk.
- **Medium** — a supporting, governance or process control whose
  absence raises risk indirectly.
- **Low** — an advanced-maturity row, a documentation artefact, or a
  conditional/niche duty whose absence alone is low immediate risk.

## Rationale per framework

- **Essential Eight (304).** Severity previously encoded the maturity
  level itself (ML1/ML2 high, ML3 critical), which inverts triage:
  missing an ML3 hardening row is not more urgent than missing the ML1
  baseline. Rows are now rated by baseline expectation — ML1 high,
  ML2 medium, ML3 low — with direct-harm rows (MFA, privileged access,
  backup restoration) raised one level. An organisation targeting ML1
  should see its ML1 failures first.
- **CIS Controls v8 (153).** Each safeguard's citation carries its
  Implementation Group, so safeguards rate by baseline expectation
  like Essential Eight: IG1 essential cyber hygiene high, IG2
  additional medium, IG3 advanced low, with direct-harm safeguards
  (MFA, encryption, privileged access) raised one level and
  documentation artefacts lowered one.
- **ISO/IEC 27001 (137), NIST CSF (106).** Voluntary safeguard
  catalogues. Direct technical safeguards keep high, critical is
  reserved for the small set whose absence directly enables
  compromise or blocks recovery, and documentation-shaped safeguards
  (policies, registers, plans, reviews) rate a level lower than the
  safeguard they describe.
- **GDPR (118), DPDP (78), CERT-In (51), IT Act SPDI (39).** Statutory
  or regulatory duties stay high by default; these packs are
  legitimately high-heavy and no quota is forced on them. Critical is
  kept for breach reporting deadlines, lawful basis/consent, security
  of processing and children's-data duties. Supporting duties
  (records, scope, accountability artefacts, notices) rate medium or
  low so the core duties stand out in severity filtering.

## Rule depth: the companion clause

A YAML rule that was a single boolean (`something_enabled == true`)
now carries a second clause, so attestation alone cannot pass it:

- Technical safeguards also require `coverage_percent >= 100`: the
  safeguard covers the whole in-scope population (assets, accounts or
  records the evidence record represents), not only somewhere. The
  threshold is a Sampati default, labelled as such in the clause.
- Governance/process controls also require
  `unapproved_exception_count == 0`: nothing in scope sits outside the
  control without an approved exception.

Collectors and register exports must emit the companion field for the
evidence types they produce. Until they do, the control evaluates to
`unknown` with the missing field named — never a pass. Existing
evidence that passed on the boolean alone will move to `unknown`
until the companion field is supplied; that is deliberate, because
the boolean alone overstated what was proved.

## Evaluator contract: no field is silently ignored

Every field of a rule definition is either honoured by the selected
engine or rejected as a definition error (the control evaluates to
`unknown` with the reason, and pack loading rejects it):

- **`quantifier`** must be `all` or `any`. For YAML rules it quantifies
  over resources: `all` keeps one result per resource; `any` collapses
  to a single result that passes when any resource satisfies the rule
  (for example, at least one tested backup vault). A manual control is
  one attested upload, so `any` is rejected there. A subprocess plugin
  receives the whole rule in its check context and must honour the
  quantifier itself.
- **`check_function` and `params`** belong to the subprocess engine,
  which receives them in its check context. Setting them on a YAML or
  manual rule is rejected; a subprocess rule without a
  `check_function` is rejected.
- **Clauses** (`all_of`/`any_of`/`none_of`) on a manual rule are
  rejected instead of ignored. On a subprocess rule they are part of
  the spec handed to the plugin.
- **`schema_version`** other than `1.0.0` is rejected instead of being
  read as v1.
- **Manual-evidence specs** are enforced, not just shown as guidance:
  the upload must be of an `accepted_types` format, and
  `review_interval_days` caps how long one attestation can pass the
  control even when the uploader set a later expiry. `guidance` remains
  display text for the uploader.
- **Multi-evidence controls** (`requires` with more than one evidence
  type) check every clause against every required type: a clause holds
  only when it holds on every contributing row that carries the field,
  a field carried by no row is unevaluated, and a resource missing one
  of the required types is `unknown`, not a pass on the types it has.

Descriptive fields (title, description, category, citations,
remediation, owner hint) are shown to users and in exports; they do
not change evaluation and are not presented as checks.

## Honest limits

- The companion fields make boolean rules harder to pass on
  attestation alone, but the underlying boolean fields are still
  proposed evidence-payload fields until collectors emit them from
  real configuration, scan or log data.
- Severity is a triage judgement by the pack authors. It is not a
  framework value, not a risk assessment for any specific
  organisation, and not expert-reviewed; qualified legal/audit review
  is still required before customer reliance.
- Manual evidence remains attested upload, not independently verified
  assurance, whatever its severity.
