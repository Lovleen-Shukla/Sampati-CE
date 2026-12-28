// Run with: npm run test:unit
import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  EMPTY_ANSWERS,
  assessPack,
  countByVerdict,
  humanize,
  isComplete,
  isPersonalDataType,
  parseSavedAnswers,
  rankPacks,
  regionLabel,
  regionOptions,
  type Answers,
} from "../../src/lib/applicability.ts";
import type { PackApplicability, PackScope } from "../../src/lib/openapi.types.ts";

function scope(partial: Partial<PackScope>): PackScope {
  return {
    basis: "law",
    jurisdictions: [],
    entity_types: [],
    sectors: ["any"],
    roles: [],
    data_types: [],
    size_threshold: "none_stated",
    triggers: [],
    exclusions: [],
    ...partial,
  };
}

function pack(framework: string, s: PackScope | null): PackApplicability {
  return {
    plugin_id: `unit.${framework.toLowerCase()}`,
    name: `${framework} Pack`,
    framework,
    framework_version: "1",
    control_count: 10,
    review_status: "draft_needs_legal_review",
    scope: s,
  };
}

// Made-up frameworks and a made-up region on purpose: the logic must only use pack data.
const privacyLaw = pack(
  "Privacy",
  scope({
    basis: "law",
    jurisdictions: ["IN"],
    entity_types: ["data_handler"],
    data_types: ["digital_personal_data", "childrens_data"],
    triggers: ["processing_personal_data"],
    exclusions: ["household_use"],
    size_threshold: "classification_or_tier_required",
  })
);
const incidentRule = pack(
  "Incident",
  scope({
    basis: "regulation",
    jurisdictions: ["IN"],
    entity_types: ["service_provider", "data_centre"],
    data_types: ["system_logs"],
  })
);
const foreignLaw = pack(
  "Foreign",
  scope({ basis: "regulation", jurisdictions: ["EU", "EEA"], data_types: ["personal_data"] })
);
const standard = pack(
  "Standard",
  scope({ basis: "voluntary_standard", jurisdictions: ["global"], entity_types: ["any_organisation"], data_types: ["any"] })
);
const bare = pack("Bare", null);
const all = [standard, bare, foreignLaw, incidentRule, privacyLaw];

const answers = (a: Partial<Answers>): Answers => ({
  regions: ["IN"],
  personalData: "yes",
  wantsStandard: "no",
  ...a,
});

const codes = (framework: string, a: Answers) =>
  assessPack(all.find((p) => p.framework === framework)!, a).reasons.map((r) => r.code);

describe("labels", () => {
  it("humanizes pack tokens", () => {
    assert.equal(humanize("digital_personal_data"), "Digital personal data");
    assert.equal(humanize("  any-organisation "), "Any organisation");
  });

  it("names regions and falls back to the code", () => {
    assert.equal(regionLabel("IN"), "India");
    assert.equal(regionLabel("eea"), "European Economic Area");
    assert.equal(regionLabel("Mars"), "Mars");
  });

  it("offers each pack region once and never 'global'", () => {
    assert.deepEqual(regionOptions(all).map((o) => o.code).sort(), ["EEA", "EU", "IN"]);
    assert.deepEqual(regionOptions([standard, bare]), []);
  });
});

describe("assessPack", () => {
  it("recommends a law when region and personal data both match", () => {
    const result = assessPack(privacyLaw, answers({}));
    assert.equal(result.verdict, "recommended");
    assert.deepEqual(result.reasons.map((r) => r.code), ["basisMandatory", "geoMatch", "personalYes"]);
    assert.deepEqual(result.reasons[0].values, ["Law"]);
    assert.deepEqual(result.reasons[1].values, ["India"]);
    assert.deepEqual(result.notes.map((n) => n.code), ["triggers", "exclusions", "sizeThreshold"]);
  });

  it("says unlikely when no personal data is handled, and check when unsure", () => {
    assert.equal(assessPack(privacyLaw, answers({ personalData: "no" })).verdict, "unlikely");
    assert.deepEqual(codes("Privacy", answers({ personalData: "no" })), ["basisMandatory", "geoMatch", "personalNo"]);
    assert.equal(assessPack(privacyLaw, answers({ personalData: "unsure" })).verdict, "check");
  });

  it("says unlikely outside the pack's regions and lists them", () => {
    const result = assessPack(foreignLaw, answers({}));
    assert.equal(result.verdict, "unlikely");
    assert.deepEqual(result.reasons.map((r) => r.code), ["basisMandatory", "geoNoMatch"]);
    assert.deepEqual(result.reasons[1].values, ["European Union", "European Economic Area"]);
    assert.equal(assessPack(foreignLaw, answers({ regions: ["eu"] })).verdict, "recommended");
  });

  it("never recommends an entity-dependent rule outright, even in region", () => {
    const result = assessPack(incidentRule, answers({ personalData: "no" }));
    assert.equal(result.verdict, "check");
    assert.deepEqual(result.reasons[2], {
      code: "entityDependent",
      values: ["Service provider", "Data centre"],
    });
  });

  it("treats a voluntary standard as optional unless one is wanted", () => {
    assert.equal(assessPack(standard, answers({})).verdict, "optional");
    assert.deepEqual(codes("Standard", answers({})), ["basisVoluntary", "geoGlobal", "wantsNo"]);
    assert.equal(assessPack(standard, answers({ wantsStandard: "unsure" })).verdict, "optional");
    assert.equal(assessPack(standard, answers({ wantsStandard: "yes" })).verdict, "recommended");
    // Personal data and region answers do not make a voluntary standard mandatory.
    assert.equal(assessPack(standard, answers({ regions: [], personalData: "yes" })).verdict, "optional");
  });

  it("reports packs without scope data as unknown instead of guessing", () => {
    const result = assessPack(bare, answers({ wantsStandard: "yes" }));
    assert.equal(result.verdict, "unknown");
    assert.deepEqual(result.reasons, [{ code: "noScope", values: [] }]);
  });

  it("handles 'none of these regions'", () => {
    assert.equal(assessPack(privacyLaw, answers({ regions: [] })).verdict, "unlikely");
  });
});

describe("partial scope data", () => {
  const eager = answers({ wantsStandard: "yes" });

  it("does not treat a missing region list as global", () => {
    const law = pack("NoRegion", scope({ basis: "law", jurisdictions: [], data_types: ["personal_data"] }));
    const result = assessPack(law, eager);
    assert.equal(result.verdict, "check");
    assert.deepEqual(result.reasons.map((r) => r.code), ["basisMandatory", "geoMissing"]);
    assert.equal(assessPack(law, answers({ personalData: "no" })).verdict, "check");

    const std = pack("NoRegionStd", scope({ basis: "voluntary_standard", jurisdictions: ["", "  "] }));
    assert.equal(assessPack(std, eager).verdict, "check");
    assert.deepEqual(assessPack(std, eager).reasons.map((r) => r.code), ["basisVoluntary", "geoMissing"]);
  });

  it("does not treat a missing basis as mandatory", () => {
    const inRegion = pack("NoBasis", scope({ basis: "", jurisdictions: ["IN"], data_types: ["personal_data"] }));
    const result = assessPack(inRegion, eager);
    assert.equal(result.verdict, "check");
    assert.deepEqual(result.reasons.map((r) => r.code), ["basisMissing", "geoMatch"]);

    const global = pack("NoBasisGlobal", scope({ basis: "  ", jurisdictions: ["global"] }));
    assert.equal(assessPack(global, eager).verdict, "check");

    // Regions it does declare can still rule it out.
    const elsewhere = pack("NoBasisElsewhere", scope({ basis: "", jurisdictions: ["EU"] }));
    assert.equal(assessPack(elsewhere, eager).verdict, "unlikely");
    assert.deepEqual(assessPack(elsewhere, eager).reasons.map((r) => r.code), ["basisMissing", "geoNoMatch"]);
  });

  it("reports a sidecar with neither basis nor regions as no scope data", () => {
    const empty = pack("Empty", scope({ basis: "", jurisdictions: [], data_types: ["personal_data"], triggers: ["x"] }));
    const result = assessPack(empty, eager);
    assert.equal(result.verdict, "unknown");
    assert.deepEqual(result.reasons, [{ code: "scopeIncomplete", values: [] }]);
    assert.deepEqual(result.notes.map((n) => n.code), ["triggers"]);
  });

  it("never recommends a pack with partial scope data, whatever the answers", () => {
    const partial = [
      scope({ basis: "", jurisdictions: [] }),
      scope({ basis: "law", jurisdictions: [], data_types: ["personal_data"] }),
      scope({ basis: "", jurisdictions: ["IN"], data_types: ["personal_data"] }),
      scope({ basis: "voluntary_standard", jurisdictions: [] }),
    ];
    for (const s of partial) {
      for (const personalData of ["yes", "no", "unsure"] as const) {
        for (const wantsStandard of ["yes", "no", "unsure"] as const) {
          const verdict = assessPack(pack("Partial", s), answers({ personalData, wantsStandard })).verdict;
          assert.ok(verdict === "check" || verdict === "unknown", `${JSON.stringify(s)} gave ${verdict}`);
        }
      }
    }
  });
});

describe("personal data detection", () => {
  it("matches 'personal' as a word and respects a negation in front of it", () => {
    for (const yes of ["personal_data", "digital_personal_data", "Sensitive-Personal-Data", "personal information"]) {
      assert.equal(isPersonalDataType(yes), true, yes);
    }
    for (const no of ["non_personal_data", "non-personal data", "nonpersonal_data", "not_personal_data", "personalisation_settings", "impersonal_records", "system_logs", ""]) {
      assert.equal(isPersonalDataType(no), false, no);
    }
  });

  it("does not read a non-personal-data rule as a personal-data law", () => {
    const rule = pack(
      "Telemetry",
      scope({ basis: "regulation", jurisdictions: ["IN"], entity_types: ["operator"], data_types: ["non_personal_data"] })
    );
    const result = assessPack(rule, answers({ personalData: "yes" }));
    assert.equal(result.verdict, "check");
    assert.equal(result.reasons[2].code, "entityDependent");
    assert.equal(assessPack(rule, answers({ personalData: "no" })).verdict, "check");
  });
});

describe("rankPacks", () => {
  it("orders by verdict then framework and counts each tier", () => {
    const ranked = rankPacks(all, answers({ wantsStandard: "yes" }));
    assert.deepEqual(
      ranked.map((a) => [a.pack.framework, a.verdict]),
      [
        ["Privacy", "recommended"],
        ["Standard", "recommended"],
        ["Incident", "check"],
        ["Foreign", "unlikely"],
        ["Bare", "unknown"],
      ]
    );
    assert.deepEqual(countByVerdict(ranked), { recommended: 2, check: 1, optional: 0, unlikely: 1, unknown: 1 });
  });
});

describe("answers", () => {
  it("is complete only when all three questions are answered", () => {
    assert.equal(isComplete(EMPTY_ANSWERS), false);
    assert.equal(isComplete({ regions: [], personalData: "no", wantsStandard: null }), false);
    assert.equal(isComplete({ regions: [], personalData: "no", wantsStandard: "unsure" }), true);
  });

  it("restores saved answers and ignores junk", () => {
    assert.deepEqual(parseSavedAnswers('{"regions":["IN",3],"personalData":"yes","wantsStandard":"maybe"}'), {
      regions: ["IN"],
      personalData: "yes",
      wantsStandard: null,
    });
    assert.deepEqual(parseSavedAnswers("not json"), EMPTY_ANSWERS);
    assert.deepEqual(parseSavedAnswers(null), EMPTY_ANSWERS);
  });
});
