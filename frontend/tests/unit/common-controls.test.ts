// Run with: npm run test:unit
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  commonControlPosture,
  groupCommonControlsByCategory,
  groupMappedRowsByFramework,
  mappedCommonControlsByRow,
  normalizeCommonControlDetail,
  normalizeCommonControlList,
  overviewCommonControlPosture,
  reviewStatusLabel,
  rowMappingKey,
} from "../../src/lib/common-controls.ts";

describe("common control list normalization", () => {
  it("accepts the contract shape in an envelope", () => {
    const controls = normalizeCommonControlList({
      common_controls: [
        {
          id: "IAM-07",
          title: "MFA for privileged / remote access",
          category: "identity-access",
          status: "pass",
          covers_count: 14,
          frameworks_count: 6,
          evidence_freshness: "fresh",
          owner: "admin",
          review_status: "final",
        },
      ],
    });
    assert.equal(controls.length, 1);
    assert.equal(controls[0].coversCount, 14);
    assert.equal(controls[0].frameworksCount, 6);
    assert.equal(controls[0].evidenceFreshness, "fresh");
    assert.equal(controls[0].reviewStatus, "final");
    assert.equal(reviewStatusLabel(controls[0].reviewStatus), "Final mapping");
    // Legacy pending-review labels from an older server normalise to final.
    assert.equal(reviewStatusLabel("draft"), "Final mapping");
  });

  it("accepts a bare array and alternate spellings, unknowns stay unknown", () => {
    const controls = normalizeCommonControlList([
      { common_control_id: "LOG-01", name: "Centralised logging", evaluation_status: "not_evaluated" },
      { title: "no id, dropped" },
      "junk",
    ]);
    assert.equal(controls.length, 1);
    assert.equal(controls[0].status, "unknown");
    assert.equal(controls[0].coversCount, null);
    assert.equal(controls[0].owner, null);
    assert.equal(controls[0].reviewStatus, null);
    assert.equal(reviewStatusLabel(controls[0].reviewStatus), "Review status not stated");
  });

  it("returns empty for absent or malformed payloads", () => {
    assert.deepEqual(normalizeCommonControlList(null), []);
    assert.deepEqual(normalizeCommonControlList({}), []);
    assert.deepEqual(normalizeCommonControlList({ common_controls: "nope" }), []);
  });

  it("reads freshness objects and owner objects", () => {
    const [control] = normalizeCommonControlList([
      {
        id: "DAT-01",
        title: "Encryption at rest",
        category: "data-protection",
        status: "partial",
        evidence_freshness: { status: "stale", age_hours: 240 },
        owner: { full_name: "Asha Rao" },
      },
    ]);
    assert.equal(control.evidenceFreshness, "stale · 10d old");
    assert.equal(control.owner, "Asha Rao");
  });
});

describe("common control detail normalization", () => {
  it("groups mapped rows by framework and keeps delta/confidence/review", () => {
    const detail = normalizeCommonControlDetail(
      {
        id: "IR-01",
        title: "Incident response plan",
        category: "incident-response",
        status: "fail",
        evidence_types: ["incident_plan"],
        mappings: [
          {
            framework: "cert-in",
            control_id: "CERTIN-01",
            title: "Report incidents",
            mapping_type: "superset",
            confidence: "high",
            review_status: "final",
            delta: { description: "Report within 6 hours" },
          },
          {
            framework: "iso27001",
            framework_version: "2022",
            control_id: "ISO27001-A.5.24",
            mapping_type: "equivalent",
            confidence: "medium",
            review_status: "final",
          },
        ],
      },
      "IR-01"
    );
    assert.ok(detail);
    assert.equal(detail.coversCount, 2);
    assert.equal(detail.frameworksCount, 2);
    assert.equal(detail.mappedRows[0].reviewStatus, "final");
    const groups = groupMappedRowsByFramework(detail.mappedRows);
    assert.deepEqual(
      groups.map((g) => g.framework),
      ["cert-in", "iso27001"]
    );
    assert.equal(groups[0].rows[0].delta, "Report within 6 hours");
    assert.equal(groups[1].rows[0].reviewStatus, "final");
  });

  it("accepts grouped-by-framework mappings", () => {
    const detail = normalizeCommonControlDetail(
      {
        id: "IAM-07",
        title: "MFA",
        mapped_controls: {
          dpdp: [{ control_id: "DPDP-01" }],
          "iso27001": [{ control_id: "ISO27001-A.5.17", title: "Authentication information" }],
        },
      },
      "IAM-07"
    );
    assert.ok(detail);
    assert.equal(detail.mappedRows.length, 2);
    assert.equal(detail.frameworksCount, 2);
  });
});

describe("grouping and posture", () => {
  const controls = normalizeCommonControlList([
    { id: "IAM-07", title: "MFA", category: "identity-access", status: "pass" },
    { id: "IAM-01", title: "Unique accounts", category: "identity-access", status: "fail" },
    { id: "LOG-01", title: "Logging", category: "logging-monitoring", status: "pass" },
    { id: "ZZZ-01", title: "Other", status: "unknown" },
  ]);

  it("groups by category with uncategorised last, controls sorted by id", () => {
    const groups = groupCommonControlsByCategory(controls);
    assert.deepEqual(
      groups.map((g) => g.category),
      ["identity-access", "logging-monitoring", "uncategorised"]
    );
    assert.deepEqual(
      groups[0].controls.map((c) => c.id),
      ["IAM-01", "IAM-07"]
    );
  });

  it("posture counts common controls once, separate from framework rows", () => {
    const posture = commonControlPosture(controls);
    assert.equal(posture.total, 4);
    assert.equal(posture.pass, 2);
    assert.equal(posture.score, 50);
    assert.equal(commonControlPosture([]).score, 0);
  });

  it("reads embedded overview posture and ignores its absence", () => {
    const posture = overviewCommonControlPosture({
      overall_posture_score: 40,
      common_control_posture: { posture_score: 62.5, total: 8, pass_count: 5, fail_count: 3 },
    });
    assert.ok(posture);
    assert.equal(posture.score, 62.5);
    assert.equal(posture.total, 8);
    assert.equal(overviewCommonControlPosture({ overall_posture_score: 40 }), null);
    assert.equal(overviewCommonControlPosture(null), null);
  });
});

describe("row mapping index for the controls page", () => {
  it("is empty when the list payload carries no row-level mapping", () => {
    const index = mappedCommonControlsByRow([
      { id: "IAM-07", title: "MFA", covers_count: 14, frameworks_count: 6 },
    ]);
    assert.equal(index.size, 0);
  });

  it("indexes covered framework rows to their common controls", () => {
    const index = mappedCommonControlsByRow({
      common_controls: [
        {
          id: "IAM-07",
          title: "MFA",
          mappings: [
            { framework: "iso27001", control_id: "ISO27001-A.5.17" },
            { framework: "dpdp", control_id: "DPDP-01" },
          ],
        },
        { id: "IAM-05", title: "Password policy", mapped_control_ids: ["iso27001:ISO27001-A.5.17"] },
      ],
    });
    assert.deepEqual(
      index.get(rowMappingKey("iso27001", "ISO27001-A.5.17"))?.map((c) => c.id),
      ["IAM-07", "IAM-05"]
    );
    assert.equal(index.get(rowMappingKey("dpdp", "DPDP-02")), undefined);
  });
});
