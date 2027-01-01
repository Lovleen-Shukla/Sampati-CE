// Run with: npm run test:unit
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";

import { translateWith } from "../../src/i18n/locale.ts";
import {
  MAX_DECISION_REVIEW_DAYS,
  decisionReviewDateBounds,
  validateDecisionReviewDate,
} from "../../src/lib/findings-filters.ts";

const catalogue = JSON.parse(
  readFileSync(new URL("../../src/i18n/en.json", import.meta.url), "utf8")
);
const t = (key: string) => translateWith({ en: catalogue }, "en", key);

describe("decision review date validation (issue #216)", () => {
  const fixedNow = new Date("2027-01-15T12:00:00Z");

  it("computes strict future min (+1 day) and max (+366 days) UTC bounds", () => {
    const bounds = decisionReviewDateBounds(fixedNow);
    assert.equal(MAX_DECISION_REVIEW_DAYS, 366);
    assert.equal(bounds.min, "2027-01-16");
    assert.equal(bounds.max, "2028-01-16");
  });

  it("requires a future review date within 366 days for accepted_risk and false_positive", () => {
    for (const status of ["accepted_risk", "false_positive"]) {
      assert.equal(validateDecisionReviewDate(status, "", fixedNow), "required");
      assert.equal(validateDecisionReviewDate(status, "not-a-date", fixedNow), "required");
      assert.equal(validateDecisionReviewDate(status, "2027-01-15", fixedNow), "past");
      assert.equal(validateDecisionReviewDate(status, "2027-01-14", fixedNow), "past");
      assert.equal(validateDecisionReviewDate(status, "2028-01-17", fixedNow), "too_far");
      assert.equal(validateDecisionReviewDate(status, "2027-01-16", fixedNow), null);
      assert.equal(validateDecisionReviewDate(status, "2028-01-16", fixedNow), null);
    }
  });

  it("does not require a review date for open, in_progress, or remediated findings", () => {
    for (const status of ["open", "in_progress", "remediated"]) {
      assert.equal(validateDecisionReviewDate(status, "", fixedNow), null);
    }
  });
});

describe("export preview decision counts i18n", () => {
  it("formats accepted risk, false positive, and excluded control counts cleanly", () => {
    const rendered = t("exports.previewDecisions")
      .replace("{acceptedRisk}", "2")
      .replace("{falsePositive}", "1")
      .replace("{excluded}", "3");
    assert.equal(
      rendered,
      "2 accepted risk · 1 false positive · 3 excluded from posture denominator"
    );
  });

  it("resolves all FindingDrawer review-date translation keys", () => {
    for (const key of [
      "findings.decisionReviewDate",
      "findings.decisionReviewDateHint",
      "findings.decisionReviewDateRequired",
      "findings.decisionReviewDatePast",
      "findings.decisionReviewDateTooFar",
      "findings.reviewBy",
    ]) {
      assert.notEqual(t(key), "", key);
    }
  });
});
