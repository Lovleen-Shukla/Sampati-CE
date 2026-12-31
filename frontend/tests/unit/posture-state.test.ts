// Run with: npm run test:unit
import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  evaluatedCount,
  isUnevaluated,
  postureTone,
  primaryAction,
  setupProgress,
} from "../../src/lib/posture-state.ts";

const fresh = { pass: 0, fail: 0, partial: 0, unknown: 986 };

describe("unevaluated posture (#128)", () => {
  it("all-unknown is unevaluated and neutral, never danger", () => {
    assert.equal(evaluatedCount(fresh), 0);
    assert.equal(isUnevaluated(fresh), true);
    assert.equal(postureTone(0, fresh), "neutral");
  });

  it("real failures at a low score are danger", () => {
    const counts = { pass: 1, fail: 9, partial: 0, unknown: 10 };
    assert.equal(isUnevaluated(counts), false);
    assert.equal(postureTone(10, counts), "danger");
  });

  it("partial-only low score is danger, pass-only is not", () => {
    assert.equal(
      postureTone(0, { pass: 0, fail: 0, partial: 3, unknown: 5 }),
      "danger"
    );
    assert.equal(
      postureTone(20, { pass: 2, fail: 0, partial: 0, unknown: 8 }),
      "warning"
    );
  });

  it("healthy and warning thresholds still apply once evaluated", () => {
    assert.equal(
      postureTone(90, { pass: 9, fail: 1, partial: 0, unknown: 0 }),
      "healthy"
    );
    assert.equal(
      postureTone(60, { pass: 6, fail: 4, partial: 0, unknown: 0 }),
      "warning"
    );
  });
});

describe("setupProgress (#128)", () => {
  it("fresh install: step 2 of 4, connect not done", () => {
    const progress = setupProgress({
      focusChosen: false,
      hasCompliance: true,
      platformConnected: false,
    });
    assert.equal(progress.totalSteps, 4);
    assert.equal(progress.doneCount, 2);
    assert.equal(progress.currentStep, 2);
    assert.equal(progress.complete, false);
    assert.deepEqual(progress.steps, [true, false, true, false]);
  });

  it("installed-but-not-connected does not complete setup", () => {
    const progress = setupProgress({
      focusChosen: true,
      hasCompliance: true,
      platformConnected: false,
    });
    assert.equal(progress.currentStep, 4);
    assert.equal(progress.complete, false);
  });

  it("all steps done completes at the final step", () => {
    const progress = setupProgress({
      focusChosen: true,
      hasCompliance: true,
      platformConnected: true,
    });
    assert.equal(progress.doneCount, 4);
    assert.equal(progress.currentStep, 4);
    assert.equal(progress.complete, true);
  });
});

describe("primaryAction (#128)", () => {
  it("fresh install leads with connect, not evaluate", () => {
    assert.equal(
      primaryAction({ platformConnected: false, hasEvidence: false }),
      "connect"
    );
  });

  it("connected platform or existing evidence leads with evaluate", () => {
    assert.equal(
      primaryAction({ platformConnected: true, hasEvidence: false }),
      "evaluate"
    );
    assert.equal(
      primaryAction({ platformConnected: false, hasEvidence: true }),
      "evaluate"
    );
  });
});
