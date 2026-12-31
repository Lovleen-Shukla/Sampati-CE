// Run with: npm run test:unit
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  normalizeReviewQueueEntry,
  normalizeReviewQueueList,
  reviewReasonLabel,
  reviewStatusLabel,
  similarityLabel,
} from "../../src/lib/review-queue.ts";

const ENTRY = {
  id: "rq-1",
  plugin_id: "acme-hr-plugin",
  pack: "acme-hr",
  framework: "acme-hr",
  framework_version: "1.0",
  control_id: "HR-12",
  title: "Multi-factor authentication for admin access",
  description: "Admins must use a second factor.",
  category: "identity-access",
  keywords: ["mfa"],
  evidence_types: ["config_export"],
  declared_common_control_id: null,
  candidates: [
    { common_control_id: "IAM-08", title: "Password policy", score: 0.41 },
    { common_control_id: "IAM-07", title: "MFA for privileged access", score: 0.87 },
  ],
  best_score: 0.87,
  reason: "strong_match",
  status: "pending",
  resolved_common_control_id: null,
  resolved_by: null,
  resolved_at: null,
  created_at: "2026-12-31T00:00:00Z",
};

describe("review queue normalization", () => {
  it("accepts the backend contract shape and sorts candidates by score", () => {
    const list = normalizeReviewQueueList({ entries: [ENTRY], pending_count: 3 });
    assert.equal(list.pendingCount, 3);
    assert.equal(list.entries.length, 1);
    assert.equal(list.entries[0].candidates[0].commonControlId, "IAM-07");
    assert.equal(list.entries[0].bestScore, 0.87);
    assert.equal(list.entries[0].pluginId, "acme-hr-plugin");
  });

  it("derives pending count when the envelope omits it", () => {
    const list = normalizeReviewQueueList([
      ENTRY,
      { ...ENTRY, id: "rq-2", status: "approved" },
    ]);
    assert.equal(list.pendingCount, 1);
  });

  it("drops malformed entries and candidates, unknowns stay unknown", () => {
    assert.equal(normalizeReviewQueueEntry({ title: "no ids" }), null);
    assert.equal(normalizeReviewQueueEntry("junk"), null);
    const entry = normalizeReviewQueueEntry({
      id: "rq-3",
      control_id: "X-1",
      candidates: [{ title: "no id" }, { common_control_id: "LOG-01", score: 2 }],
    });
    assert.ok(entry);
    assert.equal(entry.candidates.length, 1);
    assert.equal(entry.candidates[0].score, 1); // clamped, never above 100%
    assert.equal(entry.description, null);
    assert.equal(entry.status, "pending");
  });

  it("returns empty for absent or malformed payloads", () => {
    assert.deepEqual(normalizeReviewQueueList(null), { entries: [], pendingCount: 0 });
    assert.deepEqual(normalizeReviewQueueList({ entries: "nope" }), {
      entries: [],
      pendingCount: 0,
    });
  });
});

describe("review queue labels", () => {
  it("explains each reason in plain language, draft honesty kept", () => {
    assert.match(reviewReasonLabel("strong_match"), /draft only/);
    assert.match(reviewReasonLabel("ambiguous_match"), /Ambiguous/);
    assert.match(reviewReasonLabel("weak_match"), /Weak match/);
  });

  it("calls the score similarity, never confidence", () => {
    assert.equal(similarityLabel(0.87), "87% similar");
    assert.equal(similarityLabel(0), "0% similar");
  });

  it("labels statuses plainly", () => {
    assert.equal(reviewStatusLabel("pending"), "Pending review");
    assert.equal(reviewStatusLabel("created_unique"), "Added as new control");
    assert.equal(reviewStatusLabel("rejected"), "Rejected");
  });
});
