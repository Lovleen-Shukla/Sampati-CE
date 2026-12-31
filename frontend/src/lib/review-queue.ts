// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Auto-mapping review queue: plugin controls whose match against the common
// control catalogue was uncertain. A machine suggestion here never passes a
// requirement on its own — strong matches carry a draft `related` mapping,
// weak/ambiguous matches have no mapping at all — until an admin resolves
// the entry: approve a candidate, create it as a unique catalogue control,
// or reject the suggestion.
//
// Backend contract (CE):
//   GET  /v1/common-controls/review-queue?status=pending
//        -> { entries: [...], pending_count: n }
//   POST /v1/common-controls/review-queue/{id}/resolve   (admin only)
//        body { action: "approve" | "create_unique" | "reject",
//               common_control_id?: "..." }
//        -> the resolved entry
//
// Normalization is defensive like common-controls.ts: alternate spellings
// are accepted, missing fields stay visibly unknown, and scores are shown
// as the machine's similarity estimate — never as compliance confidence.

export type ReviewQueueStatus = "pending" | "approved" | "rejected" | "created_unique";
export type ReviewQueueReason = "strong_match" | "weak_match" | "ambiguous_match";
export type ReviewResolveAction = "approve" | "create_unique" | "reject";

export interface ReviewCandidate {
  commonControlId: string;
  title: string;
  /** Token-similarity score 0-1 from auto-mapping. Not a pass signal. */
  score: number;
}

export interface ReviewQueueEntry {
  id: string;
  pluginId: string;
  pack: string | null;
  framework: string;
  frameworkVersion: string | null;
  controlId: string;
  title: string;
  description: string | null;
  category: string | null;
  keywords: string[];
  evidenceTypes: string[];
  declaredCommonControlId: string | null;
  candidates: ReviewCandidate[];
  bestScore: number;
  reason: ReviewQueueReason | string;
  status: ReviewQueueStatus | string;
  resolvedCommonControlId: string | null;
  resolvedBy: string | null;
  resolvedAt: string | null;
  createdAt: string | null;
}

export interface ReviewQueueList {
  entries: ReviewQueueEntry[];
  pendingCount: number;
}

type RecordLike = Record<string, unknown>;

function isRecord(value: unknown): value is RecordLike {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function firstString(record: RecordLike, keys: string[]): string | null {
  for (const key of keys) {
    const value = record[key];
    if (typeof value === "string" && value.trim()) return value.trim();
    if (typeof value === "number" && Number.isFinite(value)) return String(value);
  }
  return null;
}

function firstNumber(record: RecordLike, keys: string[]): number | null {
  for (const key of keys) {
    const value = record[key];
    if (typeof value === "number" && Number.isFinite(value)) return value;
    if (typeof value === "string" && value.trim() && Number.isFinite(Number(value))) {
      return Number(value);
    }
  }
  return null;
}

function stringList(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((v): v is string => typeof v === "string" && v.trim().length > 0);
}

function clampScore(value: number | null): number {
  if (value === null) return 0;
  return Math.min(1, Math.max(0, value));
}

export function normalizeReviewCandidate(value: unknown): ReviewCandidate | null {
  if (!isRecord(value)) return null;
  const commonControlId = firstString(value, ["common_control_id", "id", "control_id"]);
  if (!commonControlId) return null;
  return {
    commonControlId,
    title: firstString(value, ["title", "name"]) ?? commonControlId,
    score: clampScore(firstNumber(value, ["score", "similarity", "confidence"])),
  };
}

export function normalizeReviewQueueEntry(value: unknown): ReviewQueueEntry | null {
  if (!isRecord(value)) return null;
  const id = firstString(value, ["id", "entry_id"]);
  const controlId = firstString(value, ["control_id", "source_control_id"]);
  if (!id || !controlId) return null;
  const candidates = (Array.isArray(value.candidates) ? value.candidates : [])
    .map(normalizeReviewCandidate)
    .filter((c): c is ReviewCandidate => c !== null)
    .sort((a, b) => b.score - a.score);
  return {
    id,
    pluginId: firstString(value, ["plugin_id", "plugin"]) ?? "unknown plugin",
    pack: firstString(value, ["pack"]),
    framework: firstString(value, ["framework"]) ?? "unknown",
    frameworkVersion: firstString(value, ["framework_version", "version"]),
    controlId,
    title: firstString(value, ["title", "name"]) ?? controlId,
    description: firstString(value, ["description", "summary"]),
    category: firstString(value, ["category", "group"]),
    keywords: stringList(value.keywords),
    evidenceTypes: stringList(value.evidence_types),
    declaredCommonControlId: firstString(value, ["declared_common_control_id"]),
    candidates,
    bestScore: clampScore(
      firstNumber(value, ["best_score", "score"]) ?? candidates[0]?.score ?? null
    ),
    reason: firstString(value, ["reason"]) ?? "weak_match",
    status: firstString(value, ["status"]) ?? "pending",
    resolvedCommonControlId: firstString(value, ["resolved_common_control_id"]),
    resolvedBy: firstString(value, ["resolved_by"]),
    resolvedAt: firstString(value, ["resolved_at"]),
    createdAt: firstString(value, ["created_at"]),
  };
}

/** Accepts {entries, pending_count}, {items|results: [...]}, or a bare array. */
export function normalizeReviewQueueList(payload: unknown): ReviewQueueList {
  const list = Array.isArray(payload)
    ? payload
    : isRecord(payload)
      ? (payload.entries ?? payload.items ?? payload.results)
      : null;
  const entries = (Array.isArray(list) ? list : [])
    .map(normalizeReviewQueueEntry)
    .filter((e): e is ReviewQueueEntry => e !== null);
  const pendingCount = isRecord(payload)
    ? (firstNumber(payload, ["pending_count", "pending"]) ??
      entries.filter((e) => e.status === "pending").length)
    : entries.filter((e) => e.status === "pending").length;
  return { entries, pendingCount };
}

/** Plain-language reason the machine queued this instead of mapping it. */
export function reviewReasonLabel(reason: string): string {
  switch (reason) {
    case "strong_match":
      return "Strong match — draft only, needs your confirmation";
    case "ambiguous_match":
      return "Ambiguous — two catalogue controls look equally close";
    case "weak_match":
      return "Weak match — no catalogue control is clearly the same";
    default:
      return reason.replace(/[_-]+/g, " ");
  }
}

/** Similarity as a whole percent. Labelled similarity, never confidence. */
export function similarityLabel(score: number): string {
  return `${Math.round(clampScore(score) * 100)}% similar`;
}

export function reviewStatusLabel(status: string): string {
  switch (status) {
    case "pending":
      return "Pending review";
    case "approved":
      return "Approved";
    case "rejected":
      return "Rejected";
    case "created_unique":
      return "Added as new control";
    default:
      return status.replace(/[_-]+/g, " ");
  }
}
