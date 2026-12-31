// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Common control layer: one real-world control, mapped to the framework
// requirements it covers. The dashboard's task list is common controls;
// framework rows stay the audit drill-down.
//
// The backend contract (paired PR) is:
//   GET /v1/common-controls        list items: id, title, category, status,
//                                  covers_count, frameworks_count,
//                                  evidence_freshness, owner
//   GET /v1/common-controls/{id}   detail plus mapped framework rows with
//                                  mapping_type, confidence, review_status
//   GET /v1/overview               may carry common_control_posture
//
// Everything here normalizes defensively: alternate field spellings and
// envelope shapes are accepted, and missing fields stay visibly unknown
// instead of being invented. Mappings are final; legacy review labels from
// an older server are normalised to "final" and never shown as pending.

import type { EvaluationStatus } from "./openapi.types";

export interface CommonControlSummary {
  id: string;
  title: string;
  category: string;
  description: string | null;
  status: EvaluationStatus;
  /** Framework requirements this control covers, when the API reports it. */
  coversCount: number | null;
  /** Distinct frameworks among the covered requirements, when reported. */
  frameworksCount: number | null;
  /** Human-readable evidence freshness, or null when not reported. */
  evidenceFreshness: string | null;
  owner: string | null;
  /** "final" for shipped mappings; null when the API does not say. */
  reviewStatus: string | null;
}

export interface MappedFrameworkRow {
  framework: string;
  frameworkVersion: string | null;
  controlId: string;
  title: string | null;
  mappingType: string | null;
  confidence: string | null;
  reviewStatus: string | null;
  /** Extra framework-specific requirement beyond the common control. */
  delta: string | null;
  status: EvaluationStatus | null;
}

export interface CommonControlDetail extends CommonControlSummary {
  evidenceTypes: string[];
  mappedRows: MappedFrameworkRow[];
}

export interface CommonControlPosture {
  /** Share of common controls passing, 0-100. Never blended with framework posture. */
  score: number;
  total: number;
  pass: number;
  fail: number;
  partial: number;
  unknown: number;
}

export interface CommonControlCategoryGroup {
  category: string;
  controls: CommonControlSummary[];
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

/** pass/fail/partial are kept; anything else (incl. not evaluated) is unknown. */
export function normalizeStatus(value: unknown): EvaluationStatus {
  const text = typeof value === "string" ? value.trim().toLowerCase() : "";
  if (text === "pass" || text === "passed" || text === "passing") return "pass";
  if (text === "fail" || text === "failed" || text === "failing") return "fail";
  if (text === "partial" || text === "partially_passing") return "partial";
  return "unknown";
}

/** Legacy pending-review labels normalise to the final value. */
export function normalizeReviewStatus(reviewStatus: string | null): string | null {
  if (!reviewStatus) return null;
  const text = reviewStatus.trim().toLowerCase();
  if (
    text === "draft" ||
    text === "unreviewed" ||
    text === "pending_review" ||
    text === "reviewed" ||
    text === "expert_reviewed" ||
    text === "draft_needs_legal_review" ||
    text === "needs_legal_review"
  ) {
    return "final";
  }
  return reviewStatus;
}

function freshnessLabel(value: unknown): string | null {
  if (typeof value === "string" && value.trim()) {
    return value.trim().replace(/[_-]+/g, " ");
  }
  if (isRecord(value)) {
    const status = firstString(value, ["status", "freshness", "state"]);
    const ageHours = firstNumber(value, ["age_hours", "evidence_age_hours"]);
    const lastAt = firstString(value, ["last_evidence_at", "latest_evidence_at", "collected_at"]);
    const parts: string[] = [];
    if (status) parts.push(status.replace(/[_-]+/g, " "));
    if (ageHours !== null) {
      parts.push(ageHours < 48 ? `${Math.round(ageHours)}h old` : `${Math.round(ageHours / 24)}d old`);
    } else if (lastAt) {
      const date = new Date(lastAt);
      if (!Number.isNaN(date.getTime())) parts.push(`latest ${date.toLocaleDateString()}`);
    }
    return parts.length > 0 ? parts.join(" · ") : null;
  }
  return null;
}

function ownerLabel(record: RecordLike): string | null {
  const direct = firstString(record, ["owner", "owner_name", "owner_role_hint", "owner_role"]);
  if (direct) return direct;
  const owner = record.owner;
  if (isRecord(owner)) return firstString(owner, ["full_name", "name", "email", "role"]);
  return null;
}

export function normalizeCommonControl(value: unknown): CommonControlSummary | null {
  if (!isRecord(value)) return null;
  const id = firstString(value, ["id", "common_control_id", "control_id"]);
  if (!id) return null;
  const mappedRows = extractMappedRows(value);
  const reviewStatus = normalizeReviewStatus(
    firstString(value, ["review_status", "mapping_review_status", "mapping_status"])
  );
  return {
    id,
    title: firstString(value, ["title", "name"]) ?? id,
    category: firstString(value, ["category", "group"]) ?? "uncategorised",
    description: firstString(value, ["description", "summary"]),
    status: normalizeStatus(value.status ?? value.evaluation_status ?? value.result),
    coversCount:
      firstNumber(value, [
        "covers_count",
        "covered_count",
        "mapped_count",
        "requirement_count",
        "requirements_count",
        "covers",
      ]) ?? (mappedRows.length > 0 ? mappedRows.length : null),
    frameworksCount:
      firstNumber(value, ["frameworks_count", "framework_count", "frameworks"]) ??
      (mappedRows.length > 0
        ? new Set(mappedRows.map((row) => row.framework)).size
        : null),
    evidenceFreshness: freshnessLabel(
      value.evidence_freshness ?? value.freshness ?? value.evidence_status
    ),
    owner: ownerLabel(value),
    reviewStatus,
  };
}

function normalizeMappedRow(value: unknown, fallbackFramework?: string): MappedFrameworkRow | null {
  if (!isRecord(value)) return null;
  const controlId = firstString(value, ["control_id", "requirement_id", "id", "clause"]);
  const framework = firstString(value, ["framework", "pack", "framework_id"]) ?? fallbackFramework;
  if (!controlId || !framework) return null;
  const deltaValue = value.delta ?? value.delta_description;
  const delta = isRecord(deltaValue)
    ? firstString(deltaValue, ["description", "title", "summary"])
    : firstString(value, ["delta", "delta_description"]);
  const rawStatus = value.status ?? value.evaluation_status ?? value.result;
  return {
    framework,
    frameworkVersion: firstString(value, ["framework_version", "version"]),
    controlId,
    title: firstString(value, ["title", "name"]),
    mappingType: firstString(value, ["mapping_type", "type", "relation"]),
    confidence: firstString(value, ["confidence", "mapping_confidence"]),
    reviewStatus: normalizeReviewStatus(
      firstString(value, ["review_status", "mapping_review_status"])
    ),
    delta,
    status: rawStatus === undefined || rawStatus === null ? null : normalizeStatus(rawStatus),
  };
}

/**
 * Mapped framework rows, from whichever shape the API uses: a flat list
 * (mapped_controls / mappings / framework_rows / requirements), a grouped
 * list ({framework, rows|controls|mappings}), or an object keyed by framework.
 */
export function extractMappedRows(record: RecordLike): MappedFrameworkRow[] {
  const candidates = [
    record.mapped_controls,
    record.mappings,
    record.framework_rows,
    record.mapped_framework_rows,
    record.requirements,
    record.covered_requirements,
  ];
  for (const candidate of candidates) {
    if (Array.isArray(candidate)) {
      const rows: MappedFrameworkRow[] = [];
      for (const entry of candidate) {
        const nested = isRecord(entry)
          ? entry.rows ?? entry.controls ?? entry.mappings ?? entry.requirements
          : null;
        if (Array.isArray(nested)) {
          const framework = isRecord(entry)
            ? (firstString(entry, ["framework", "pack", "framework_id", "name"]) ?? undefined)
            : undefined;
          for (const row of nested) {
            const normalized = normalizeMappedRow(row, framework);
            if (normalized) rows.push(normalized);
          }
        } else {
          const normalized = normalizeMappedRow(entry);
          if (normalized) rows.push(normalized);
        }
      }
      if (rows.length > 0) return rows;
    } else if (isRecord(candidate)) {
      const rows: MappedFrameworkRow[] = [];
      for (const [framework, entries] of Object.entries(candidate)) {
        if (!Array.isArray(entries)) continue;
        for (const entry of entries) {
          const normalized = normalizeMappedRow(entry, framework);
          if (normalized) rows.push(normalized);
        }
      }
      if (rows.length > 0) return rows;
    }
  }
  // Some list payloads carry only the covered row ids, e.g.
  // mapped_control_ids: ["iso27001:ISO27001-A.5.17", ...] or objects.
  const ids = record.mapped_control_ids ?? record.covered_control_ids;
  if (Array.isArray(ids)) {
    const rows: MappedFrameworkRow[] = [];
    for (const entry of ids) {
      if (typeof entry === "string" && entry.includes(":")) {
        const [framework, ...rest] = entry.split(":");
        const controlId = rest.join(":").trim();
        if (framework.trim() && controlId) {
          rows.push({
            framework: framework.trim(),
            frameworkVersion: null,
            controlId,
            title: null,
            mappingType: null,
            confidence: null,
            reviewStatus: null,
            delta: null,
            status: null,
          });
        }
      } else {
        const normalized = normalizeMappedRow(entry);
        if (normalized) rows.push(normalized);
      }
    }
    return rows;
  }
  return [];
}

/** Accepts a bare array or an envelope: {common_controls|controls|items|results: [...]}. */
export function normalizeCommonControlList(payload: unknown): CommonControlSummary[] {
  const list = Array.isArray(payload)
    ? payload
    : isRecord(payload)
      ? (payload.common_controls ?? payload.controls ?? payload.items ?? payload.results)
      : null;
  if (!Array.isArray(list)) return [];
  const seen = new Set<string>();
  const controls: CommonControlSummary[] = [];
  for (const entry of list) {
    const control = normalizeCommonControl(entry);
    if (control && !seen.has(control.id)) {
      seen.add(control.id);
      controls.push(control);
    }
  }
  return controls;
}

export function normalizeCommonControlDetail(
  payload: unknown,
  fallbackId: string
): CommonControlDetail | null {
  const record = isRecord(payload)
    ? isRecord(payload.common_control)
      ? payload.common_control
      : isRecord(payload.control)
        ? payload.control
        : payload
    : null;
  if (!record) return null;
  const summary = normalizeCommonControl({ id: fallbackId, ...record });
  if (!summary) return null;
  return {
    ...summary,
    evidenceTypes: stringList(record.evidence_types ?? record.requires_evidence_types),
    mappedRows: extractMappedRows(record),
  };
}

/** Categories in first-seen order of a stable alphabetical sort; controls by id. */
export function groupCommonControlsByCategory(
  controls: CommonControlSummary[]
): CommonControlCategoryGroup[] {
  const byCategory = new Map<string, CommonControlSummary[]>();
  for (const control of controls) {
    const bucket = byCategory.get(control.category) ?? [];
    bucket.push(control);
    byCategory.set(control.category, bucket);
  }
  return Array.from(byCategory, ([category, members]) => ({
    category,
    controls: [...members].sort((a, b) => a.id.localeCompare(b.id, undefined, { numeric: true })),
  })).sort((a, b) => {
    if ((a.category === "uncategorised") !== (b.category === "uncategorised")) {
      return a.category === "uncategorised" ? 1 : -1;
    }
    return a.category.localeCompare(b.category);
  });
}

export function groupMappedRowsByFramework(
  rows: MappedFrameworkRow[]
): Array<{ framework: string; rows: MappedFrameworkRow[] }> {
  const byFramework = new Map<string, MappedFrameworkRow[]>();
  for (const row of rows) {
    const bucket = byFramework.get(row.framework) ?? [];
    bucket.push(row);
    byFramework.set(row.framework, bucket);
  }
  return Array.from(byFramework, ([framework, members]) => ({
    framework,
    rows: [...members].sort((a, b) =>
      a.controlId.localeCompare(b.controlId, undefined, { numeric: true })
    ),
  })).sort((a, b) => a.framework.localeCompare(b.framework));
}

/** Headline posture over common controls only. Framework posture stays separate. */
export function commonControlPosture(
  controls: CommonControlSummary[]
): CommonControlPosture {
  const counts = { pass: 0, fail: 0, partial: 0, unknown: 0 };
  for (const control of controls) counts[control.status] += 1;
  const total = controls.length;
  return {
    score: total > 0 ? (counts.pass / total) * 100 : 0,
    total,
    ...counts,
  };
}

/**
 * Common-control posture embedded in the overview payload, when the backend
 * provides it (common_control_posture / common_controls_posture). Returns
 * null when absent so the caller can derive it from the list endpoint.
 */
export function overviewCommonControlPosture(payload: unknown): CommonControlPosture | null {
  if (!isRecord(payload)) return null;
  const raw = payload.common_control_posture ?? payload.common_controls_posture;
  if (!isRecord(raw)) return null;
  const total = firstNumber(raw, ["total", "total_controls", "control_count", "count"]);
  const pass = firstNumber(raw, ["pass", "pass_count", "passing"]) ?? 0;
  const fail = firstNumber(raw, ["fail", "fail_count", "failing"]) ?? 0;
  const partial = firstNumber(raw, ["partial", "partial_count"]) ?? 0;
  const unknown = firstNumber(raw, ["unknown", "unknown_count"]) ?? 0;
  const resolvedTotal = total ?? pass + fail + partial + unknown;
  const score =
    firstNumber(raw, ["score", "posture_score", "overall_posture_score"]) ??
    (resolvedTotal > 0 ? (pass / resolvedTotal) * 100 : 0);
  return { score, total: resolvedTotal, pass, fail, partial, unknown };
}

/**
 * Framework row -> common controls covering it, built only from mapping data
 * the API actually returned. Empty when the list payload carries no row-level
 * mapping, so the controls page never claims a row is "not yet mapped" on
 * the basis of missing data.
 */
export function mappedCommonControlsByRow(
  payload: unknown
): Map<string, Array<{ id: string; title: string }>> {
  const index = new Map<string, Array<{ id: string; title: string }>>();
  const list = Array.isArray(payload)
    ? payload
    : isRecord(payload)
      ? (payload.common_controls ?? payload.controls ?? payload.items ?? payload.results)
      : null;
  if (!Array.isArray(list)) return index;
  for (const entry of list) {
    if (!isRecord(entry)) continue;
    const summary = normalizeCommonControl(entry);
    if (!summary) continue;
    for (const row of extractMappedRows(entry)) {
      const key = `${row.framework}\u0000${row.controlId}`;
      const bucket = index.get(key) ?? [];
      if (!bucket.some((item) => item.id === summary.id)) {
        bucket.push({ id: summary.id, title: summary.title });
      }
      index.set(key, bucket);
    }
  }
  return index;
}

export function rowMappingKey(framework: string, controlId: string): string {
  return `${framework}\u0000${controlId}`;
}

/** `identity-access` -> `Identity access`, for display only. */
export function categoryLabel(category: string): string {
  const words = category.replace(/[_-]+/g, " ").trim();
  if (!words) return "Uncategorised";
  return words.charAt(0).toUpperCase() + words.slice(1);
}

export function reviewStatusLabel(reviewStatus: string | null): string {
  const normalized = normalizeReviewStatus(reviewStatus);
  if (!normalized) return "Review status not stated";
  if (normalized === "final") return "Final mapping";
  return normalized.replace(/[_-]+/g, " ");
}
