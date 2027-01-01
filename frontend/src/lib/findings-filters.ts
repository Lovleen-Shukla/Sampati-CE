// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Findings filter state <-> URL query string, so a filtered view can
// be bookmarked, shared and reached by one click from a control.

export interface FindingsFilters {
  status: string;
  severity: string;
  framework: string;
  controlId: string;
  remediationStatus: string;
  search: string;
  sort: string;
  page: number;
  pageSize: number;
}

export const FINDINGS_SORTS = [
  "severity",
  "due_date",
  "last_seen",
  "first_seen",
  "control_id",
  "status",
  "framework",
] as const;

export const REMEDIATION_STATUSES = [
  "open",
  "in_progress",
  "accepted_risk",
  "false_positive",
  "remediated",
] as const;

function positiveInt(raw: string | null, fallback: number, max: number): number {
  const value = Number.parseInt(raw ?? "", 10);
  if (!Number.isFinite(value) || value < 1) return fallback;
  return Math.min(value, max);
}

export function parseFindingsFilters(params: URLSearchParams): FindingsFilters {
  const sort = params.get("sort") || "severity";
  const remediation = params.get("remediation_status") || "";
  return {
    status: params.get("status") || "",
    severity: params.get("severity") || "",
    framework: params.get("framework") || "",
    controlId: params.get("control_id") || "",
    remediationStatus: (REMEDIATION_STATUSES as readonly string[]).includes(remediation)
      ? remediation
      : "",
    search: params.get("search") || "",
    sort: (FINDINGS_SORTS as readonly string[]).includes(sort) ? sort : "severity",
    page: positiveInt(params.get("page"), 1, 100000),
    pageSize: positiveInt(params.get("page_size"), 50, 100),
  };
}

export function findingsFiltersToParams(filters: FindingsFilters): URLSearchParams {
  const params = new URLSearchParams();
  if (filters.status) params.set("status", filters.status);
  if (filters.severity) params.set("severity", filters.severity);
  if (filters.framework) params.set("framework", filters.framework);
  if (filters.controlId) params.set("control_id", filters.controlId);
  if (filters.remediationStatus) {
    params.set("remediation_status", filters.remediationStatus);
  }
  if (filters.search.trim()) params.set("search", filters.search.trim());
  if (filters.sort && filters.sort !== "severity") params.set("sort", filters.sort);
  if (filters.page > 1) params.set("page", String(filters.page));
  if (filters.pageSize !== 50) params.set("page_size", String(filters.pageSize));
  return params;
}

/** Framework filter options that never lose the current selection:
 * the selected framework stays listed even when the frameworks
 * endpoint is slow, fails, or no longer returns it. */
export function frameworkOptions(
  frameworks: string[],
  selected: string
): string[] {
  const options = new Set(frameworks.filter(Boolean));
  if (selected) options.add(selected);
  return Array.from(options).sort();
}

export const MAX_DECISION_REVIEW_DAYS = 366;

export type DecisionReviewDateError = "required" | "past" | "too_far" | null;

function formatUtcDate(date: Date): string {
  return date.toISOString().slice(0, 10);
}

/** Valid [min, max] YYYY-MM-DD bounds (UTC) for an accepted-risk or
 * false-positive review date: strictly in the future, at most 366 days out. */
export function decisionReviewDateBounds(now: Date = new Date()): {
  min: string;
  max: string;
} {
  const todayUtcMs = Date.UTC(
    now.getUTCFullYear(),
    now.getUTCMonth(),
    now.getUTCDate()
  );
  const dayMs = 24 * 60 * 60 * 1000;
  return {
    min: formatUtcDate(new Date(todayUtcMs + dayMs)),
    max: formatUtcDate(new Date(todayUtcMs + MAX_DECISION_REVIEW_DAYS * dayMs)),
  };
}

/** Validate `decision_review_date` for finding triage decisions (issue #216). */
export function validateDecisionReviewDate(
  remediationStatus: string,
  reviewDate: string,
  now: Date = new Date()
): DecisionReviewDateError {
  if (
    remediationStatus !== "accepted_risk" &&
    remediationStatus !== "false_positive"
  ) {
    return null;
  }
  const trimmed = reviewDate.trim();
  if (!trimmed) return "required";
  if (!/^\d{4}-\d{2}-\d{2}$/.test(trimmed)) return "required";
  const { min, max } = decisionReviewDateBounds(now);
  if (trimmed < min) return "past";
  if (trimmed > max) return "too_far";
  return null;
}
