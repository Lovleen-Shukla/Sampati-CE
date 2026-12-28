// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Matching logic behind the applicability wizard.
//
// Everything here works on the scope each pack declares for itself
// (`applicability.yaml` -> `pack_scope`). No framework, law or country is named
// in this file: add a pack with a sidecar and it is ranked like the others.
// The result says how a pack's declared scope lines up with three answers. It
// is a pointer for where to look first, not a legal determination.

import type { PackApplicability, PackScope } from "./openapi.types";

export type Tri = "yes" | "no" | "unsure";

export interface Answers {
  /** Region codes picked. `null` = not answered yet, `[]` = none of the listed ones. */
  regions: string[] | null;
  personalData: Tri | null;
  wantsStandard: Tri | null;
}

export const EMPTY_ANSWERS: Answers = { regions: null, personalData: null, wantsStandard: null };

/** Best match first. */
export const VERDICT_ORDER = ["recommended", "check", "optional", "unlikely", "unknown"] as const;
export type Verdict = (typeof VERDICT_ORDER)[number];

export type ReasonCode =
  | "noScope"
  | "scopeIncomplete"
  | "basisMissing"
  | "geoMissing"
  | "basisMandatory"
  | "basisVoluntary"
  | "geoGlobal"
  | "geoMatch"
  | "geoNoMatch"
  | "personalYes"
  | "personalNo"
  | "personalUnsure"
  | "entityDependent"
  | "wantsYes"
  | "wantsNo"
  | "wantsUnsure"
  | "triggers"
  | "exclusions"
  | "sizeThreshold";

export interface Reason {
  code: ReasonCode;
  /** Pack-declared values the reason refers to, already humanized. */
  values: string[];
}

export interface Assessment {
  pack: PackApplicability;
  verdict: Verdict;
  /** Why the verdict came out this way. */
  reasons: Reason[];
  /** Extra pack-declared context worth reading before deciding. */
  notes: Reason[];
}

const GLOBAL = "global";
const REGION_ALIASES: Record<string, string> = { EEA: "European Economic Area" };

/** `digital_personal_data` -> `Digital personal data`. */
export function humanize(token: string): string {
  const words = token.replace(/[_-]+/g, " ").replace(/\s+/g, " ").trim();
  return words.charAt(0).toUpperCase() + words.slice(1);
}

/** Display name for a region code, falling back to the code itself. */
export function regionLabel(code: string): string {
  const upper = code.trim().toUpperCase();
  if (REGION_ALIASES[upper]) return REGION_ALIASES[upper];
  if (/^[A-Z]{2}$/.test(upper)) {
    try {
      const name = new Intl.DisplayNames(["en"], { type: "region" }).of(upper);
      if (name && name !== upper) return name;
    } catch {
      // Unknown code: show it as written.
    }
  }
  return code.trim();
}

/** Regions any installed pack is tied to, for the first question. */
export function regionOptions(packs: PackApplicability[]): Array<{ code: string; label: string }> {
  const codes = new Set<string>();
  for (const pack of packs) {
    for (const j of pack.scope?.jurisdictions ?? []) {
      const code = j.trim();
      if (code && code.toLowerCase() !== GLOBAL) codes.add(code.toUpperCase());
    }
  }
  return Array.from(codes)
    .map((code) => ({ code, label: regionLabel(code) }))
    .sort((a, b) => a.label.localeCompare(b.label));
}

export function isComplete(answers: Answers): boolean {
  return answers.regions !== null && answers.personalData !== null && answers.wantsStandard !== null;
}

function isVoluntary(scope: PackScope): boolean {
  return scope.basis.toLowerCase().includes("voluntary");
}

/** Regions the pack actually declares. A sidecar that leaves the list out declares none. */
function declaredRegions(scope: PackScope): string[] {
  return (scope.jurisdictions ?? []).map((j) => j.trim()).filter((j) => j.length > 0);
}

/** Global only when the pack says so. A missing region list is missing data, not "everywhere". */
function isGlobal(scope: PackScope): boolean {
  return declaredRegions(scope).some((j) => j.toLowerCase() === GLOBAL);
}

const NEGATIONS = new Set(["non", "not", "no", "without", "excluding"]);

/**
 * True for `personal_data` or `digital_personal_data`, false for `non_personal_data`,
 * `nonpersonal_data` or `personalisation_settings`: "personal" has to be a word of its own
 * and must not be negated by the word in front of it.
 */
export function isPersonalDataType(dataType: string): boolean {
  const words = dataType.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  return words.some((word, i) => word === "personal" && !NEGATIONS.has(words[i - 1] ?? ""));
}

function personalDataTypes(scope: PackScope): string[] {
  return scope.data_types.filter(isPersonalDataType);
}

function isOpenEntityType(value: string): boolean {
  return value.trim().toLowerCase().startsWith("any");
}

function contextNotes(scope: PackScope): Reason[] {
  const notes: Reason[] = [];
  if (scope.triggers.length > 0) notes.push({ code: "triggers", values: scope.triggers.map(humanize) });
  if (scope.exclusions.length > 0) notes.push({ code: "exclusions", values: scope.exclusions.map(humanize) });
  const size = scope.size_threshold.trim().toLowerCase();
  if (size && size !== "none_stated") notes.push({ code: "sizeThreshold", values: [humanize(scope.size_threshold)] });
  return notes;
}

/** Compares one pack's declared scope with the answers. */
export function assessPack(pack: PackApplicability, answers: Answers): Assessment {
  const scope = pack.scope;
  if (!scope) {
    return { pack, verdict: "unknown", reasons: [{ code: "noScope", values: [] }], notes: [] };
  }

  const reasons: Reason[] = [];
  const notes = contextNotes(scope);
  const regions = declaredRegions(scope);
  const geoMissing = regions.length === 0;
  const basisMissing = (scope.basis ?? "").trim().length === 0;

  // A sidecar that states neither what kind of rule this is nor where it applies gives
  // nothing to compare with the answers. Missing data must never turn into a match.
  if (geoMissing && basisMissing) {
    return { pack, verdict: "unknown", reasons: [{ code: "scopeIncomplete", values: [] }], notes };
  }

  const picked = new Set((answers.regions ?? []).map((r) => r.toUpperCase()));
  const matched = regions.filter((j) => picked.has(j.toUpperCase()));
  const inRegion = isGlobal(scope) || matched.length > 0;

  if (geoMissing) {
    reasons.push({ code: "geoMissing", values: [] });
  } else if (isGlobal(scope)) {
    reasons.push({ code: "geoGlobal", values: [] });
  } else if (matched.length > 0) {
    reasons.push({ code: "geoMatch", values: matched.map(regionLabel) });
  } else {
    reasons.push({ code: "geoNoMatch", values: regions.map(regionLabel) });
  }

  if (basisMissing) {
    reasons.unshift({ code: "basisMissing", values: [] });
    // The regions it does declare still count against it; nothing counts for it.
    return { pack, verdict: inRegion ? "check" : "unlikely", reasons, notes };
  }

  if (isVoluntary(scope)) {
    reasons.unshift({ code: "basisVoluntary", values: [] });
    if (geoMissing) return { pack, verdict: "check", reasons, notes };
    if (!inRegion) return { pack, verdict: "unlikely", reasons, notes };
    if (answers.wantsStandard === "yes") {
      reasons.push({ code: "wantsYes", values: [] });
      return { pack, verdict: "recommended", reasons, notes };
    }
    reasons.push({ code: answers.wantsStandard === "no" ? "wantsNo" : "wantsUnsure", values: [] });
    return { pack, verdict: "optional", reasons, notes };
  }

  reasons.unshift({ code: "basisMandatory", values: [humanize(scope.basis)] });
  if (geoMissing) return { pack, verdict: "check", reasons, notes };
  if (!inRegion) return { pack, verdict: "unlikely", reasons, notes };

  const personal = personalDataTypes(scope);
  if (personal.length > 0) {
    const values = scope.data_types.map(humanize);
    if (answers.personalData === "yes") {
      reasons.push({ code: "personalYes", values });
      return { pack, verdict: "recommended", reasons, notes };
    }
    if (answers.personalData === "no") {
      reasons.push({ code: "personalNo", values });
      return { pack, verdict: "unlikely", reasons, notes };
    }
    reasons.push({ code: "personalUnsure", values });
    return { pack, verdict: "check", reasons, notes };
  }

  // In the right place, but whether it binds depends on what kind of entity
  // you are, which three questions cannot settle.
  const specific = scope.entity_types.filter((e) => !isOpenEntityType(e));
  reasons.push({ code: "entityDependent", values: (specific.length > 0 ? specific : scope.entity_types).map(humanize) });
  return { pack, verdict: "check", reasons, notes };
}

/** Every pack assessed, best match first, then by framework name. */
export function rankPacks(packs: PackApplicability[], answers: Answers): Assessment[] {
  return packs
    .map((pack) => assessPack(pack, answers))
    .sort(
      (a, b) =>
        VERDICT_ORDER.indexOf(a.verdict) - VERDICT_ORDER.indexOf(b.verdict) ||
        a.pack.framework.localeCompare(b.pack.framework) ||
        a.pack.plugin_id.localeCompare(b.pack.plugin_id)
    );
}

export function countByVerdict(assessments: Assessment[]): Record<Verdict, number> {
  const counts: Record<Verdict, number> = { recommended: 0, check: 0, optional: 0, unlikely: 0, unknown: 0 };
  for (const a of assessments) counts[a.verdict] += 1;
  return counts;
}

/** Reads answers saved in the browser, ignoring anything malformed. */
export function parseSavedAnswers(raw: string | null): Answers {
  if (!raw) return EMPTY_ANSWERS;
  try {
    const data = JSON.parse(raw) as Partial<Record<keyof Answers, unknown>>;
    const tri = (v: unknown): Tri | null => (v === "yes" || v === "no" || v === "unsure" ? v : null);
    const regions = Array.isArray(data.regions)
      ? data.regions.filter((r): r is string => typeof r === "string").slice(0, 50)
      : null;
    return { regions, personalData: tri(data.personalData), wantsStandard: tri(data.wantsStandard) };
  } catch {
    return EMPTY_ANSWERS;
  }
}
