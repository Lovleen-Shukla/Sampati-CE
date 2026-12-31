/**
 * Fresh-dashboard posture state (#128): a workspace where nothing has
 * been evaluated yet is a neutral "not yet evaluated" state, never a
 * red 0% failure. Red is reserved for real fail/partial verdicts.
 */

export interface StatusCounts {
  pass: number;
  fail: number;
  partial: number;
  unknown: number;
}

/** Controls with a real verdict (pass/fail/partial). */
export function evaluatedCount(counts: StatusCounts): number {
  return counts.pass + counts.fail + counts.partial;
}

/** True when no control has a real verdict yet. */
export function isUnevaluated(counts: StatusCounts): boolean {
  return evaluatedCount(counts) === 0;
}

export type PostureTone = "neutral" | "healthy" | "warning" | "danger";

/**
 * Tone for a posture score. Unevaluated is always neutral, whatever
 * the numeric score says; danger needs real fail/partial verdicts.
 */
export function postureTone(score: number, counts: StatusCounts): PostureTone {
  if (isUnevaluated(counts)) return "neutral";
  if (score >= 80) return "healthy";
  if (score >= 50) return "warning";
  return counts.fail + counts.partial > 0 ? "danger" : "warning";
}

export interface SetupState {
  /** A focus framework has been chosen. */
  focusChosen: boolean;
  /** Compliance controls are synced/active. */
  hasCompliance: boolean;
  /** A platform instance is connected and configured (not just installed). */
  platformConnected: boolean;
}

export interface SetupProgress {
  /** Steps in order: workspace, focus, compliance, connect. */
  steps: boolean[];
  doneCount: number;
  totalSteps: number;
  /** 1-based step the user is on (first incomplete), or total when done. */
  currentStep: number;
  complete: boolean;
}

export function setupProgress(state: SetupState): SetupProgress {
  const steps = [true, state.focusChosen, state.hasCompliance, state.platformConnected];
  const doneCount = steps.filter(Boolean).length;
  const firstIncomplete = steps.findIndex((done) => !done);
  return {
    steps,
    doneCount,
    totalSteps: steps.length,
    currentStep: firstIncomplete === -1 ? steps.length : firstIncomplete + 1,
    complete: firstIncomplete === -1,
  };
}

export type PrimaryAction = "connect" | "evaluate";

/**
 * Primary dashboard action. On a fresh install (nothing connected, no
 * evidence) evaluating only produces unknowns, so connecting a
 * platform / adding evidence leads. Once there is something to
 * evaluate, re-evaluating leads again.
 */
export function primaryAction(state: {
  platformConnected: boolean;
  hasEvidence: boolean;
}): PrimaryAction {
  return state.platformConnected || state.hasEvidence ? "evaluate" : "connect";
}
