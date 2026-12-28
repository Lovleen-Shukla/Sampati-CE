// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Pure helpers behind the posture trend chart: date ranges, turning the
// history response into one series, and the chart geometry. Kept free of React
// and the DOM so they can be unit tested with `npm run test:unit`.

import type { PostureHistory } from "./openapi.types";

export type RangePreset = "7d" | "30d" | "90d" | "custom";

export const RANGE_PRESET_DAYS: Record<Exclude<RangePreset, "custom">, number> = {
  "7d": 7,
  "30d": 30,
  "90d": 90,
};

/** Widest range the history endpoint accepts. */
export const MAX_RANGE_DAYS = 366;

export interface DateRange {
  /** Inclusive, YYYY-MM-DD (UTC, like the snapshots). */
  from: string;
  to: string;
}

export interface TrendPoint {
  date: string;
  score: number;
  pass: number;
  total: number;
}

const DAY_MS = 86_400_000;

/** Parses YYYY-MM-DD as a UTC day number. Returns NaN for anything else. */
export function dayNumber(date: string): number {
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(date);
  if (!match) return Number.NaN;
  const [, y, m, d] = match;
  const ms = Date.UTC(Number(y), Number(m) - 1, Number(d));
  const back = new Date(ms);
  if (back.getUTCMonth() !== Number(m) - 1 || back.getUTCDate() !== Number(d)) return Number.NaN;
  return Math.round(ms / DAY_MS);
}

export function isoDate(day: number): string {
  return new Date(day * DAY_MS).toISOString().slice(0, 10);
}

export function todayUtc(now: Date = new Date()): string {
  return now.toISOString().slice(0, 10);
}

/** The last `days` days ending today, both ends inclusive. */
export function presetRange(preset: Exclude<RangePreset, "custom">, today: string): DateRange {
  const end = dayNumber(today);
  return { from: isoDate(end - (RANGE_PRESET_DAYS[preset] - 1)), to: today };
}

/** Explains why a custom range cannot be requested, or null when it is fine. */
export function rangeError(range: DateRange): "invalid" | "order" | "tooLong" | null {
  const from = dayNumber(range.from);
  const to = dayNumber(range.to);
  if (Number.isNaN(from) || Number.isNaN(to)) return "invalid";
  if (from > to) return "order";
  if (to - from >= MAX_RANGE_DAYS) return "tooLong";
  return null;
}

/**
 * One series from a history response: every framework combined when
 * `framework` is empty, otherwise that framework alone. Oldest first.
 */
export function trendSeries(history: PostureHistory | null, framework: string): TrendPoint[] {
  if (!history) return [];
  const points: TrendPoint[] = framework
    ? history.points
        .filter((p) => p.framework === framework)
        .map((p) => ({
          date: p.date,
          score: p.posture_score,
          pass: p.pass_count,
          total: p.control_count,
        }))
    : history.overall.map((p) => ({
        date: p.date,
        score: p.posture_score,
        pass: p.pass_count,
        total: p.control_count,
      }));
  return points
    .filter((p) => !Number.isNaN(dayNumber(p.date)))
    .sort((a, b) => dayNumber(a.date) - dayNumber(b.date));
}

/** Change in score between the first and last point, or null with under two points. */
export function scoreChange(series: TrendPoint[]): number | null {
  if (series.length < 2) return null;
  return Math.round((series[series.length - 1].score - series[0].score) * 10) / 10;
}

export interface PlotArea {
  left: number;
  right: number;
  top: number;
  bottom: number;
}

export interface PlottedPoint extends TrendPoint {
  x: number;
  y: number;
}

/**
 * Places points on a time axis spanning the whole requested range (so a quiet
 * week shows as a gap in markers, not as a compressed axis) and a fixed
 * 0-100 % value axis.
 */
export function plotPoints(series: TrendPoint[], range: DateRange, area: PlotArea): PlottedPoint[] {
  const start = dayNumber(range.from);
  const end = dayNumber(range.to);
  const span = Math.max(end - start, 0);
  const width = area.right - area.left;
  const height = area.bottom - area.top;
  return series.map((p) => {
    const offset = dayNumber(p.date) - start;
    const fraction = span === 0 ? 0.5 : Math.min(Math.max(offset / span, 0), 1);
    const score = Math.min(Math.max(p.score, 0), 100);
    return {
      ...p,
      x: area.left + fraction * width,
      y: area.bottom - (score / 100) * height,
    };
  });
}

function fmt(n: number): string {
  return String(Math.round(n * 100) / 100);
}

/** SVG path through the points in order. Empty for no points. */
export function linePath(points: Array<{ x: number; y: number }>): string {
  return points.map((p, i) => `${i === 0 ? "M" : "L"}${fmt(p.x)} ${fmt(p.y)}`).join(" ");
}

/** Closed path under the line down to the baseline, for the area wash. */
export function areaPath(points: Array<{ x: number; y: number }>, baselineY: number): string {
  if (points.length < 2) return "";
  const first = points[0];
  const last = points[points.length - 1];
  return `${linePath(points)} L${fmt(last.x)} ${fmt(baselineY)} L${fmt(first.x)} ${fmt(baselineY)} Z`;
}

/** Index of the point closest to an x position, or -1 for no points. */
export function nearestIndex(points: Array<{ x: number }>, x: number): number {
  let best = -1;
  let bestDistance = Number.POSITIVE_INFINITY;
  points.forEach((p, i) => {
    const distance = Math.abs(p.x - x);
    if (distance < bestDistance) {
      best = i;
      bestDistance = distance;
    }
  });
  return best;
}

/**
 * Dates for axis labels: a whole number of days apart, counted back from the
 * end of the range so the latest day is always labelled.
 */
export function axisDates(range: DateRange, maxTicks: number): string[] {
  const start = dayNumber(range.from);
  const end = dayNumber(range.to);
  if (Number.isNaN(start) || Number.isNaN(end) || end < start) return [];
  const step = Math.max(1, Math.ceil((end - start) / Math.max(maxTicks - 1, 1)));
  const ticks: string[] = [];
  for (let day = end; day >= start; day -= step) ticks.push(isoDate(day));
  return ticks.reverse();
}

/** `2026-03-09` -> `9 Mar` (adds the year when asked). */
export function shortDate(date: string, withYear = false): string {
  const day = dayNumber(date);
  if (Number.isNaN(day)) return date;
  return new Date(day * DAY_MS).toLocaleDateString("en-GB", {
    day: "numeric",
    month: "short",
    year: withYear ? "numeric" : undefined,
    timeZone: "UTC",
  });
}
