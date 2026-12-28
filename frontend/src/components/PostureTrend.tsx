"use client";

import React, { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { Minus, TrendingDown, TrendingUp } from "lucide-react";
import { t } from "@/i18n";
import { api } from "@/lib/api-client";
import type { PostureHistory } from "@/lib/openapi.types";
import {
  areaPath,
  axisDates,
  linePath,
  nearestIndex,
  plotPoints,
  presetRange,
  rangeError,
  scoreChange,
  shortDate,
  todayUtc,
  trendSeries,
  type DateRange,
  type RangePreset,
} from "@/lib/posture-trend";

const CHART_HEIGHT = 240;
const MARGIN = { top: 16, right: 52, bottom: 30, left: 44 };
const GRID_VALUES = [0, 25, 50, 75, 100];
// Above this many points the per-point markers crowd the line, so only the hovered one is drawn.
const MAX_VISIBLE_MARKERS = 45;
const PRESETS: RangePreset[] = ["7d", "30d", "90d", "custom"];

function formatScore(score: number): string {
  return `${Number.isInteger(score) ? score : score.toFixed(1)}%`;
}

interface PostureTrendProps {
  /** Framework names offered in the selector (from the overview response). */
  frameworks: string[];
  /** Change this to refetch, e.g. after a re-evaluation. */
  refreshKey: number;
}

export function PostureTrend({ frameworks, refreshKey }: PostureTrendProps) {
  const today = useMemo(() => todayUtc(), []);
  const [preset, setPreset] = useState<RangePreset>("30d");
  const [custom, setCustom] = useState<DateRange>(() => presetRange("30d", today));
  const [framework, setFramework] = useState("");
  const [history, setHistory] = useState<PostureHistory | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [active, setActive] = useState<number | null>(null);
  const [width, setWidth] = useState(720);
  const wrapRef = useRef<HTMLDivElement | null>(null);

  const range: DateRange = useMemo(
    () => (preset === "custom" ? custom : presetRange(preset, today)),
    [preset, custom, today]
  );
  const problem = rangeError(range);

  useEffect(() => {
    if (problem) return;
    let cancelled = false;
    setLoading(true);
    setError(null);
    api
      .postureHistory(range)
      .then((res) => {
        if (!cancelled) setHistory(res);
      })
      .catch((err) => {
        if (!cancelled) setError(err instanceof Error ? err.message : t("trend.loadFailed"));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [range, problem, refreshKey]);

  useLayoutEffect(() => {
    const node = wrapRef.current;
    if (!node) return;
    const measure = () => setWidth(Math.max(320, Math.round(node.clientWidth)));
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(node);
    return () => observer.disconnect();
  }, []);

  // A framework that disappears from the list (pack removed) must not stay selected.
  useEffect(() => {
    if (framework && !frameworks.includes(framework)) setFramework("");
  }, [framework, frameworks]);

  const series = useMemo(() => trendSeries(history, framework), [history, framework]);
  const area = useMemo(
    () => ({
      left: MARGIN.left,
      right: width - MARGIN.right,
      top: MARGIN.top,
      bottom: CHART_HEIGHT - MARGIN.bottom,
    }),
    [width]
  );
  const plotted = useMemo(() => plotPoints(series, range, area), [series, range, area]);
  const ticks = useMemo(() => axisDates(range, width < 520 ? 3 : 5), [range, width]);
  const tickPoints = useMemo(
    () =>
      plotPoints(
        ticks.map((date) => ({ date, score: 0, pass: 0, total: 0 })),
        range,
        area
      ),
    [ticks, range, area]
  );
  const change = scoreChange(series);
  const last = plotted[plotted.length - 1];
  const current = active !== null ? plotted[active] : undefined;
  const seriesName = framework || t("trend.allFrameworks");

  useEffect(() => {
    setActive(null);
  }, [series]);

  const handlePointer = (event: React.PointerEvent<SVGRectElement>) => {
    const box = event.currentTarget.ownerSVGElement?.getBoundingClientRect();
    if (!box) return;
    const index = nearestIndex(plotted, event.clientX - box.left);
    setActive(index >= 0 ? index : null);
  };

  const handleKey = (event: React.KeyboardEvent<SVGSVGElement>) => {
    if (plotted.length === 0) return;
    if (event.key === "ArrowRight" || event.key === "ArrowLeft") {
      event.preventDefault();
      const step = event.key === "ArrowRight" ? 1 : -1;
      const start = active ?? (step > 0 ? -1 : plotted.length);
      setActive(Math.min(Math.max(start + step, 0), plotted.length - 1));
    } else if (event.key === "Home") {
      event.preventDefault();
      setActive(0);
    } else if (event.key === "End") {
      event.preventDefault();
      setActive(plotted.length - 1);
    } else if (event.key === "Escape") {
      setActive(null);
    }
  };

  const summary =
    series.length === 0
      ? t("trend.empty")
      : `${seriesName}: ${formatScore(series[series.length - 1].score)} ${t("trend.onDate")} ${shortDate(
          series[series.length - 1].date,
          true
        )}. ${series.length} ${t(series.length === 1 ? "trend.dayRecorded" : "trend.daysRecorded")}.`;

  const TrendIcon = change === null || change === 0 ? Minus : change > 0 ? TrendingUp : TrendingDown;

  return (
    <section className="rounded-2xl border border-slate-200/80 bg-white p-6 shadow-card">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-base font-bold tracking-tight text-navy-900">{t("trend.title")}</h2>
          <p className="text-xs text-slate-500">{t("trend.subtitle")}</p>
        </div>
        {change !== null && (
          <div className="flex items-center gap-1.5 rounded-full border border-slate-200 bg-slate-50 px-3 py-1 text-xs text-slate-600">
            <TrendIcon className="h-3.5 w-3.5 text-slate-500" aria-hidden="true" />
            <span className="font-bold tabular-nums text-navy-900">
              {change > 0 ? "+" : ""}
              {change}
            </span>
            <span>
              {t("trend.pointsSince")} {shortDate(series[0].date)}
            </span>
          </div>
        )}
      </div>

      <div className="mt-4 flex flex-wrap items-center gap-3">
        <div
          role="group"
          aria-label={t("trend.rangeLabel")}
          className="inline-flex rounded-xl border border-slate-300 bg-slate-50 p-0.5 text-xs font-semibold"
        >
          {PRESETS.map((option) => (
            <button
              key={option}
              type="button"
              aria-pressed={preset === option}
              onClick={() => {
                if (option === "custom" && preset !== "custom") setCustom(range);
                setPreset(option);
              }}
              className={
                preset === option
                  ? "rounded-[10px] bg-navy-700 px-3 py-1.5 text-white shadow-sm"
                  : "rounded-[10px] px-3 py-1.5 text-navy-800 transition hover:bg-white"
              }
            >
              {t(`trend.range.${option}`)}
            </button>
          ))}
        </div>
        {preset === "custom" && (
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-600">
            <label className="flex items-center gap-1.5">
              {t("trend.from")}
              <input
                type="date"
                value={custom.from}
                max={custom.to || today}
                onChange={(e) => setCustom((prev) => ({ ...prev, from: e.target.value }))}
                className="rounded-lg border border-slate-300 bg-white px-2 py-1.5 text-xs text-navy-900 shadow-2xs"
              />
            </label>
            <label className="flex items-center gap-1.5">
              {t("trend.to")}
              <input
                type="date"
                value={custom.to}
                min={custom.from}
                max={today}
                onChange={(e) => setCustom((prev) => ({ ...prev, to: e.target.value }))}
                className="rounded-lg border border-slate-300 bg-white px-2 py-1.5 text-xs text-navy-900 shadow-2xs"
              />
            </label>
          </div>
        )}
        <select
          aria-label={t("trend.frameworkLabel")}
          value={framework}
          onChange={(e) => setFramework(e.target.value)}
          className="ml-auto rounded-xl border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-navy-800 shadow-2xs"
        >
          <option value="">{t("trend.allFrameworks")}</option>
          {frameworks.map((fw) => (
            <option key={fw} value={fw}>
              {fw}
            </option>
          ))}
        </select>
      </div>

      {problem && (
        <p role="alert" className="mt-3 text-xs font-medium text-rose-700">
          {t(`trend.rangeError.${problem}`)}
        </p>
      )}
      {error && (
        <p role="alert" className="mt-3 text-xs font-medium text-rose-700">
          {error}
        </p>
      )}

      <div ref={wrapRef} className="relative mt-4">
        <svg
          width={width}
          height={CHART_HEIGHT}
          role="img"
          aria-label={`${t("trend.title")}. ${summary}`}
          tabIndex={plotted.length > 0 ? 0 : -1}
          onKeyDown={handleKey}
          onBlur={() => setActive(null)}
          className="block max-w-full rounded-lg text-navy-500 focus-visible:outline focus-visible:outline-2 focus-visible:outline-navy-400"
        >
          {GRID_VALUES.map((value) => {
            const y = area.bottom - (value / 100) * (area.bottom - area.top);
            return (
              <g key={value}>
                <line x1={area.left} x2={area.right} y1={y} y2={y} className="stroke-slate-200" strokeWidth={1} />
                <text x={area.left - 8} y={y + 3.5} textAnchor="end" className="fill-slate-500 text-[11px] tabular-nums">
                  {value}%
                </text>
              </g>
            );
          })}
          {tickPoints.map((tick, i) => (
            <text
              key={tick.date}
              x={tick.x}
              y={CHART_HEIGHT - 8}
              textAnchor={
                i === tickPoints.length - 1 && tickPoints.length > 1
                  ? "end"
                  : tick.x - area.left < 24
                    ? "start"
                    : "middle"
              }
              className="fill-slate-500 text-[11px]"
            >
              {shortDate(tick.date)}
            </text>
          ))}

          {plotted.length > 1 && (
            <>
              <path d={areaPath(plotted, area.bottom)} fill="currentColor" opacity={0.08} />
              <path
                d={linePath(plotted)}
                fill="none"
                stroke="currentColor"
                strokeWidth={2}
                strokeLinejoin="round"
                strokeLinecap="round"
              />
            </>
          )}
          {current && (
            <line
              x1={current.x}
              x2={current.x}
              y1={area.top}
              y2={area.bottom}
              className="stroke-slate-400"
              strokeWidth={1}
            />
          )}
          {plotted.map((p, i) => {
            const isActive = i === active;
            if (!isActive && plotted.length > MAX_VISIBLE_MARKERS && i !== plotted.length - 1) return null;
            return (
              <circle
                key={p.date}
                cx={p.x}
                cy={p.y}
                r={isActive ? 5.5 : 4}
                fill="currentColor"
                stroke="#ffffff"
                strokeWidth={2}
              />
            );
          })}
          {last && active === null && (
            <text
              x={last.x + 9}
              y={Math.max(last.y + 4, area.top + 10)}
              className="fill-navy-900 text-[12px] font-bold tabular-nums"
            >
              {formatScore(last.score)}
            </text>
          )}
          {plotted.length > 0 && (
            <rect
              x={area.left}
              y={area.top}
              width={Math.max(area.right - area.left, 0)}
              height={area.bottom - area.top}
              fill="transparent"
              onPointerMove={handlePointer}
              onPointerDown={handlePointer}
              onPointerLeave={() => setActive(null)}
            />
          )}
        </svg>

        {current && (
          <div
            role="status"
            className="pointer-events-none absolute z-10 w-max max-w-[220px] rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs shadow-lg"
            style={{
              top: Math.max(current.y - 74, 0),
              ...(current.x > width / 2 ? { right: width - current.x + 12 } : { left: current.x + 12 }),
            }}
          >
            <div className="flex items-center gap-1.5">
              <span className="inline-block h-0.5 w-3 rounded bg-navy-500" aria-hidden="true" />
              <span className="text-sm font-bold tabular-nums text-navy-900">{formatScore(current.score)}</span>
            </div>
            <div className="mt-0.5 tabular-nums text-slate-600">
              {current.pass} {t("trend.of")} {current.total} {t("trend.controlsPassing")}
            </div>
            <div className="mt-0.5 text-slate-500">
              {seriesName} · {shortDate(current.date, true)}
            </div>
          </div>
        )}

        {!loading && !error && !problem && plotted.length === 0 && (
          <div className="absolute inset-0 flex items-center justify-center px-12 text-center text-sm font-medium text-slate-500">
            {t("trend.empty")}
          </div>
        )}
      </div>

      {plotted.length === 1 && <p className="mt-2 text-xs text-slate-500">{t("trend.singlePoint")}</p>}

      {series.length > 0 && (
        <details className="mt-3 text-xs">
          <summary className="cursor-pointer font-semibold text-navy-700">{t("trend.tableToggle")}</summary>
          <div className="mt-2 max-h-56 overflow-auto rounded-xl border border-slate-200">
            <table className="w-full text-left tabular-nums">
              <caption className="sr-only">
                {t("trend.title")} — {seriesName}
              </caption>
              <thead className="sticky top-0 bg-slate-50 text-[11px] uppercase tracking-wider text-slate-600">
                <tr>
                  <th scope="col" className="px-3 py-2 font-bold">
                    {t("trend.colDate")}
                  </th>
                  <th scope="col" className="px-3 py-2 font-bold">
                    {t("trend.colScore")}
                  </th>
                  <th scope="col" className="px-3 py-2 font-bold">
                    {t("trend.colPassing")}
                  </th>
                  <th scope="col" className="px-3 py-2 font-bold">
                    {t("trend.colControls")}
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 text-slate-700">
                {series
                  .slice()
                  .reverse()
                  .map((p) => (
                    <tr key={p.date}>
                      <td className="px-3 py-1.5">{shortDate(p.date, true)}</td>
                      <td className="px-3 py-1.5 font-semibold text-navy-900">{formatScore(p.score)}</td>
                      <td className="px-3 py-1.5">{p.pass}</td>
                      <td className="px-3 py-1.5">{p.total}</td>
                    </tr>
                  ))}
              </tbody>
            </table>
          </div>
        </details>
      )}
    </section>
  );
}
