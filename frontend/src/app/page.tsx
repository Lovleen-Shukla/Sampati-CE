"use client";

import React, { useEffect, useRef, useState } from "react";
import { currentLocale, formatDateTime } from "@/i18n/locale";
import Link from "next/link";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  ArrowUpRight,
  CheckCircle2,
  FileSpreadsheet,
  FileText,
  HelpCircle,
  Layers,
  Loader2,
  PlugZap,
  RefreshCw,
  Rocket,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { AppShell } from "@/components/AppShell";
import { PostureRing } from "@/components/PostureRing";
import { PostureTrend } from "@/components/PostureTrend";
import { t } from "@/i18n";
import { api, exportAndDownload } from "@/lib/api-client";
import {
  commonControlPosture,
  overviewCommonControlPosture,
  type CommonControlPosture,
} from "@/lib/common-controls";
import { useAuth } from "@/lib/auth-context";
import type { Overview } from "@/lib/openapi.types";

export default function OverviewPage() {
  const { hasRole, demo } = useAuth();
  const [data, setData] = useState<Overview | null>(null);
  const [running, setRunning] = useState(false);
  const [trendRefresh, setTrendRefresh] = useState(0);
  const [exportingKey, setExportingKey] = useState<string | null>(null);
  const [exportNotice, setExportNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  // Common-control posture is a separate headline number: counted once per
  // real control, never blended with the per-framework posture below.
  const [ccPosture, setCcPosture] = useState<CommonControlPosture | null>(null);
  const [ccUnavailable, setCcUnavailable] = useState(false);
  const exportInFlightRef = useRef(false);

  const load = async () => {
    try {
      setError(null);
      const overview = await api.overview();
      setData(overview);
      const embedded = overviewCommonControlPosture(overview);
      if (embedded) {
        setCcPosture(embedded);
        setCcUnavailable(false);
      } else {
        // Older servers do not embed it in the overview payload; derive the
        // same headline from the common-controls list. If that endpoint is
        // absent too, the headline degrades to a plain note.
        try {
          setCcPosture(commonControlPosture(await api.listCommonControls()));
          setCcUnavailable(false);
        } catch {
          setCcPosture(null);
          setCcUnavailable(true);
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : t("overview.loadFailed"));
    }
  };

  useEffect(() => {
    load();
  }, []);

  const handleEvaluate = async () => {
    setRunning(true);
    setError(null);
    try {
      await api.evaluateAll();
      await load();
      setTrendRefresh((n) => n + 1);
    } catch (err) {
      setError(err instanceof Error ? err.message : t("overview.evaluationFailed"));
    } finally {
      setRunning(false);
    }
  };

  const handleFrameworkExport = async (framework: string, format: "pdf" | "csv") => {
    if (exportInFlightRef.current) return;
    exportInFlightRef.current = true;
    const key = `${framework}:${format}`;
    setExportingKey(key);
    setError(null);
    setExportNotice(null);
    try {
      const { record, filename } = await exportAndDownload({ format, framework });
      setExportNotice(
        t("exports.downloadNotice").replace(/\{(filename|count|rows|checksum)\}/g, (_, name: string) => {
          const values: Record<string, string> = {
            filename: String(filename),
            count: String(record.row_count),
            rows: String(record.row_count === 1 ? t("exports.row") : t("exports.rows")),
            checksum: String(record.checksum.slice(0, 12)),
          };
          return values[name];
        })
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : t("overview.exportFailed").replace(/\{(framework|format)\}/g, (_, name: string) => {
        const values: Record<string, string> = {
          framework: String(framework),
          format: String(format.toUpperCase()),
        };
        return values[name];
      }));
    } finally {
      exportInFlightRef.current = false;
      setExportingKey(null);
    }
  };

  const passingControls = data
    ? data.frameworks.reduce((acc, fw) => acc + fw.pass_count, 0)
    : 0;
  const totalSeverity = data
    ? Object.values(data.severity_counts).reduce((a, b) => a + b, 0)
    : 0;

  // The demo workspace has no platform plugin on purpose; the setup checklist does not apply.
  const hasCompliance =
    data !== null && (data.total_controls > 0 || (data.plugin_counts.installed_compliance || 0) > 0);
  const hasPlatform =
    data !== null &&
    ((data.plugin_counts.total || 0) > 0 || (data.plugin_counts.installed_platform || 0) > 0);
  const needsSetup = !demo && data !== null && (!hasCompliance || !hasPlatform);

  return (
    <AppShell>
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="text-2xl font-extrabold tracking-tight text-navy-900">
              {t("overview.title")}
            </h1>
            {data && (
              <span className="inline-flex items-center gap-1.5 rounded-full border border-navy-200 bg-white px-3 py-0.5 text-xs font-semibold text-navy-700 shadow-2xs">
                <span className="h-1.5 w-1.5 rounded-full bg-saffron-400" aria-hidden="true" />
                {data.organization_name} · {data.entity_name}
              </span>
            )}
          </div>
          <p className="mt-1 text-sm text-slate-600">{t("overview.subtitle")}</p>
        </div>
        {hasRole("editor") && (
          <button
            type="button"
            disabled={running}
            aria-busy={running}
            onClick={handleEvaluate}
            className="inline-flex items-center gap-2 rounded-xl bg-navy-600 px-4 py-2.5 text-sm font-semibold text-white shadow-sm transition hover:bg-navy-700 disabled:opacity-60"
          >
            <RefreshCw className={`h-4 w-4 ${running ? "animate-spin" : ""}`} aria-hidden="true" />
            {t("overview.runEvaluation")}
          </button>
        )}
      </div>

      {exportNotice && (
        <div
          role="status"
          aria-live="polite"
          className="mt-4 flex items-center gap-2 rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-900"
        >
          <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-600" aria-hidden="true" />
          <span>{exportNotice}</span>
        </div>
      )}

      {error && (
        <div
          role="alert"
          className="mt-4 rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-800"
        >
          {error}
        </div>
      )}

      {needsSetup && (
        <section className="mt-5 rounded-2xl border border-saffron-300/80 bg-gradient-to-r from-navy-900 via-navy-800 to-navy-900 p-5 text-white shadow-card">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-saffron-400 text-navy-950">
                <Rocket className="h-4 w-4" aria-hidden="true" />
              </div>
              <div>
                <h2 className="text-sm font-bold tracking-tight text-white">
                  {t("overview.setupChecklist")}
                </h2>
                <p className="text-xs text-navy-200">
                  {t("overview.setupInstructions")}
                </p>
              </div>
            </div>
            <Link
              href="/plugins#marketplace"
              className="inline-flex items-center gap-1.5 rounded-xl bg-saffron-400 px-3.5 py-2 text-xs font-bold text-navy-950 shadow-sm transition hover:bg-saffron-300"
            >
              {t("overview.openMarketplace")}
              <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
            </Link>
          </div>

          <div className="mt-4 grid gap-3 sm:grid-cols-3">
            <SetupStep
              done={true}
              step={t("overview.setupStepOne")}
              title={t("overview.workspaceReady")}
              desc={t("overview.organizationInitialized").replace("{organization}", () => String(data.organization_name))}
            />
            <SetupStep
              done={hasCompliance}
              step={t("overview.setupStepTwo")}
              title={t("overview.installCompliancePack")}
              desc={
                hasCompliance
                  ? t("overview.activeControls").replace("{count}", () => String(data.total_controls))
                  : t("overview.installFromMarketplace")
              }
              href="/plugins?tab=compliance#marketplace"
            />
            <SetupStep
              done={hasPlatform}
              step={t("overview.setupStepThree")}
              title={t("overview.connectPlatform")}
              desc={
                hasPlatform
                  ? t("overview.installedPlatforms").replace("{count}", () => String(data.plugin_counts.installed_platform || data.plugin_counts.total))
                  : t("overview.installAndConnect")
              }
              href="/plugins?tab=platform#marketplace"
            />
          </div>
        </section>
      )}

      {!data && !error && (
        <div role="status" aria-live="polite" className="mt-6 grid gap-5 lg:grid-cols-12">
          <span className="sr-only">{t("overview.loading")}</span>
          <div className="h-44 animate-pulse rounded-2xl bg-white lg:col-span-5" />
          <div className="grid grid-cols-2 gap-4 sm:grid-cols-4 lg:col-span-7">
            {Array.from({ length: 8 }).map((_, i) => (
              <div key={i} className="h-24 animate-pulse rounded-2xl bg-white" />
            ))}
          </div>
        </div>
      )}

      {data && (
        <div className="mt-6 space-y-6">
          <section
            aria-label={t("overview.commonControlPosture")}
            className="rounded-2xl border border-slate-200/80 border-l-4 border-l-saffron-400 bg-white p-6 shadow-card"
          >
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div className="min-w-0">
                <h2 className="text-base font-bold tracking-tight text-navy-900">
                  {t("overview.commonControlPosture")}
                </h2>
                <p className="mt-0.5 max-w-xl text-xs leading-relaxed text-slate-500">
                  {t("overview.commonControlPostureNote")}
                </p>
              </div>
              <Link
                href="/common-controls"
                className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-lg border border-navy-200 bg-navy-50 px-2.5 py-1 text-xs font-semibold text-navy-700 transition hover:bg-navy-100"
              >
                {t("overview.viewCommonControls")}
                <ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />
              </Link>
            </div>
            {ccPosture && ccPosture.total > 0 ? (
              <div className="mt-4 flex flex-wrap items-end gap-x-8 gap-y-3">
                <div>
                  <span className="tabular-nums text-4xl font-extrabold tracking-tight text-navy-900">
                    {ccPosture.score.toFixed(0)}%
                  </span>
                  <span className="ml-2 text-xs font-semibold text-slate-600">
                    {ccPosture.pass} {t("trend.of")} {ccPosture.total} {t("overview.commonControlsPassing")}
                  </span>
                </div>
                <dl className="flex flex-wrap gap-x-5 gap-y-1 text-xs font-medium">
                  <div className="flex items-center gap-1.5">
                    <span className="h-2 w-2 rounded-full bg-emerald-500" aria-hidden="true" />
                    <dt className="text-emerald-700">{t("status.pass")}</dt>
                    <dd className="tabular-nums font-bold text-navy-900">{ccPosture.pass}</dd>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <span className="h-2 w-2 rounded-full bg-rose-500" aria-hidden="true" />
                    <dt className="text-rose-700">{t("status.fail")}</dt>
                    <dd className="tabular-nums font-bold text-navy-900">{ccPosture.fail}</dd>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <span className="h-2 w-2 rounded-full bg-amber-400" aria-hidden="true" />
                    <dt className="text-amber-700">{t("status.partial")}</dt>
                    <dd className="tabular-nums font-bold text-navy-900">{ccPosture.partial}</dd>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <span className="h-2 w-2 rounded-full bg-slate-400" aria-hidden="true" />
                    <dt className="text-slate-600">{t("status.unknown")}</dt>
                    <dd className="tabular-nums font-bold text-navy-900">{ccPosture.unknown}</dd>
                  </div>
                </dl>
              </div>
            ) : (
              <p className="mt-3 text-sm text-slate-500">
                {ccUnavailable
                  ? t("overview.commonControlsUnavailable")
                  : t("commonControls.empty")}
              </p>
            )}
          </section>
          <div className="grid gap-5 lg:grid-cols-12">
            <div className="min-w-0 rounded-2xl border border-slate-200/80 bg-white p-6 shadow-card lg:col-span-5">
              <PostureRing
                score={data.overall_posture_score}
                label={t("overview.frameworkRowPosture")}
                passingControls={passingControls}
                totalControls={data.total_controls}
              />
            </div>

            <div className="grid grid-cols-2 gap-3.5 sm:grid-cols-4 lg:col-span-7">
              <MetricCard
                label={t("overview.controls")}
                value={data.total_controls}
                tone="navy"
                icon={<Layers className="h-3.5 w-3.5" aria-hidden="true" />}
                href="/controls"
              />
              <MetricCard
                label={t("overview.passing")}
                value={data.status_counts.pass || 0}
                tone="emerald"
                icon={<CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />}
                href="/findings?status=pass"
              />
              <MetricCard
                label={t("overview.failing")}
                value={data.status_counts.fail || 0}
                tone="red"
                icon={<ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />}
                href="/findings?status=fail"
              />
              <MetricCard
                label={t("status.unknown")}
                value={data.status_counts.unknown || 0}
                tone="slate"
                icon={<HelpCircle className="h-3.5 w-3.5" aria-hidden="true" />}
                href="/findings?status=unknown"
              />
              <MetricCard
                label={t("status.partial")}
                value={data.status_counts.partial || 0}
                tone="amber"
                icon={<AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />}
                href="/findings?status=partial"
              />
              <MetricCard
                label={t("overview.platforms")}
                value={data.plugin_counts.total || 0}
                tone="navy"
                icon={<PlugZap className="h-3.5 w-3.5" aria-hidden="true" />}
                href="/plugins"
              />
              <MetricCard
                label={t("overview.healthy")}
                value={data.plugin_counts.healthy || 0}
                tone="emerald"
                icon={<ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />}
                href="/plugins"
              />
              <MetricCard
                label={t("overview.degraded")}
                value={
                  (data.plugin_counts.degraded || 0) +
                  (data.plugin_counts.partial || 0) +
                  (data.plugin_counts.error || 0)
                }
                tone="red"
                icon={<Activity className="h-3.5 w-3.5" aria-hidden="true" />}
                href="/plugins"
              />
            </div>
          </div>

          {data.total_controls > 0 && (
            <PostureTrend
              frameworks={Array.from(new Set(data.frameworks.map((fw) => fw.framework)))}
              refreshKey={trendRefresh}
            />
          )}

          <div className="grid gap-6 lg:grid-cols-12">
            <section className="rounded-2xl border border-slate-200/80 bg-white p-6 shadow-card lg:col-span-7">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 className="text-base font-bold tracking-tight text-navy-900">
                    {t("overview.frameworks")}
                  </h2>
                  <p className="mt-0.5 text-xs text-slate-500">
                    {t("overview.frameworkProgressNote")}
                  </p>
                </div>
                <Link
                  href="/findings"
                  className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-lg border border-navy-200 bg-navy-50 px-2.5 py-1 text-xs font-semibold text-navy-700 transition hover:bg-navy-100"
                >
                  {t("overview.viewFindings")}
                  <ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />
                </Link>
              </div>

              {data.frameworks.length === 0 ? (
                <div className="mt-4 rounded-xl border border-dashed border-slate-200 bg-slate-50 p-5 text-sm text-slate-500">
                  {t("overview.noFrameworks")}{" "}
                  <Link href="/plugins?tab=compliance#marketplace" className="font-semibold text-navy-700 underline">
                    {t("overview.installCompliancePlugin")}
                  </Link>
                </div>
              ) : (
                <div className="mt-4 space-y-4">
                  {data.frameworks.map((fw) => {
                    const total = Math.max(1, fw.control_count);
                    const pPct = (fw.pass_count / total) * 100;
                    const fPct = (fw.fail_count / total) * 100;
                    const parPct = (fw.partial_count / total) * 100;
                    const uPct = (fw.unknown_count / total) * 100;

                    return (
                      <div
                        key={fw.framework}
                        className="rounded-xl border border-slate-200/80 bg-slate-50/40 p-4 transition hover:border-navy-200 hover:bg-white"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2">
                            <span className="font-bold text-navy-900">{fw.framework}</span>
                            <span className="rounded bg-slate-200/70 px-1.5 py-0.5 font-mono text-[11px] font-medium text-slate-600">
                              v{fw.framework_version}
                            </span>
                          </div>
                          <span className="tabular-nums whitespace-nowrap text-sm font-bold text-navy-800">
                            {fw.posture_score.toFixed(1)}% ({fw.pass_count}/{fw.control_count} {t("overview.passingSuffix")}
                          </span>
                        </div>

                        <div
                          role="img"
                          aria-label={t("overview.frameworkBreakdown").replace(/\{(framework|pass|fail|partial|unknown|total)\}/g, (_, name: string) => {
                            const values: Record<string, string> = {
                              framework: String(fw.framework),
                              pass: String(fw.pass_count),
                              fail: String(fw.fail_count),
                              partial: String(fw.partial_count),
                              unknown: String(fw.unknown_count),
                              total: String(fw.control_count),
                            };
                            return values[name];
                          })}
                          className="mt-2.5 flex h-2.5 w-full overflow-hidden rounded-full bg-slate-200"
                        >
                          {pPct > 0 && (
                            <div
                              className="h-full bg-emerald-500 transition-all"
                              style={{ width: `${pPct}%` }}
                              title={t("overview.passCount").replace("{count}", () => String(fw.pass_count))}
                            />
                          )}
                          {fPct > 0 && (
                            <div
                              className="h-full bg-rose-500 transition-all"
                              style={{ width: `${fPct}%` }}
                              title={t("overview.failCount").replace("{count}", () => String(fw.fail_count))}
                            />
                          )}
                          {parPct > 0 && (
                            <div
                              className="h-full bg-amber-400 transition-all"
                              style={{ width: `${parPct}%` }}
                              title={t("overview.partialCount").replace("{count}", () => String(fw.partial_count))}
                            />
                          )}
                          {uPct > 0 && (
                            <div
                              className="h-full bg-slate-400 transition-all"
                              style={{ width: `${uPct}%` }}
                              title={t("overview.unknownCount").replace("{count}", () => String(fw.unknown_count))}
                            />
                          )}
                        </div>

                        <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 text-xs font-medium">
                          <div className="flex flex-wrap gap-3">
                            <span className="inline-flex items-center gap-1.5 text-emerald-700">
                              <span className="h-2 w-2 rounded-full bg-emerald-500" aria-hidden="true" />
                              {t("overview.passLabel")} <strong className="tabular-nums">{fw.pass_count}</strong>
                            </span>
                            <span className="inline-flex items-center gap-1.5 text-rose-700">
                              <span className="h-2 w-2 rounded-full bg-rose-500" aria-hidden="true" />
                              {t("overview.failLabel")} <strong className="tabular-nums">{fw.fail_count}</strong>
                            </span>
                            <span className="inline-flex items-center gap-1.5 text-amber-700">
                              <span className="h-2 w-2 rounded-full bg-amber-400" aria-hidden="true" />
                              {t("overview.partialLabel")} <strong className="tabular-nums">{fw.partial_count}</strong>
                            </span>
                            <span className="inline-flex items-center gap-1.5 text-slate-600">
                              <span className="h-2 w-2 rounded-full bg-slate-400" aria-hidden="true" />
                              {t("overview.unknownLabel")} <strong className="tabular-nums">{fw.unknown_count}</strong>
                            </span>
                          </div>
                          <div className="flex items-center gap-1.5">
                            <button
                              type="button"
                              disabled={exportingKey !== null}
                              aria-busy={exportingKey === `${fw.framework}:pdf`}
                              aria-label={t("overview.exportPdfLabel").replace("{framework}", () => String(fw.framework))}
                              onClick={() => handleFrameworkExport(fw.framework, "pdf")}
                              className="inline-flex items-center gap-1 rounded-lg border border-navy-200 bg-white px-2 py-1 text-[11px] font-semibold text-navy-700 transition hover:bg-navy-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-navy-600 focus-visible:ring-offset-1 disabled:opacity-60"
                            >
                              {exportingKey === `${fw.framework}:pdf` ? (
                                <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />
                              ) : (
                                <FileText className="h-3 w-3 text-rose-600" aria-hidden="true" />
                              )}
                              PDF
                            </button>
                            <button
                              type="button"
                              disabled={exportingKey !== null}
                              aria-busy={exportingKey === `${fw.framework}:csv`}
                              aria-label={t("overview.exportCsvLabel").replace("{framework}", () => String(fw.framework))}
                              onClick={() => handleFrameworkExport(fw.framework, "csv")}
                              className="inline-flex items-center gap-1 rounded-lg border border-navy-200 bg-white px-2 py-1 text-[11px] font-semibold text-navy-700 transition hover:bg-navy-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-navy-600 focus-visible:ring-offset-1 disabled:opacity-60"
                            >
                              {exportingKey === `${fw.framework}:csv` ? (
                                <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />
                              ) : (
                                <FileSpreadsheet className="h-3 w-3 text-emerald-600" aria-hidden="true" />
                              )}
                              CSV
                            </button>
                          </div>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </section>

            <section className="rounded-2xl border border-slate-200/80 bg-white p-6 shadow-card lg:col-span-5">
              <h2 className="text-base font-bold tracking-tight text-navy-900">
                {t("overview.severityHeading")}
              </h2>
              <p className="mt-0.5 text-xs text-slate-500">
                {t("overview.severityDistributionPrefix")} {data.total_findings} {t("overview.severityDistributionSuffix")}
              </p>

              <div className="mt-4 space-y-3">
                {(
                  [
                    { key: "critical", label: t("findings.severity.critical"), bar: "bg-rose-700", pill: "text-rose-800 bg-rose-50" },
                    { key: "high", label: t("findings.severity.high"), bar: "bg-saffron-500", pill: "text-saffron-700 bg-saffron-50" },
                    { key: "medium", label: t("findings.severity.medium"), bar: "bg-navy-500", pill: "text-navy-700 bg-navy-50" },
                    { key: "low", label: t("findings.severity.low"), bar: "bg-slate-400", pill: "text-slate-700 bg-slate-100" },
                  ] as const
                ).map((item) => {
                  const count = data.severity_counts[item.key] || 0;
                  const pct = totalSeverity > 0 ? (count / totalSeverity) * 100 : 0;
                  return (
                    <Link
                      key={item.key}
                      href={`/findings?severity=${item.key}`}
                      className="block rounded-lg p-1.5 transition hover:bg-slate-50"
                    >
                      <div className="flex items-center justify-between text-xs font-semibold">
                        <span className={`rounded px-2 py-0.5 ${item.pill}`}>{item.label}</span>
                        <span className="tabular-nums text-navy-900">{count}</span>
                      </div>
                      <div className="mt-1.5 h-2 w-full overflow-hidden rounded-full bg-slate-100">
                        <div
                          className={`h-full rounded-full ${item.bar} transition-all duration-500`}
                          style={{ width: `${pct}%` }}
                        />
                      </div>
                    </Link>
                  );
                })}
              </div>
            </section>
          </div>

          <section className="rounded-2xl border border-slate-200/80 bg-white p-6 shadow-card">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="text-base font-bold tracking-tight text-navy-900">
                  {t("overview.recentActivity")}
                </h2>
                <p className="mt-0.5 text-xs text-slate-500">
                  {t("overview.auditTrailNote")}
                </p>
              </div>
              <Link
                href="/settings"
                className="inline-flex items-center gap-1 whitespace-nowrap rounded-lg border border-navy-200 bg-navy-50 px-2.5 py-1 text-xs font-semibold text-navy-700 transition hover:bg-navy-100"
              >
                {t("overview.fullAuditLog")}
                <ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />
              </Link>
            </div>
            {data.recent_audit_events.length === 0 ? (
              <p className="mt-3 text-xs text-slate-500">{t("overview.noAuditEvents")}</p>
            ) : (
              <ul className="mt-3 divide-y divide-slate-100">
                {data.recent_audit_events.map((ev) => (
                  <li
                    key={ev.id}
                    className="flex flex-wrap items-center justify-between gap-2 py-2.5 text-xs"
                  >
                    <div className="flex flex-wrap items-center gap-2">
                      <code className="rounded-md border border-navy-200/70 bg-navy-50 px-2 py-0.5 font-mono font-semibold text-navy-700">
                        {ev.action}
                      </code>
                      <span className="text-slate-500">{t("reviewQueue.resolvedBy")}</span>
                      <span className="font-medium text-navy-900">{ev.actor}</span>
                    </div>
                    <span className="tabular-nums text-slate-500">
                      {formatDateTime(currentLocale(), ev.at)}
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </section>
        </div>
      )}
    </AppShell>
  );
}

function SetupStep({
  done,
  step,
  title,
  desc,
  href,
}: {
  done: boolean;
  step: string;
  title: string;
  desc: string;
  href?: string;
}) {
  const inner = (
    <div
      className={`h-full rounded-xl border p-3.5 transition ${
        done
          ? "border-emerald-400/30 bg-emerald-500/10"
          : "border-white/15 bg-white/5 hover:border-saffron-400/60 hover:bg-white/10"
      }`}
    >
      <div className="flex items-center justify-between">
        <span className="text-[10px] font-bold uppercase tracking-wider text-saffron-300">
          {step}
        </span>
        {done && <CheckCircle2 className="h-4 w-4 text-emerald-400" aria-hidden="true" />}
      </div>
      <div className="mt-1 text-xs font-bold text-white">{title}</div>
      <div className="mt-0.5 text-[11px] text-navy-200">{desc}</div>
    </div>
  );
  return href && !done ? <Link href={href}>{inner}</Link> : inner;
}

function MetricCard({
  label,
  value,
  tone,
  icon,
  href,
}: {
  label: string;
  value: number;
  tone: "navy" | "emerald" | "red" | "amber" | "slate";
  icon: React.ReactNode;
  href: string;
}) {
  const styles = {
    navy: "border-t-navy-600 text-navy-900 [&_.kpi-icon]:bg-navy-50 [&_.kpi-icon]:text-navy-700",
    emerald:
      "border-t-emerald-500 text-emerald-900 [&_.kpi-icon]:bg-emerald-50 [&_.kpi-icon]:text-emerald-700",
    red: "border-t-rose-500 text-rose-900 [&_.kpi-icon]:bg-rose-50 [&_.kpi-icon]:text-rose-700",
    amber:
      "border-t-saffron-400 text-amber-900 [&_.kpi-icon]:bg-saffron-50 [&_.kpi-icon]:text-saffron-600",
    slate:
      "border-t-slate-400 text-slate-900 [&_.kpi-icon]:bg-slate-100 [&_.kpi-icon]:text-slate-600",
  }[tone];

  return (
    <Link
      href={href}
      className={`group flex flex-col justify-between rounded-2xl border border-slate-200/80 border-t-4 bg-white p-4 shadow-card transition hover:-translate-y-0.5 hover:shadow-card-hover ${styles}`}
    >
      <div className="flex items-start justify-between gap-2">
        <span className="text-[11px] font-bold uppercase leading-tight tracking-wide text-slate-500">
          {label}
        </span>
        <div className="kpi-icon flex h-6 w-6 shrink-0 items-center justify-center rounded-lg transition group-hover:scale-105">
          {icon}
        </div>
      </div>
      <div className="tabular-nums mt-2 text-2xl font-extrabold tracking-tight">{value}</div>
    </Link>
  );
}
