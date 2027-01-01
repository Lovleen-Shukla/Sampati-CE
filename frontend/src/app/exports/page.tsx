"use client";

import React, { useEffect, useRef, useState } from "react";
import { currentLocale, formatDateTime } from "@/i18n/locale";
import {
  CheckCircle2,
  Download,
  FileJson,
  FileSpreadsheet,
  FileText,
  Loader2,
  ShieldCheck,
} from "lucide-react";
import { AppShell } from "@/components/AppShell";
import { CopyChip } from "@/components/CopyChip";
import { t } from "@/i18n";
import { api, downloadExportRecord, exportAndDownload } from "@/lib/api-client";
import type { ExportFormat, ExportPreview, ExportRecord, FrameworkSummary } from "@/lib/openapi.types";

function formatScopeLabel(scope: Record<string, unknown>): string {
  const fw = typeof scope?.framework === "string" && scope.framework.trim() ? scope.framework.trim() : t("findings.allFrameworks");
  const st = typeof scope?.status === "string" && scope.status.trim() ? scope.status.trim() : null;
  return st ? `${fw} · ${st}` : fw;
}

function formatBadgeClass(format: ExportFormat): string {
  switch (format) {
    case "pdf":
      return "bg-danger-soft text-danger-strong border border-danger-line/80";
    case "csv":
      return "bg-success-soft text-success-strong border border-success-line/80";
    default:
      return "bg-surface-muted text-primary border border-line/80";
  }
}

export default function ExportsPage() {
  const [exportsList, setExportsList] = useState<ExportRecord[]>([]);
  const [frameworks, setFrameworks] = useState<FrameworkSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [frameworkFilter, setFrameworkFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [activeFormat, setActiveFormat] = useState<ExportFormat | null>(null);
  const [downloadingId, setDownloadingId] = useState<string | null>(null);
  const [successMessage, setSuccessMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [preview, setPreview] = useState<ExportPreview | null>(null);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const defaultScopeAppliedRef = useRef(false);
  const inFlightRef = useRef(false);
  const downloadInFlightRef = useRef<string | null>(null);

  const load = async () => {
    try {
      const [expRows, fwRows] = await Promise.all([api.listExports(), api.listFrameworks()]);
      setExportsList(expRows);
      setFrameworks(fwRows);
    } catch (err) {
      setError(err instanceof Error ? err.message : t("exports.loadFailed"));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  // Sensible default scope: start with a single framework so the first
  // report is readable instead of hundreds of unknown rows across every
  // installed pack. All frameworks stays one selection away.
  useEffect(() => {
    if (defaultScopeAppliedRef.current || frameworks.length === 0) return;
    defaultScopeAppliedRef.current = true;
    setFrameworkFilter((current) => current || frameworks[0].framework);
  }, [frameworks]);

  useEffect(() => {
    let cancelled = false;
    setPreviewLoading(true);
    api
      .previewExport(frameworkFilter || undefined, statusFilter || undefined)
      .then((result) => {
        if (!cancelled) setPreview(result);
      })
      .catch(() => {
        if (!cancelled) setPreview(null);
      })
      .finally(() => {
        if (!cancelled) setPreviewLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [frameworkFilter, statusFilter]);

  const handleDelete = async (exp: ExportRecord) => {
    if (deletingId !== null) return;
    setDeletingId(exp.id);
    setError(null);
    setSuccessMessage(null);
    try {
      await api.deleteExport(exp.id);
      setExportsList((rows) => rows.filter((row) => row.id !== exp.id));
      setSuccessMessage(t("exports.deletedNotice"));
    } catch (err) {
      setError(err instanceof Error ? err.message : t("exports.downloadFailed"));
    } finally {
      setDeletingId(null);
    }
  };

  const handleQuickExport = async (format: ExportFormat) => {
    if (inFlightRef.current) return;
    inFlightRef.current = true;
    setActiveFormat(format);
    setError(null);
    setSuccessMessage(null);
    try {
      const { record, filename } = await exportAndDownload({
        format,
        framework: frameworkFilter || undefined,
        status: statusFilter || undefined,
      });
      setSuccessMessage(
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
      setError(err instanceof Error ? err.message : t("exports.exportFailed"));
    } finally {
      try {
        const expRows = await api.listExports();
        setExportsList(expRows);
      } catch {
        // Preserve any primary export/download error already surfaced above.
      }
      inFlightRef.current = false;
      setActiveFormat(null);
    }
  };

  const handleDownload = async (exp: ExportRecord) => {
    if (downloadInFlightRef.current !== null) return;
    downloadInFlightRef.current = exp.id;
    setDownloadingId(exp.id);
    setError(null);
    setSuccessMessage(null);
    try {
      const filename = await downloadExportRecord(exp);
      setSuccessMessage(t("exports.downloadedFileNotice").replace(/\{(filename|checksum)\}/g, (_, name: string) => {
        const values: Record<string, string> = {
          filename: String(filename),
          checksum: String(exp.checksum.slice(0, 12)),
        };
        return values[name];
      }));
    } catch (err) {
      setError(err instanceof Error ? err.message : t("exports.downloadFailed"));
    } finally {
      downloadInFlightRef.current = null;
      setDownloadingId(null);
    }
  };

  const busy = activeFormat !== null;

  return (
    <AppShell>
      <div>
        <h1 className="text-2xl font-extrabold tracking-tight text-primary">
          {t("exports.title")}
        </h1>
        <p className="mt-1 text-sm text-muted">{t("exports.subtitle")}</p>
      </div>

      <section
        aria-labelledby="quick-export-heading"
        className="mt-6 rounded-2xl border border-line bg-card p-5 shadow-card"
      >
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h2
              id="quick-export-heading"
              className="text-base font-bold tracking-tight text-primary"
            >
              {t("exports.quickExportTitle")}
            </h2>
            <p className="mt-0.5 text-xs text-muted">{t("exports.quickExportSubtitle")}</p>
          </div>
        </div>

        <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-12 lg:items-end">
          <div className="lg:col-span-4">
            <label
              htmlFor="export-framework"
              className="block text-xs font-semibold text-primary"
            >
              {t("exports.frameworkScopeLabel")}
            </label>
            <select
              id="export-framework"
              value={frameworkFilter}
              disabled={busy}
              onChange={(e) => setFrameworkFilter(e.target.value)}
              className="mt-1.5 w-full rounded-xl border border-line-strong bg-card px-3 py-2 text-xs font-semibold text-primary shadow-2xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-action focus-visible:ring-offset-2 disabled:opacity-60"
            >
              <option value="">{t("findings.allFrameworks")}</option>
              {frameworks.map((fw) => (
                <option key={`${fw.framework}-${fw.framework_version}`} value={fw.framework}>
                  {fw.framework} (v{fw.framework_version} · {fw.control_count} {t("exports.controlsSuffix")}
                </option>
              ))}
            </select>
          </div>

          <div className="lg:col-span-2">
            <label htmlFor="export-status" className="block text-xs font-semibold text-primary">
              {t("exports.statusScopeLabel")}
            </label>
            <select
              id="export-status"
              value={statusFilter}
              disabled={busy}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="mt-1.5 w-full rounded-xl border border-line-strong bg-card px-3 py-2 text-xs font-semibold text-primary shadow-2xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-action focus-visible:ring-offset-2 disabled:opacity-60"
            >
              <option value="">{t("findings.allStatuses")}</option>
              <option value="pass">{t("exports.passOnly")}</option>
              <option value="fail">{t("exports.failOnly")}</option>
              <option value="partial">{t("exports.partialOnly")}</option>
              <option value="unknown">{t("exports.unknownOnly")}</option>
            </select>
          </div>

          <div className="flex flex-wrap items-center gap-2 sm:col-span-2 lg:col-span-6 lg:justify-end">
            <button
              type="button"
              disabled={busy || preview?.row_count === 0}
              aria-busy={activeFormat === "pdf"}
              onClick={() => handleQuickExport("pdf")}
              className="inline-flex items-center gap-2 whitespace-nowrap rounded-xl bg-action px-3.5 py-2 text-sm font-semibold text-action-text shadow-sm transition hover:bg-action-hover focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-action focus-visible:ring-offset-2 disabled:opacity-60"
            >
              {activeFormat === "pdf" ? (
                <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
              ) : (
                <FileText className="h-4 w-4 text-saffron-300" aria-hidden="true" />
              )}
              {activeFormat === "pdf" ? t("exports.generatingPdf") : t("exports.generatePdf")}
            </button>

            <button
              type="button"
              disabled={busy || preview?.row_count === 0}
              aria-busy={activeFormat === "csv"}
              onClick={() => handleQuickExport("csv")}
              className="inline-flex items-center gap-2 whitespace-nowrap rounded-xl border border-line bg-card px-3.5 py-2 text-sm font-semibold text-primary shadow-2xs transition hover:bg-surface-muted focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-action focus-visible:ring-offset-2 disabled:opacity-60"
            >
              {activeFormat === "csv" ? (
                <Loader2 className="h-4 w-4 animate-spin text-success-strong" aria-hidden="true" />
              ) : (
                <FileSpreadsheet className="h-4 w-4 text-success-strong" aria-hidden="true" />
              )}
              {activeFormat === "csv" ? t("exports.generatingCsv") : t("exports.generateCsv")}
            </button>

            <button
              type="button"
              disabled={busy || preview?.row_count === 0}
              aria-busy={activeFormat === "json"}
              onClick={() => handleQuickExport("json")}
              className="inline-flex items-center gap-2 whitespace-nowrap rounded-xl border border-line-strong bg-card px-3.5 py-2 text-sm font-semibold text-primary shadow-2xs transition hover:bg-surface-muted focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-action focus-visible:ring-offset-2 disabled:opacity-60"
            >
              {activeFormat === "json" ? (
                <Loader2 className="h-4 w-4 animate-spin text-primary" aria-hidden="true" />
              ) : (
                <FileJson className="h-4 w-4 text-muted" aria-hidden="true" />
              )}
              {activeFormat === "json" ? t("exports.generatingJson") : t("exports.generateJson")}
            </button>
          </div>
        </div>

        <div
          aria-live="polite"
          className="mt-4 rounded-xl border border-line bg-surface-muted px-4 py-3 text-sm text-primary"
        >
          <p className="text-xs font-bold uppercase tracking-wider">{t("exports.previewTitle")}</p>
          {previewLoading && !preview ? (
            <p className="mt-1 text-xs text-muted">{t("exports.previewLoading")}</p>
          ) : preview ? (
            <>
              <p className="mt-1 font-semibold">
                {t("exports.previewRows").replace("{count}", String(preview.row_count))}
                {" · "}
                {preview.readiness.label}
              </p>
              <p className="mt-0.5 text-xs text-muted">
                {t("exports.previewCounts")
                  .replace("{pass}", String(preview.pass_count))
                  .replace("{fail}", String(preview.fail_count))
                  .replace("{partial}", String(preview.partial_count))
                  .replace("{unknown}", String(preview.unknown_count))
                  .replace("{unevaluated}", String(preview.unevaluated_count))}
              </p>
              <p className="mt-0.5 text-xs text-muted">
                {t("exports.previewDecisions")
                  .replace("{acceptedRisk}", String(preview.accepted_risk_count))
                  .replace("{falsePositive}", String(preview.false_positive_count))
                  .replace("{excluded}", String(preview.excluded_control_count))}
              </p>
              <p className="mt-0.5 text-xs text-muted">
                {t("exports.previewEvidence")
                  .replace("{evidence}", String(preview.evidence_reference_count))
                  .replace("{citations}", String(preview.citation_count))}
              </p>
              {preview.warning && (
                <p className="mt-1.5 text-xs font-medium text-danger-strong">{preview.warning}</p>
              )}
              {preview.sample_rows.length > 0 && (
                <ul className="mt-2 space-y-0.5 text-xs text-muted">
                  {preview.sample_rows.slice(0, 5).map((row) => (
                    <li key={`${row.framework}-${row.control_id}`}>
                      <span className="font-mono font-semibold text-primary">{row.control_id}</span>{" "}
                      {row.control_title} · {row.status}
                      {row.is_unevaluated ? " · never evaluated" : ""}
                    </li>
                  ))}
                </ul>
              )}
            </>
          ) : null}
          <p className="mt-2 text-xs text-muted">{t("exports.defaultScopeNote")}</p>
          <p className="mt-0.5 text-xs text-muted">{t("exports.retentionNote")}</p>
        </div>
      </section>

      {successMessage && (
        <div
          role="status"
          aria-live="polite"
          className="mt-4 flex items-center gap-2 rounded-xl border border-success-line bg-success-soft px-4 py-3 text-sm text-success-strong"
        >
          <CheckCircle2 className="h-4 w-4 shrink-0 text-success-strong" aria-hidden="true" />
          <span>{successMessage}</span>
        </div>
      )}

      {error && (
        <div
          role="alert"
          className="mt-4 rounded-xl border border-danger-line bg-danger-soft px-4 py-3 text-sm text-danger-strong"
        >
          {error}
        </div>
      )}

      <div className="mt-6">
        <h2 className="text-sm font-bold uppercase tracking-wider text-primary">
          {t("exports.historyHeading")}
        </h2>

        {loading ? (
          <div
            role="status"
            aria-live="polite"
            className="mt-3 h-32 animate-pulse rounded-2xl bg-card shadow-card"
          >
            <span className="sr-only">{t("exports.loadingHistory")}</span>
          </div>
        ) : exportsList.length === 0 ? (
          <div className="mt-3 flex flex-col items-center rounded-2xl border border-dashed border-line-strong bg-card p-10 text-center shadow-card">
            <ShieldCheck className="h-8 w-8 text-faint" aria-hidden="true" />
            <p className="mt-2 text-sm text-muted">
              {t("exports.noExports")}
            </p>
          </div>
        ) : (
          <>
            <div className="mt-3 space-y-3 md:hidden">
              {exportsList.map((exp) => {
                const isDownloading = downloadingId === exp.id;
                return (
                  <div
                    key={exp.id}
                    className="rounded-2xl border border-line bg-card p-4 shadow-card"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <span
                          className={`rounded px-2 py-0.5 font-mono text-xs font-bold uppercase ${formatBadgeClass(exp.format)}`}
                        >
                          {exp.format}
                        </span>
                        <span className="text-xs font-semibold text-muted">
                          {formatScopeLabel(exp.scope)}
                        </span>
                      </div>
                      <span className="tabular-nums text-xs font-semibold text-muted">
                        {exp.row_count} {t("exports.rows")}
                      </span>
                    </div>
                    <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2">
                      <CopyChip
                        value={exp.checksum}
                        display={exp.checksum.slice(0, 14)}
                        prefix="sha256:"
                      />
                      <button
                        type="button"
                        disabled={isDownloading}
                        aria-busy={isDownloading}
                        onClick={() => handleDownload(exp)}
                        aria-label={t("exports.downloadLabel").replace(/\{(format|id)\}/g, (_, name: string) => {
                          const values: Record<string, string> = {
                            format: String(exp.format.toUpperCase()),
                            id: String(exp.id.slice(0, 8)),
                          };
                          return values[name];
                        })}
                        className="inline-flex items-center gap-1 rounded-lg border border-line bg-surface-muted px-3 py-1.5 text-xs font-semibold text-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-action focus-visible:ring-offset-2 disabled:opacity-60"
                      >
                        {isDownloading ? (
                          <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                        ) : (
                          <Download className="h-3.5 w-3.5" aria-hidden="true" />
                        )}
                        {t("exports.download")}
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>

            <div className="mt-3 hidden overflow-hidden rounded-2xl border border-line bg-card shadow-card md:block">
              <table className="w-full text-left text-sm">
                <caption className="sr-only">{t("exports.tableCaption")}</caption>
                <thead className="border-b border-line bg-surface-muted text-[11px] font-bold uppercase tracking-wider text-primary">
                  <tr>
                    <th scope="col" className="px-4 py-3.5">{t("exports.formatLabel")}</th>
                    <th scope="col" className="px-4 py-3.5">{t("exports.scopeLabel")}</th>
                    <th scope="col" className="px-4 py-3.5">{t("exports.rowsLabel")}</th>
                    <th scope="col" className="px-4 py-3.5">{t("exports.checksumLabel")}</th>
                    <th scope="col" className="px-4 py-3.5">{t("exports.createdBy")}</th>
                    <th scope="col" className="px-4 py-3.5">{t("exports.createdAt")}</th>
                    <th scope="col" className="px-4 py-3.5 text-right">{t("exports.actionLabel")}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line">
                  {exportsList.map((exp) => {
                    const isDownloading = downloadingId === exp.id;
                    return (
                      <tr key={exp.id} className="hover:bg-surface-muted">
                        <td className="px-4 py-3.5">
                          <span
                            className={`rounded px-2 py-0.5 font-mono text-xs font-bold uppercase ${formatBadgeClass(exp.format)}`}
                          >
                            {exp.format}
                          </span>
                        </td>
                        <td className="px-4 py-3.5 text-xs font-semibold text-primary">
                          {formatScopeLabel(exp.scope)}
                        </td>
                        <td className="tabular-nums px-4 py-3.5 font-semibold text-primary">
                          {exp.row_count}
                        </td>
                        <td className="px-4 py-3.5">
                          <CopyChip value={exp.checksum} display={`${exp.checksum.slice(0, 20)}...`} />
                        </td>
                        <td className="px-4 py-3.5 text-xs font-medium text-primary">
                          {exp.created_by}
                        </td>
                        <td className="tabular-nums px-4 py-3.5 text-xs text-muted">
                          {formatDateTime(currentLocale(), exp.created_at)}
                      {exp.expires_at && (
                        <span className="block">
                          {t("exports.expiresLabel")}{" "}
                          {formatDateTime(currentLocale(), exp.expires_at)}
                        </span>
                      )}
                        </td>
                        <td className="px-4 py-3.5 text-right">
                          <button
                            type="button"
                            disabled={isDownloading}
                            aria-busy={isDownloading}
                            onClick={() => handleDownload(exp)}
                            aria-label={t("exports.downloadLabel").replace(/\{(format|id)\}/g, (_, name: string) => {
                              const values: Record<string, string> = {
                                format: String(exp.format.toUpperCase()),
                                id: String(exp.id.slice(0, 8)),
                              };
                              return values[name];
                            })}
                            className="inline-flex items-center gap-1.5 rounded-xl border border-line bg-card px-3 py-1.5 text-xs font-semibold text-primary transition hover:bg-surface-muted focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-action focus-visible:ring-offset-2 disabled:opacity-60"
                          >
                            {isDownloading ? (
                              <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                            ) : (
                              <Download className="h-3.5 w-3.5" aria-hidden="true" />
                            )}
                            {t("exports.download")}
                          </button>{" "}
                      <button
                        type="button"
                        disabled={deletingId === exp.id}
                        onClick={() => handleDelete(exp)}
                        aria-label={t("exports.deleteLabel").replace(/\{(format|id)\}/g, (_, name: string) =>
                          name === "format" ? String(exp.format.toUpperCase()) : String(exp.id.slice(0, 8))
                        )}
                        className="inline-flex items-center gap-1.5 rounded-xl border border-line bg-card px-3 py-1.5 text-xs font-semibold text-danger-strong transition hover:bg-surface-muted focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-action focus-visible:ring-offset-2 disabled:opacity-60"
                      >
                            {t("exports.delete")}
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </>
        )}
      </div>
    </AppShell>
  );
}
