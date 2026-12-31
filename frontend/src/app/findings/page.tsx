"use client";

import React, { Suspense, useEffect, useState } from "react";
import { currentLocale, formatDateTime } from "@/i18n/locale";
import { useSearchParams } from "next/navigation";
import { ChevronRight, RotateCcw, Search, ShieldAlert } from "lucide-react";
import { AppShell } from "@/components/AppShell";
import { FindingDrawer } from "@/components/FindingDrawer";
import { SeverityBadge } from "@/components/SeverityBadge";
import { StatusBadge } from "@/components/StatusBadge";
import { t } from "@/i18n";
import { api } from "@/lib/api-client";
import { useAuth } from "@/lib/auth-context";
import type { Finding, User } from "@/lib/openapi.types";

function ManualPassBadge({ finding }: { finding: Finding }) {
  if (finding.status !== "pass" || finding.details?.pass_basis !== "manual_attestation") {
    return null;
  }
  const expiresAt =
    typeof finding.details.expires_at === "string" ? finding.details.expires_at : null;
  return (
    <span className="inline-flex items-center gap-1 rounded-full border border-warning-line bg-warning-soft px-2.5 py-0.5 text-[11px] font-semibold text-warning-strong">
      {t("evidence.manualPass")}
      {expiresAt
        ? ` · ${t("evidence.expires")} ${formatDateTime(currentLocale(), expiresAt)}`
        : ""}
    </span>
  );
}

function FindingsWorkbenchInner() {
  const searchParams = useSearchParams();
  const { hasRole } = useAuth();
  const [findings, setFindings] = useState<Finding[]>([]);
  const [users, setUsers] = useState<User[]>([]);
  const [statusFilter, setStatusFilter] = useState(searchParams.get("status") || "");
  const [severityFilter, setSeverityFilter] = useState(searchParams.get("severity") || "");
  const [frameworkFilter, setFrameworkFilter] = useState(searchParams.get("framework") || "");
  const [search, setSearch] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    try {
      setError(null);
      const params = new URLSearchParams();
      if (statusFilter) params.set("status", statusFilter);
      if (severityFilter) params.set("severity", severityFilter);
      if (frameworkFilter) params.set("framework", frameworkFilter);
      if (search.trim()) params.set("search", search.trim());
      const [rows, userList] = await Promise.all([api.listFindings(params), api.listUsers()]);
      setFindings(rows);
      setUsers(userList);
    } catch (err) {
      setError(err instanceof Error ? err.message : t("findings.loadFailed"));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, [statusFilter, severityFilter, frameworkFilter, search]);

  const frameworks = Array.from(new Set(findings.map((f) => f.framework))).sort();
  const userById = new Map(users.map((u) => [u.id, u.full_name]));
  const hasFilters = Boolean(statusFilter || severityFilter || frameworkFilter || search.trim());

  const clearFilters = () => {
    setStatusFilter("");
    setSeverityFilter("");
    setFrameworkFilter("");
    setSearch("");
  };

  return (
    <AppShell>
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5">
            <h1 className="text-2xl font-extrabold tracking-tight text-primary">
              {t("findings.title")}
            </h1>
            <span
              aria-live="polite"
              aria-label={t("findings.countLabel").replace("{count}", () => String(findings.length))}
              className="tabular-nums rounded-full bg-surface-strong px-2.5 py-0.5 text-xs font-bold text-primary"
            >
              {findings.length}
            </span>
          </div>
          <p className="mt-1 text-sm text-muted">{t("findings.subtitle")}</p>
        </div>
      </div>

      <div className="mt-5 flex flex-wrap items-center gap-3 rounded-2xl border border-line bg-card p-4 shadow-card">
        <div className="relative min-w-[200px] flex-1">
          <Search
            className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted"
            aria-hidden="true"
          />
          <input
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder={t("findings.searchPlaceholder")}
            aria-label={t("findings.searchLabel")}
            className="w-full rounded-xl border border-line-strong bg-surface-muted py-2 pl-9 pr-3 text-sm transition focus:border-navy-500 focus:bg-card"
          />
        </div>
        <select
          aria-label={t("findings.statusFilterLabel")}
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="rounded-xl border border-line-strong bg-card px-3 py-2 text-sm font-medium text-primary"
        >
          <option value="">{t("findings.allStatuses")}</option>
          <option value="pass">{t("status.pass")}</option>
          <option value="fail">{t("status.fail")}</option>
          <option value="partial">{t("status.partial")}</option>
          <option value="unknown">{t("status.unknown")}</option>
        </select>
        <select
          aria-label={t("findings.severityFilterLabel")}
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value)}
          className="rounded-xl border border-line-strong bg-card px-3 py-2 text-sm font-medium text-primary"
        >
          <option value="">{t("findings.allSeverities")}</option>
          <option value="critical">{t("findings.severity.critical")}</option>
          <option value="high">{t("findings.severity.high")}</option>
          <option value="medium">{t("findings.severity.medium")}</option>
          <option value="low">{t("findings.severity.low")}</option>
        </select>
        <select
          aria-label={t("findings.frameworkFilterLabel")}
          value={frameworkFilter}
          onChange={(e) => setFrameworkFilter(e.target.value)}
          className="rounded-xl border border-line-strong bg-card px-3 py-2 text-sm font-medium text-primary"
        >
          <option value="">{t("findings.allFrameworks")}</option>
          {frameworks.map((fw) => (
            <option key={fw} value={fw}>
              {fw}
            </option>
          ))}
        </select>
        {hasFilters && (
          <button
            type="button"
            onClick={clearFilters}
            className="inline-flex items-center gap-1.5 rounded-xl border border-line-strong px-3 py-2 text-xs font-semibold text-muted transition hover:bg-surface-muted"
          >
            <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
            {t("findings.resetFilters")}
          </button>
        )}
      </div>

      {error && (
        <div
          role="alert"
          className="mt-4 rounded-xl border border-danger-line bg-danger-soft px-4 py-3 text-sm text-danger-strong"
        >
          {error}
        </div>
      )}

      {loading ? (
        <div className="mt-5 space-y-3">
          {Array.from({ length: 4 }).map((_, i) => (
            <div key={i} className="h-16 animate-pulse rounded-2xl bg-card" />
          ))}
        </div>
      ) : findings.length === 0 ? (
        <div className="mt-5 flex flex-col items-center justify-center rounded-2xl border border-dashed border-line-strong bg-card px-6 py-12 text-center shadow-card">
          <div className="flex h-11 w-11 items-center justify-center rounded-full bg-surface-muted text-primary">
            <ShieldAlert className="h-5 w-5" aria-hidden="true" />
          </div>
          <p className="mt-3 text-sm font-medium text-muted">{t("findings.empty")}</p>
        </div>
      ) : (
        <>
          {/* Mobile responsive card stack (prevents table overflow below md) */}
          <div className="mt-5 space-y-3 md:hidden">
            {findings.map((f) => (
              <button
                key={f.id}
                type="button"
                onClick={() => setSelectedId(f.id)}
                className="block w-full rounded-2xl border border-line bg-card p-4 text-left shadow-card transition active:scale-[0.99]"
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="font-mono text-xs font-bold text-primary">
                      {f.control_id} · {f.framework}
                    </div>
                    <div className="mt-0.5 text-sm font-semibold text-primary">
                      {f.control_title}
                    </div>
                  </div>
                  <ChevronRight className="h-4 w-4 shrink-0 text-muted" aria-hidden="true" />
                </div>

                <div className="mt-2 truncate rounded-md bg-surface-muted px-2 py-1 font-mono text-[11px] text-primary">
                  {f.resource_id}
                </div>

                <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <StatusBadge status={f.status} />
                    <ManualPassBadge finding={f} />
                    <SeverityBadge severity={f.severity} />
                  </div>
                  <span className="text-[11px] text-muted">
                    {f.owner_user_id ? userById.get(f.owner_user_id) || t("findings.assigned") : t("commonControls.unassigned")}
                  </span>
                </div>
              </button>
            ))}
          </div>

          {/* Desktop interactive data table */}
          <div className="mt-5 hidden overflow-hidden rounded-2xl border border-line bg-card shadow-card md:block">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <caption className="sr-only">{t("findings.tableCaption")}</caption>
                <thead className="border-b border-line bg-surface-muted text-[11px] font-bold uppercase tracking-wider text-primary">
                  <tr>
                    <th scope="col" className="px-4 py-3.5">{t("findings.control")}</th>
                    <th scope="col" className="px-4 py-3.5">{t("findings.resource")}</th>
                    <th scope="col" className="px-4 py-3.5">{t("findings.status")}</th>
                    <th scope="col" className="px-4 py-3.5">{t("findings.severityLabel")}</th>
                    <th scope="col" className="px-4 py-3.5">{t("commonControls.owner")}</th>
                    <th scope="col" className="px-4 py-3.5">{t("findings.lastSeen")}</th>
                    <th scope="col" className="w-8 px-2 py-3.5">
                      <span className="sr-only">{t("findings.details")}</span>
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line">
                  {findings.map((f) => (
                    <tr
                      key={f.id}
                      onClick={() => setSelectedId(f.id)}
                      className="group cursor-pointer transition hover:bg-surface-muted/50"
                    >
                      <td className="px-4 py-3.5">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            setSelectedId(f.id);
                          }}
                          aria-label={t("findings.viewDetailsLabel").replace(/\{(controlId|title|resource)\}/g, (_, name: string) => {
                            const values: Record<string, string> = {
                              controlId: String(f.control_id),
                              title: String(f.control_title),
                              resource: String(f.resource_id),
                            };
                            return values[name];
                          })}
                          className="block w-full rounded text-left"
                        >
                          <div className="font-mono text-xs font-bold text-primary">
                            {f.control_id} · {f.framework}
                          </div>
                          <div className="mt-0.5 text-sm font-semibold text-primary">
                            {f.control_title}
                          </div>
                        </button>
                      </td>
                      <td className="px-4 py-3.5">
                        <code className="rounded bg-surface-muted px-2 py-0.5 font-mono text-xs text-primary">
                          {f.resource_id}
                        </code>
                      </td>
                      <td className="px-4 py-3.5">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <StatusBadge status={f.status} />
                          <ManualPassBadge finding={f} />
                        </div>
                      </td>
                      <td className="px-4 py-3.5">
                        <SeverityBadge severity={f.severity} />
                      </td>
                      <td className="px-4 py-3.5 text-xs font-medium text-primary">
                        {f.owner_user_id ? (
                          <span className="inline-flex items-center gap-1.5 rounded-full bg-surface-muted px-2.5 py-0.5 text-primary">
                            {userById.get(f.owner_user_id) || t("findings.assigned")}
                          </span>
                        ) : (
                          <span className="text-muted">{t("commonControls.unassigned")}</span>
                        )}
                      </td>
                      <td className="tabular-nums px-4 py-3.5 text-xs text-muted">
                        {formatDateTime(currentLocale(), f.last_seen)}
                      </td>
                      <td className="px-2 py-3.5 text-muted transition group-hover:text-primary">
                        <ChevronRight className="h-4 w-4" aria-hidden="true" />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}

      {selectedId && (
        <FindingDrawer
          findingId={selectedId}
          users={users}
          canEdit={hasRole("editor")}
          onClose={() => setSelectedId(null)}
          onUpdated={load}
        />
      )}
    </AppShell>
  );
}

export default function FindingsPage() {
  return (
    <Suspense
      fallback={
        <AppShell>
          <div className="h-24 animate-pulse rounded-2xl bg-card" />
        </AppShell>
      }
    >
      <FindingsWorkbenchInner />
    </Suspense>
  );
}
