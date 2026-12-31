"use client";

import React, { useDeferredValue, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { AlertTriangle, ArrowRight, Inbox, Layers, Search, UserRound } from "lucide-react";
import { AppShell } from "@/components/AppShell";
import { MappingReviewChip, coversLabel } from "@/components/CommonControlBadges";
import { StatusBadge } from "@/components/StatusBadge";
import { t } from "@/i18n";
import { api } from "@/lib/api-client";
import {
  categoryLabel,
  commonControlPosture,
  groupCommonControlsByCategory,
  type CommonControlSummary,
} from "@/lib/common-controls";
import type { EvaluationStatus } from "@/lib/openapi.types";

const STATUS_FILTERS: Array<"" | EvaluationStatus> = ["", "pass", "fail", "partial", "unknown"];

export default function CommonControlsPage() {
  const [controls, setControls] = useState<CommonControlSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [unavailable, setUnavailable] = useState(false);
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState<"" | EvaluationStatus>("");
  const [reviewPending, setReviewPending] = useState<number | null>(null);

  useEffect(() => {
    let cancelled = false;
    api
      .listReviewQueue("pending")
      .then((data) => {
        if (!cancelled) setReviewPending(data.pendingCount);
      })
      .catch(() => {
        // Older backend without the review queue: hide the link rather than
        // showing a count we do not know.
        if (!cancelled) setReviewPending(null);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    let cancelled = false;
    api
      .listCommonControls()
      .then((data) => {
        if (!cancelled) setControls(data);
      })
      .catch(() => {
        // Backend not deployed yet (or unreachable): say so plainly instead
        // of rendering an empty list that looks like "nothing to do".
        if (!cancelled) setUnavailable(true);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const deferredSearch = useDeferredValue(search);
  const visible = useMemo(() => {
    const query = deferredSearch.trim().toLowerCase();
    return controls.filter((control) => {
      if (statusFilter && control.status !== statusFilter) return false;
      if (!query) return true;
      const haystack = [control.id, control.title, control.category, control.owner ?? ""]
        .join(" ")
        .toLowerCase();
      return query.split(/\s+/).every((term) => haystack.includes(term));
    });
  }, [controls, deferredSearch, statusFilter]);
  const groups = useMemo(() => groupCommonControlsByCategory(visible), [visible]);
  const posture = useMemo(() => commonControlPosture(controls), [controls]);
  const anyDraft = controls.some((control) => control.draftMapping);

  return (
    <AppShell>
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5">
            <h1 className="text-2xl font-extrabold tracking-tight text-navy-900">
              {t("commonControls.title")}
            </h1>
            {!loading && !unavailable && (
              <span className="tabular-nums rounded-full bg-navy-100 px-2.5 py-0.5 text-xs font-bold text-navy-800">
                {visible.length}
              </span>
            )}
          </div>
          <p className="mt-1 max-w-2xl text-sm text-slate-600">{t("commonControls.subtitle")}</p>
          {reviewPending !== null && (
            <Link
              href="/common-controls/review-queue"
              className="mt-3 inline-flex items-center gap-2 rounded-xl border border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-navy-800 shadow-2xs transition hover:border-navy-300"
            >
              <Inbox className="h-3.5 w-3.5" aria-hidden="true" />
              {t("commonControls.reviewQueueLink")}
              {reviewPending > 0 && (
                <span className="tabular-nums rounded-full bg-[#c8102e] px-2 py-0.5 text-[11px] font-bold text-white">
                  {t("commonControls.reviewQueuePending").replace(
                    "{count}",
                    String(reviewPending)
                  )}
                </span>
              )}
            </Link>
          )}
        </div>
        {!loading && !unavailable && controls.length > 0 && (
          <dl
            aria-live="polite"
            className="flex flex-wrap items-center gap-x-5 gap-y-1.5 rounded-2xl border border-slate-200/80 bg-white px-4 py-3 text-xs text-slate-600 shadow-card"
          >
            <div className="flex items-baseline gap-1.5">
              <dd className="tabular-nums text-base font-extrabold text-navy-900">
                {posture.score.toFixed(0)}%
              </dd>
              <dt>common controls passing</dt>
            </div>
            <div className="flex items-baseline gap-1.5">
              <dd className="tabular-nums font-bold text-navy-900">{posture.pass}</dd>
              <dt>pass</dt>
            </div>
            <div className="flex items-baseline gap-1.5">
              <dd className="tabular-nums font-bold text-navy-900">{posture.fail}</dd>
              <dt>fail</dt>
            </div>
            <div className="flex items-baseline gap-1.5">
              <dd className="tabular-nums font-bold text-navy-900">{posture.partial}</dd>
              <dt>partial</dt>
            </div>
            <div className="flex items-baseline gap-1.5">
              <dd className="tabular-nums font-bold text-navy-900">{posture.unknown}</dd>
              <dt>unknown</dt>
            </div>
          </dl>
        )}
      </div>

      {anyDraft && (
        <div
          role="note"
          className="mt-4 flex gap-3 rounded-xl border border-amber-300 bg-amber-50 px-4 py-3 text-sm text-amber-900"
        >
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-600" aria-hidden="true" />
          <div>
            <p className="font-bold">{t("commonControls.draftBannerTitle")}</p>
            <p className="mt-0.5 leading-relaxed">{t("commonControls.draftBannerBody")}</p>
          </div>
        </div>
      )}

      {!unavailable && (
        <div className="mt-5 flex flex-wrap items-center gap-3 rounded-2xl border border-slate-200/80 bg-white p-4 shadow-card">
          <div className="relative min-w-[240px] flex-1">
            <Search
              className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500"
              aria-hidden="true"
            />
            <input
              type="search"
              aria-label={t("commonControls.searchLabel")}
              placeholder={t("commonControls.searchPlaceholder")}
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="w-full rounded-xl border border-slate-300 bg-white py-2 pl-10 pr-3.5 text-sm text-navy-900 shadow-2xs transition focus:border-navy-500"
            />
          </div>
          <select
            aria-label="Filter common controls by status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value as "" | EvaluationStatus)}
            className="rounded-xl border border-slate-300 bg-white px-3.5 py-2 text-sm font-medium text-navy-800 shadow-2xs"
          >
            {STATUS_FILTERS.map((status) => (
              <option key={status || "all"} value={status}>
                {status ? t(`status.${status}`) : t("commonControls.allStatuses")}
              </option>
            ))}
          </select>
        </div>
      )}

      <div className="mt-6 space-y-8">
        {loading ? (
          <div role="status" aria-live="polite" className="space-y-3">
            <span className="sr-only">Loading common controls...</span>
            {Array.from({ length: 4 }).map((_, i) => (
              <div key={i} className="h-20 animate-pulse rounded-2xl bg-white" />
            ))}
          </div>
        ) : unavailable ? (
          <div className="flex flex-col items-center rounded-2xl border border-dashed border-slate-300 bg-white p-10 text-center shadow-card">
            <Layers className="h-8 w-8 text-slate-400" aria-hidden="true" />
            <p className="mt-2 max-w-md text-sm font-medium text-slate-500">
              {t("commonControls.unavailable")}
            </p>
            <Link
              href="/controls"
              className="mt-3 inline-flex items-center gap-1.5 rounded-xl border border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-navy-800 shadow-2xs transition hover:border-navy-300"
            >
              {t("nav.controls")}
              <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
            </Link>
          </div>
        ) : controls.length === 0 ? (
          <div className="flex flex-col items-center rounded-2xl border border-dashed border-slate-300 bg-white p-10 text-center shadow-card">
            <Layers className="h-8 w-8 text-slate-400" aria-hidden="true" />
            <p className="mt-2 max-w-md text-sm font-medium text-slate-500">
              {t("commonControls.empty")}
            </p>
          </div>
        ) : visible.length === 0 ? (
          <div className="flex flex-col items-center rounded-2xl border border-dashed border-slate-300 bg-white p-10 text-center shadow-card">
            <Search className="h-8 w-8 text-slate-400" aria-hidden="true" />
            <p className="mt-2 text-sm font-medium text-slate-500">
              {t("commonControls.noMatches")}
            </p>
            <button
              type="button"
              onClick={() => {
                setSearch("");
                setStatusFilter("");
              }}
              className="mt-3 rounded-xl border border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-navy-800 shadow-2xs transition hover:border-navy-300"
            >
              {t("commonControls.clearFilters")}
            </button>
          </div>
        ) : (
          groups.map((group) => (
            <section key={group.category} aria-label={categoryLabel(group.category)}>
              <h2 className="flex items-baseline gap-2 text-sm font-bold uppercase tracking-wider text-navy-700">
                {categoryLabel(group.category)}
                <span className="tabular-nums text-xs font-semibold normal-case tracking-normal text-slate-500">
                  {group.controls.length}{" "}
                  {group.controls.length === 1 ? "control" : "controls"}
                </span>
              </h2>
              <ul className="mt-3 space-y-3">
                {group.controls.map((control) => (
                  <li key={control.id}>
                    <Link
                      href={`/common-controls/${encodeURIComponent(control.id)}`}
                      className="block rounded-2xl border border-slate-200/80 bg-white px-5 py-4 shadow-card transition hover:border-navy-200 hover:shadow-card-hover"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-2.5">
                          <span className="rounded bg-navy-50 px-2 py-0.5 font-mono text-xs font-bold text-navy-700">
                            {control.id}
                          </span>
                          <span className="font-bold text-navy-900">{control.title}</span>
                          <StatusBadge status={control.status} />
                          <MappingReviewChip
                            reviewStatus={control.reviewStatus}
                            draftMapping={control.draftMapping}
                          />
                        </div>
                        <span className="inline-flex items-center gap-1 text-xs font-semibold text-saffron-600">
                          {coversLabel(control)}
                          <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                        </span>
                      </div>
                      <dl className="mt-2.5 flex flex-wrap gap-x-5 gap-y-1 text-xs text-slate-600">
                        <div className="flex items-center gap-1.5">
                          <UserRound className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
                          <dt className="sr-only">{t("commonControls.owner")}</dt>
                          <dd>{control.owner ?? t("commonControls.unassigned")}</dd>
                        </div>
                        <div className="flex items-baseline gap-1.5">
                          <dt className="font-semibold text-slate-500">
                            {t("commonControls.evidence")}:
                          </dt>
                          <dd>
                            {control.evidenceFreshness ??
                              t("commonControls.evidenceNotReported")}
                          </dd>
                        </div>
                      </dl>
                    </Link>
                  </li>
                ))}
              </ul>
            </section>
          ))
        )}
      </div>
    </AppShell>
  );
}
