"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import {
  AlertTriangle,
  ArrowLeft,
  BadgeCheck,
  Check,
  Inbox,
  PlusCircle,
  X,
} from "lucide-react";
import { AppShell } from "@/components/AppShell";
import { t } from "@/i18n";
import { api } from "@/lib/api-client";
import { useAuth } from "@/lib/auth-context";
import { categoryLabel } from "@/lib/common-controls";
import {
  reviewReasonLabel,
  reviewStatusLabel,
  similarityLabel,
  type ReviewQueueEntry,
  type ReviewQueueStatus,
  type ReviewResolveAction,
} from "@/lib/review-queue";

type Filter = "pending" | "resolved" | "all";

const FILTERS: Array<{ key: Filter; labelKey: string }> = [
  { key: "pending", labelKey: "reviewQueue.pending" },
  { key: "resolved", labelKey: "reviewQueue.resolved" },
  { key: "all", labelKey: "reviewQueue.all" },
];

export default function ReviewQueuePage() {
  const { hasRole } = useAuth();
  const isAdmin = hasRole("admin");
  const [entries, setEntries] = useState<ReviewQueueEntry[]>([]);
  const [pendingCount, setPendingCount] = useState(0);
  const [filter, setFilter] = useState<Filter>("pending");
  const [loading, setLoading] = useState(true);
  const [unavailable, setUnavailable] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [errorId, setErrorId] = useState<string | null>(null);

  const load = useCallback(async (next: Filter) => {
    setLoading(true);
    setUnavailable(false);
    try {
      if (next === "pending") {
        const data = await api.listReviewQueue("pending");
        setEntries(data.entries);
        setPendingCount(data.pendingCount);
      } else if (next === "all") {
        const data = await api.listReviewQueue();
        setEntries(data.entries);
        setPendingCount(data.pendingCount);
      } else {
        const statuses: ReviewQueueStatus[] = ["approved", "rejected", "created_unique"];
        const results = await Promise.all(statuses.map((s) => api.listReviewQueue(s)));
        const merged = results
          .flatMap((r) => r.entries)
          .sort((a, b) => (b.resolvedAt ?? "").localeCompare(a.resolvedAt ?? ""));
        setEntries(merged);
        setPendingCount(results[0]?.pendingCount ?? 0);
      }
    } catch {
      // Backend not deployed yet (or unreachable): say so plainly instead of
      // an empty queue that looks like "nothing to review".
      setUnavailable(true);
      setEntries([]);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load(filter);
  }, [filter, load]);

  const resolve = async (
    entry: ReviewQueueEntry,
    action: ReviewResolveAction,
    commonControlId?: string
  ) => {
    if (action === "reject" && !window.confirm(t("reviewQueue.confirmReject"))) return;
    if (action === "create_unique" && !window.confirm(t("reviewQueue.confirmCreate"))) return;
    setBusyId(entry.id);
    setErrorId(null);
    try {
      await api.resolveReviewQueueEntry(entry.id, action, commonControlId);
      await load(filter);
    } catch {
      setErrorId(entry.id);
    } finally {
      setBusyId(null);
    }
  };

  return (
    <AppShell>
      <Link
        href="/common-controls"
        className="inline-flex items-center gap-1.5 text-xs font-semibold text-primary hover:text-primary"
      >
        <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
        {t("reviewQueue.backToList")}
      </Link>

      <div className="mt-3 flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5">
            <h1 className="text-2xl font-extrabold tracking-tight text-primary">
              {t("reviewQueue.title")}
            </h1>
            {!loading && !unavailable && pendingCount > 0 && (
              <span className="tabular-nums rounded-full bg-[#c8102e] px-2.5 py-0.5 text-xs font-bold text-white">
                {pendingCount}
              </span>
            )}
          </div>
          <p className="mt-1 max-w-2xl text-sm text-muted">{t("reviewQueue.subtitle")}</p>
        </div>
      </div>

      <div
        role="note"
        className="mt-4 flex gap-3 rounded-xl border border-warning-line bg-warning-soft px-4 py-3 text-sm text-warning-strong"
      >
        <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-warning-strong" aria-hidden="true" />
        <div>
          <p className="font-bold">{t("reviewQueue.draftBannerTitle")}</p>
          <p className="mt-0.5 leading-relaxed">{t("reviewQueue.draftBannerBody")}</p>
        </div>
      </div>

      {!isAdmin && !unavailable && (
        <p role="note" className="mt-3 text-sm font-medium text-muted">
          {t("reviewQueue.adminOnly")}
        </p>
      )}

      <div className="mt-5 flex flex-wrap gap-2" role="group" aria-label={t("reviewQueue.title")}>
        {FILTERS.map(({ key, labelKey }) => (
          <button
            key={key}
            type="button"
            aria-pressed={filter === key}
            onClick={() => setFilter(key)}
            className={
              filter === key
                ? "rounded-xl bg-[#101014] px-3.5 py-2 text-sm font-semibold text-[#fafaf7] shadow-2xs"
                : "rounded-xl border border-line-strong bg-card px-3.5 py-2 text-sm font-semibold text-primary shadow-2xs transition hover:border-line-strong"
            }
          >
            {t(labelKey)}
            {key === "pending" && pendingCount > 0 ? ` (${pendingCount})` : ""}
          </button>
        ))}
      </div>

      <div className="mt-6 space-y-4">
        {loading ? (
          <div role="status" aria-live="polite" className="space-y-3">
            <span className="sr-only">{t("reviewQueue.loading")}</span>
            {Array.from({ length: 3 }).map((_, i) => (
              <div key={i} className="h-32 animate-pulse rounded-2xl bg-card" />
            ))}
          </div>
        ) : unavailable ? (
          <div className="flex flex-col items-center rounded-2xl border border-dashed border-line-strong bg-card p-10 text-center shadow-card">
            <Inbox className="h-8 w-8 text-faint" aria-hidden="true" />
            <p className="mt-2 max-w-md text-sm font-medium text-muted">
              {t("reviewQueue.unavailable")}
            </p>
          </div>
        ) : entries.length === 0 ? (
          <div className="flex flex-col items-center rounded-2xl border border-dashed border-line-strong bg-card p-10 text-center shadow-card">
            <BadgeCheck className="h-8 w-8 text-faint" aria-hidden="true" />
            <p className="mt-2 max-w-md text-sm font-medium text-muted">
              {filter === "pending"
                ? t("reviewQueue.emptyPending")
                : filter === "resolved"
                  ? t("reviewQueue.emptyResolved")
                  : t("reviewQueue.emptyAll")}
            </p>
          </div>
        ) : (
          entries.map((entry) => (
            <article
              key={entry.id}
              className="rounded-2xl border border-line bg-card px-5 py-4 shadow-card"
            >
              <div className="flex flex-wrap items-center gap-2.5">
                <span className="rounded bg-surface-muted px-2 py-0.5 font-mono text-xs font-bold text-primary">
                  {entry.controlId}
                </span>
                <h2 className="font-bold text-primary">{entry.title}</h2>
                <span
                  className={
                    entry.status === "pending"
                      ? "inline-flex items-center gap-1 rounded-full border border-warning-line bg-warning-soft px-2 py-0.5 text-[11px] font-semibold text-warning-strong"
                      : "inline-flex items-center gap-1 rounded-full border border-line-strong bg-surface-muted px-2 py-0.5 text-[11px] font-semibold text-muted"
                  }
                >
                  {entry.status === "pending" && (
                    <AlertTriangle className="h-3 w-3" aria-hidden="true" />
                  )}
                  {reviewStatusLabel(entry.status)}
                </span>
              </div>

              <p className="mt-1.5 text-sm font-medium text-primary">
                {reviewReasonLabel(entry.reason)}
              </p>
              {entry.description && (
                <p className="mt-1 max-w-3xl text-sm leading-relaxed text-muted">
                  {entry.description}
                </p>
              )}

              <dl className="mt-3 flex flex-wrap gap-x-5 gap-y-1 text-xs text-muted">
                <div className="flex items-baseline gap-1.5">
                  <dt className="font-semibold text-muted">{t("reviewQueue.fromPlugin")}:</dt>
                  <dd className="font-mono">{entry.pluginId}</dd>
                </div>
                <div className="flex items-baseline gap-1.5">
                  <dt className="font-semibold text-muted">{t("reviewQueue.frameworkRow")}:</dt>
                  <dd>
                    {entry.framework}
                    {entry.frameworkVersion ? ` ${entry.frameworkVersion}` : ""} ·{" "}
                    {entry.controlId}
                  </dd>
                </div>
                {entry.category && (
                  <div className="flex items-baseline gap-1.5">
                    <dt className="font-semibold text-muted">{t("reviewQueue.category")}:</dt>
                    <dd>{categoryLabel(entry.category)}</dd>
                  </div>
                )}
                {entry.evidenceTypes.length > 0 && (
                  <div className="flex items-baseline gap-1.5">
                    <dt className="font-semibold text-muted">
                      {t("reviewQueue.evidenceTypes")}:
                    </dt>
                    <dd>{entry.evidenceTypes.join(", ")}</dd>
                  </div>
                )}
                {entry.declaredCommonControlId && (
                  <div className="flex items-baseline gap-1.5">
                    <dt className="font-semibold text-muted">{t("reviewQueue.declaredId")}:</dt>
                    <dd className="font-mono">{entry.declaredCommonControlId}</dd>
                  </div>
                )}
              </dl>

              {entry.status !== "pending" ? (
                <p className="mt-3 text-sm text-muted">
                  {reviewStatusLabel(entry.status)}
                  {entry.resolvedCommonControlId
                    ? ` · ${t("reviewQueue.resolvedAs")} ${entry.resolvedCommonControlId}`
                    : ""}
                  {entry.resolvedBy ? ` ${t("reviewQueue.resolvedBy")} ${entry.resolvedBy}` : ""}
                  {entry.resolvedAt
                    ? ` · ${new Date(entry.resolvedAt).toLocaleDateString("en-IN")}`
                    : ""}
                </p>
              ) : (
                <>
                  <h3 className="mt-4 text-xs font-bold uppercase tracking-wider text-primary">
                    {t("reviewQueue.candidatesHeading")}
                  </h3>
                  {entry.candidates.length === 0 ? (
                    <p className="mt-2 text-sm text-muted">{t("reviewQueue.noCandidates")}</p>
                  ) : (
                    <ul className="mt-2 space-y-2">
                      {entry.candidates.map((candidate) => (
                        <li
                          key={candidate.commonControlId}
                          className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-line bg-surface px-4 py-3"
                        >
                          <div className="flex flex-wrap items-center gap-2.5">
                            <span className="rounded bg-surface-muted px-2 py-0.5 font-mono text-xs font-bold text-primary">
                              {candidate.commonControlId}
                            </span>
                            <span className="text-sm font-semibold text-primary">
                              {candidate.title}
                            </span>
                            <span
                              className="tabular-nums text-xs font-semibold text-muted"
                              title={t("reviewQueue.similarityNote")}
                            >
                              {similarityLabel(candidate.score)}
                            </span>
                          </div>
                          {isAdmin && (
                            <button
                              type="button"
                              disabled={busyId === entry.id}
                              onClick={() => void resolve(entry, "approve", candidate.commonControlId)}
                              className="inline-flex items-center gap-1.5 rounded-xl bg-[#101014] px-3.5 py-2 text-xs font-semibold text-[#fafaf7] shadow-2xs transition hover:bg-[#23232b] disabled:opacity-50"
                            >
                              <Check className="h-3.5 w-3.5" aria-hidden="true" />
                              {t("reviewQueue.approve")}
                            </button>
                          )}
                        </li>
                      ))}
                    </ul>
                  )}

                  {isAdmin && (
                    <div className="mt-3 flex flex-wrap gap-2">
                      <button
                        type="button"
                        disabled={busyId === entry.id}
                        onClick={() => void resolve(entry, "create_unique")}
                        className="inline-flex items-center gap-1.5 rounded-xl border border-line-strong bg-card px-3.5 py-2 text-xs font-semibold text-primary shadow-2xs transition hover:border-line-strong disabled:opacity-50"
                      >
                        <PlusCircle className="h-3.5 w-3.5" aria-hidden="true" />
                        {t("reviewQueue.createUnique")}
                      </button>
                      <button
                        type="button"
                        disabled={busyId === entry.id}
                        onClick={() => void resolve(entry, "reject")}
                        className="inline-flex items-center gap-1.5 rounded-xl border border-[#c8102e]/40 bg-card px-3.5 py-2 text-xs font-semibold text-[#c8102e] shadow-2xs transition hover:border-[#c8102e] disabled:opacity-50"
                      >
                        <X className="h-3.5 w-3.5" aria-hidden="true" />
                        {t("reviewQueue.reject")}
                      </button>
                    </div>
                  )}
                  {errorId === entry.id && (
                    <p role="alert" className="mt-3 text-sm font-medium text-[#c8102e]">
                      {t("reviewQueue.actionFailed")}
                    </p>
                  )}
                </>
              )}
            </article>
          ))
        )}
      </div>
    </AppShell>
  );
}
