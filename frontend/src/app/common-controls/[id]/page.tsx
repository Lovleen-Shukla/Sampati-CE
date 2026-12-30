"use client";

import React, { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { AlertTriangle, ArrowLeft, Layers, UserRound } from "lucide-react";
import { AppShell } from "@/components/AppShell";
import { MappingReviewChip, coversLabel } from "@/components/CommonControlBadges";
import { StatusBadge } from "@/components/StatusBadge";
import { t } from "@/i18n";
import { ApiError, api } from "@/lib/api-client";
import {
  categoryLabel,
  groupMappedRowsByFramework,
  type CommonControlDetail,
} from "@/lib/common-controls";

export default function CommonControlDetailPage() {
  const params = useParams<{ id: string }>();
  const id = decodeURIComponent(params.id ?? "");
  const [control, setControl] = useState<CommonControlDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    api
      .getCommonControl(id)
      .then((data) => {
        if (cancelled) return;
        if (data) setControl(data);
        else setError("This common control could not be read from the server response.");
      })
      .catch((err) => {
        if (cancelled) return;
        setError(
          err instanceof ApiError && err.status === 404
            ? "This common control was not found. It may not be provided by this server yet."
            : "This common control could not be loaded from this server."
        );
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [id]);

  const frameworkGroups = useMemo(
    () => (control ? groupMappedRowsByFramework(control.mappedRows) : []),
    [control]
  );
  const anyDraftRow = control?.mappedRows.some(
    (row) => row.reviewStatus?.trim().toLowerCase() === "draft"
  );

  return (
    <AppShell>
      <Link
        href="/common-controls"
        className="inline-flex items-center gap-1.5 text-xs font-semibold text-navy-700 transition hover:text-navy-900"
      >
        <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
        {t("commonControls.backToList")}
      </Link>

      {loading ? (
        <div role="status" aria-live="polite" className="mt-5 space-y-3">
          <span className="sr-only">Loading common control...</span>
          <div className="h-32 animate-pulse rounded-2xl bg-white" />
          <div className="h-48 animate-pulse rounded-2xl bg-white" />
        </div>
      ) : error || !control ? (
        <div className="mt-5 flex flex-col items-center rounded-2xl border border-dashed border-slate-300 bg-white p-10 text-center shadow-card">
          <Layers className="h-8 w-8 text-slate-400" aria-hidden="true" />
          <p className="mt-2 max-w-md text-sm font-medium text-slate-500">
            {error ?? "This common control could not be loaded."}
          </p>
        </div>
      ) : (
        <div className="mt-4 space-y-6">
          <section className="rounded-2xl border border-slate-200/80 bg-white p-6 shadow-card">
            <div className="flex flex-wrap items-center gap-2.5">
              <span className="rounded bg-navy-50 px-2 py-0.5 font-mono text-xs font-bold text-navy-700">
                {control.id}
              </span>
              <span className="rounded-full border border-slate-200 bg-slate-50 px-2 py-0.5 text-[11px] font-semibold text-navy-800">
                {categoryLabel(control.category)}
              </span>
              <StatusBadge status={control.status} />
              <MappingReviewChip
                reviewStatus={control.reviewStatus}
                draftMapping={control.draftMapping}
              />
            </div>
            <h1 className="mt-3 text-2xl font-extrabold tracking-tight text-navy-900">
              {control.title}
            </h1>
            {control.description && (
              <p className="mt-2 max-w-3xl text-sm leading-relaxed text-slate-700">
                {control.description}
              </p>
            )}
            <dl className="mt-4 flex flex-wrap gap-x-6 gap-y-2 text-xs text-slate-600">
              <div className="flex items-baseline gap-1.5">
                <dt className="font-semibold text-slate-500">Coverage:</dt>
                <dd className="font-semibold text-saffron-600">{coversLabel(control)}</dd>
              </div>
              <div className="flex items-center gap-1.5">
                <UserRound className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
                <dt className="sr-only">{t("commonControls.owner")}</dt>
                <dd>{control.owner ?? t("commonControls.unassigned")}</dd>
              </div>
              <div className="flex items-baseline gap-1.5">
                <dt className="font-semibold text-slate-500">{t("commonControls.evidence")}:</dt>
                <dd>
                  {control.evidenceFreshness ?? t("commonControls.evidenceNotReported")}
                </dd>
              </div>
              {control.evidenceTypes.length > 0 && (
                <div className="flex flex-wrap items-center gap-1.5">
                  <dt className="font-semibold text-slate-500">Evidence types:</dt>
                  <dd className="flex flex-wrap gap-1">
                    {control.evidenceTypes.map((type) => (
                      <span
                        key={type}
                        className="rounded bg-navy-50 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-navy-700"
                      >
                        {type}
                      </span>
                    ))}
                  </dd>
                </div>
              )}
            </dl>
          </section>

          {(control.draftMapping || anyDraftRow) && (
            <div
              role="note"
              className="flex gap-3 rounded-xl border border-amber-300 bg-amber-50 px-4 py-3 text-sm text-amber-900"
            >
              <AlertTriangle
                className="mt-0.5 h-4 w-4 shrink-0 text-amber-600"
                aria-hidden="true"
              />
              <div>
                <p className="font-bold">{t("commonControls.draftBannerTitle")}</p>
                <p className="mt-0.5 leading-relaxed">{t("commonControls.draftBannerBody")}</p>
              </div>
            </div>
          )}

          <section className="rounded-2xl border border-slate-200/80 bg-white p-6 shadow-card">
            <h2 className="text-base font-bold tracking-tight text-navy-900">
              {t("commonControls.mappedHeading")}
            </h2>
            <p className="mt-0.5 text-xs text-slate-500">
              One evidence set for this control feeds each requirement below. A requirement
              marked as needing extra work for its framework is only partly covered by this
              control alone.
            </p>
            {frameworkGroups.length === 0 ? (
              <p className="mt-4 rounded-xl border border-dashed border-slate-200 bg-slate-50 p-5 text-sm text-slate-500">
                {t("commonControls.mappedEmpty")}
              </p>
            ) : (
              <div className="mt-4 space-y-5">
                {frameworkGroups.map((group) => (
                  <div key={group.framework}>
                    <h3 className="flex items-baseline gap-2 text-sm font-bold text-navy-900">
                      {group.framework}
                      <span className="tabular-nums text-xs font-semibold text-slate-500">
                        {group.rows.length}{" "}
                        {group.rows.length === 1 ? "requirement" : "requirements"}
                      </span>
                    </h3>
                    <ul className="mt-2 divide-y divide-slate-100 rounded-xl border border-slate-200/80">
                      {group.rows.map((row) => (
                        <li
                          key={`${row.framework}-${row.controlId}`}
                          className="px-4 py-3 text-sm"
                        >
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="rounded bg-navy-50 px-1.5 py-0.5 font-mono text-[11px] font-bold text-navy-700">
                              {row.controlId}
                            </span>
                            {row.title && (
                              <span className="font-semibold text-navy-900">{row.title}</span>
                            )}
                            {row.frameworkVersion && (
                              <span className="rounded bg-slate-200/70 px-1.5 py-0.5 font-mono text-[11px] font-medium text-slate-600">
                                v{row.frameworkVersion}
                              </span>
                            )}
                            {row.status && <StatusBadge status={row.status} />}
                            <MappingReviewChip reviewStatus={row.reviewStatus} />
                          </div>
                          <dl className="mt-1.5 flex flex-wrap gap-x-4 gap-y-1 text-xs text-slate-600">
                            {row.mappingType && (
                              <div className="flex items-baseline gap-1">
                                <dt className="font-semibold text-slate-500">Mapping:</dt>
                                <dd>{row.mappingType.replace(/[_-]+/g, " ")}</dd>
                              </div>
                            )}
                            {row.confidence && (
                              <div className="flex items-baseline gap-1">
                                <dt className="font-semibold text-slate-500">Confidence:</dt>
                                <dd>{row.confidence.replace(/[_-]+/g, " ")}</dd>
                              </div>
                            )}
                          </dl>
                          {row.delta && (
                            <p className="mt-2 rounded-lg border border-saffron-200 bg-saffron-50 px-3 py-2 text-xs leading-relaxed text-saffron-700">
                              <span className="font-bold">{t("commonControls.delta")}: </span>
                              {row.delta}
                            </p>
                          )}
                        </li>
                      ))}
                    </ul>
                  </div>
                ))}
              </div>
            )}
          </section>
        </div>
      )}
    </AppShell>
  );
}
