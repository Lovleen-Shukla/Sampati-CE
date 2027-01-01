"use client";

import React, { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { ArrowLeft, Layers, UserRound } from "lucide-react";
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

  return (
    <AppShell>
      <Link
        href="/common-controls"
        className="inline-flex items-center gap-1.5 text-xs font-semibold text-primary transition hover:text-primary"
      >
        <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
        {t("commonControls.backToList")}
      </Link>

      {loading ? (
        <div role="status" aria-live="polite" className="mt-5 space-y-3">
          <span className="sr-only">{t("commonControls.loadingOne")}</span>
          <div className="h-32 animate-pulse rounded-2xl bg-card" />
          <div className="h-48 animate-pulse rounded-2xl bg-card" />
        </div>
      ) : error || !control ? (
        <div className="mt-5 flex flex-col items-center rounded-2xl border border-dashed border-line-strong bg-card p-10 text-center shadow-card">
          <Layers className="h-8 w-8 text-faint" aria-hidden="true" />
          <p className="mt-2 max-w-md text-sm font-medium text-muted">
            {error ?? t("commonControls.loadFailed")}
          </p>
        </div>
      ) : (
        <div className="mt-4 space-y-6">
          <section className="rounded-2xl border border-line bg-card p-6 shadow-card">
            <div className="flex flex-wrap items-center gap-2.5">
              <span className="rounded bg-surface-muted px-2 py-0.5 font-mono text-xs font-bold text-primary">
                {control.id}
              </span>
              <span className="rounded-full border border-line bg-surface-muted px-2 py-0.5 text-[11px] font-semibold text-primary">
                {categoryLabel(control.category)}
              </span>
              <StatusBadge status={control.status} />
              <MappingReviewChip />
            </div>
            <h1 className="mt-3 text-2xl font-extrabold tracking-tight text-primary">
              {control.title}
            </h1>
            {control.description && (
              <p className="mt-2 max-w-3xl text-sm leading-relaxed text-primary">
                {control.description}
              </p>
            )}
            <dl className="mt-4 flex flex-wrap gap-x-6 gap-y-2 text-xs text-muted">
              <div className="flex items-baseline gap-1.5">
                <dt className="font-semibold text-muted">{t("commonControls.coverage")}:</dt>
                <dd className="font-semibold text-accent-strong">{coversLabel(control)}</dd>
              </div>
              <div className="flex items-center gap-1.5">
                <UserRound className="h-3.5 w-3.5 text-faint" aria-hidden="true" />
                <dt className="sr-only">{t("commonControls.owner")}</dt>
                <dd>{control.owner ?? t("commonControls.unassigned")}</dd>
              </div>
              <div className="flex items-baseline gap-1.5">
                <dt className="font-semibold text-muted">{t("commonControls.evidence")}:</dt>
                <dd>
                  {control.evidenceFreshness ?? t("commonControls.evidenceNotReported")}
                </dd>
              </div>
              {control.evidenceTypes.length > 0 && (
                <div className="flex flex-wrap items-center gap-1.5">
                  <dt className="font-semibold text-muted">{t("commonControls.evidenceTypes")}:</dt>
                  <dd className="flex flex-wrap gap-1">
                    {control.evidenceTypes.map((type) => (
                      <span
                        key={type}
                        className="rounded bg-surface-muted px-1.5 py-0.5 font-mono text-[11px] font-semibold text-primary"
                      >
                        {type}
                      </span>
                    ))}
                  </dd>
                </div>
              )}
            </dl>
          </section>

          <section className="rounded-2xl border border-line bg-card p-6 shadow-card">
            <h2 className="text-base font-bold tracking-tight text-primary">
              {t("commonControls.mappedHeading")}
            </h2>
            <p className="mt-0.5 text-xs text-muted">
              One evidence set for this control feeds each requirement below. A requirement
              marked as needing extra work for its framework is only partly covered by this
              control alone.
            </p>
            {frameworkGroups.length === 0 ? (
              <p className="mt-4 rounded-xl border border-dashed border-line bg-surface-muted p-5 text-sm text-muted">
                {t("commonControls.mappedEmpty")}
              </p>
            ) : (
              <div className="mt-4 space-y-5">
                {frameworkGroups.map((group) => (
                  <div key={group.framework}>
                    <h3 className="flex items-baseline gap-2 text-sm font-bold text-primary">
                      {group.framework}
                      <span className="tabular-nums text-xs font-semibold text-muted">
                        {group.rows.length}{" "}
                        {group.rows.length === 1 ? "requirement" : "requirements"}
                      </span>
                    </h3>
                    <ul className="mt-2 divide-y divide-line rounded-xl border border-line">
                      {group.rows.map((row) => (
                        <li
                          key={`${row.framework}-${row.controlId}`}
                          className="px-4 py-3 text-sm"
                        >
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="rounded bg-surface-muted px-1.5 py-0.5 font-mono text-[11px] font-bold text-primary">
                              {row.controlId}
                            </span>
                            {row.title && (
                              <span className="font-semibold text-primary">{row.title}</span>
                            )}
                            {row.frameworkVersion && (
                              <span className="rounded bg-surface-strong px-1.5 py-0.5 font-mono text-[11px] font-medium text-muted">
                                v{row.frameworkVersion}
                              </span>
                            )}
                            {row.status && <StatusBadge status={row.status} />}
                            <MappingReviewChip />
                          </div>
                          <dl className="mt-1.5 flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted">
                            {row.mappingType && (
                              <div className="flex items-baseline gap-1">
                                <dt className="font-semibold text-muted">Mapping:</dt>
                                <dd>{row.mappingType.replace(/[_-]+/g, " ")}</dd>
                              </div>
                            )}
                            {row.confidence && (
                              <div className="flex items-baseline gap-1">
                                <dt className="font-semibold text-muted">Confidence:</dt>
                                <dd>{row.confidence.replace(/[_-]+/g, " ")}</dd>
                              </div>
                            )}
                          </dl>
                          {row.delta && (
                            <p className="mt-2 rounded-lg border border-accent-line bg-accent-soft px-3 py-2 text-xs leading-relaxed text-accent-strong">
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
