"use client";

import React from "react";
import { currentLocale, formatDateTime } from "@/i18n/locale";
import { t } from "@/i18n";
import type { JobRun } from "@/lib/openapi.types";

/** Recent background jobs table at the bottom of the plugins page. */
export function JobsSection({ jobs }: { jobs: JobRun[] }) {
  return (
    <section className="mt-8 rounded-2xl border border-line bg-card p-5 shadow-card">
      <h2 className="text-base font-bold tracking-tight text-primary">
        {t("plugins.jobsHeading")}
      </h2>
      {jobs.length === 0 ? (
        <p className="mt-2 text-xs text-muted">{t("plugins.noJobs")}</p>
      ) : (
        <div className="mt-3 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <caption className="sr-only">{t("plugins.jobsCaption")}</caption>
            <thead className="border-b border-line text-[11px] font-bold uppercase tracking-wider text-muted">
              <tr>
                <th scope="col" className="py-2.5 pr-4">{t("plugins.jobType")}</th>
                <th scope="col" className="py-2.5 pr-4">{t("plugins.jobStatus")}</th>
                <th scope="col" className="py-2.5 pr-4">{t("settings.attempts")}</th>
                <th scope="col" className="py-2.5 pr-4">{t("plugins.jobCreated")}</th>
                <th scope="col" className="py-2.5">{t("plugins.jobError")}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {jobs.slice(0, 15).map((j) => (
                <tr key={j.id}>
                  <td className="py-2.5 pr-4 font-mono font-semibold text-primary">
                    {j.job_type}
                  </td>
                  <td className="py-2.5 pr-4">
                    <span
                      className={`inline-flex rounded-full px-2 py-0.5 text-[11px] font-semibold capitalize ${
                        j.status === "succeeded"
                          ? "bg-success-soft text-success-strong"
                          : j.status === "failed"
                            ? "bg-danger-soft text-danger-strong"
                            : "bg-warning-soft text-warning-strong"
                      }`}
                    >
                      {j.status}
                    </span>
                  </td>
                  <td className="tabular-nums py-2.5 pr-4">{j.attempts}</td>
                  <td className="tabular-nums py-2.5 pr-4 text-muted">
                    {formatDateTime(currentLocale(), j.created_at)}
                  </td>
                  <td className="py-2.5 text-danger-strong">{j.error_message || "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
