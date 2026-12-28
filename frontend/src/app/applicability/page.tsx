"use client";

import React, { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import {
  ArrowRight,
  CircleCheck,
  CircleDashed,
  CircleHelp,
  CircleMinus,
  CirclePlus,
  RotateCcw,
  Scale,
} from "lucide-react";
import { AppShell } from "@/components/AppShell";
import { t } from "@/i18n";
import { api } from "@/lib/api-client";
import {
  EMPTY_ANSWERS,
  countByVerdict,
  humanize,
  isComplete,
  parseSavedAnswers,
  rankPacks,
  regionOptions,
  type Answers,
  type Assessment,
  type Reason,
  type Tri,
  type Verdict,
} from "@/lib/applicability";
import type { PackApplicability } from "@/lib/openapi.types";

const STORAGE_KEY = "sampati.applicability.answers.v1";
const TRI_OPTIONS: Tri[] = ["yes", "no", "unsure"];

const VERDICT_STYLE: Record<Verdict, { icon: typeof CircleCheck; className: string }> = {
  recommended: { icon: CircleCheck, className: "border-emerald-200 bg-emerald-50 text-emerald-800" },
  check: { icon: CircleHelp, className: "border-saffron-200 bg-saffron-50 text-saffron-700" },
  optional: { icon: CirclePlus, className: "border-navy-200 bg-navy-50 text-navy-800" },
  unlikely: { icon: CircleMinus, className: "border-slate-200 bg-slate-50 text-slate-600" },
  unknown: { icon: CircleDashed, className: "border-slate-200 bg-white text-slate-600" },
};

function choiceClass(selected: boolean): string {
  return selected
    ? "rounded-xl border border-navy-700 bg-navy-700 px-3.5 py-2 text-sm font-semibold text-white shadow-sm"
    : "rounded-xl border border-slate-300 bg-white px-3.5 py-2 text-sm font-medium text-navy-800 shadow-2xs transition hover:border-navy-300";
}

function ReasonLine({ reason }: { reason: Reason }) {
  return (
    <li className="leading-relaxed">
      {t(`applicability.reason.${reason.code}`)}
      {reason.values.length > 0 && (
        <span className="font-semibold text-navy-900"> {reason.values.join(", ")}</span>
      )}
    </li>
  );
}

function TriQuestion({
  legend,
  hint,
  value,
  onChange,
}: {
  legend: string;
  hint: string;
  value: Tri | null;
  onChange: (next: Tri) => void;
}) {
  return (
    <fieldset className="rounded-2xl border border-slate-200/80 bg-white p-5 shadow-card">
      <legend className="float-left w-full text-sm font-bold text-navy-900">{legend}</legend>
      <p className="clear-both pt-1 text-xs text-slate-500">{hint}</p>
      <div className="mt-3 flex flex-wrap gap-2">
        {TRI_OPTIONS.map((option) => (
          <button
            key={option}
            type="button"
            aria-pressed={value === option}
            onClick={() => onChange(option)}
            className={choiceClass(value === option)}
          >
            {t(`applicability.answer.${option}`)}
          </button>
        ))}
      </div>
    </fieldset>
  );
}

function PackCard({ assessment }: { assessment: Assessment }) {
  const { pack, verdict, reasons, notes } = assessment;
  const style = VERDICT_STYLE[verdict];
  const Icon = style.icon;
  return (
    <li className="rounded-2xl border border-slate-200/80 bg-white p-5 shadow-card">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h3 className="text-base font-bold text-navy-900">{pack.framework || pack.name}</h3>
          <p className="text-xs text-slate-500">
            {pack.name}
            {pack.framework_version ? ` · ${pack.framework_version}` : ""} · {pack.control_count}{" "}
            {t(pack.control_count === 1 ? "applicability.control" : "applicability.controls")}
          </p>
        </div>
        <span
          className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-bold ${style.className}`}
        >
          <Icon className="h-3.5 w-3.5" aria-hidden="true" />
          {t(`applicability.verdict.${verdict}`)}
        </span>
      </div>

      <div className="mt-3 text-sm text-slate-700">
        <div className="text-[11px] font-bold uppercase tracking-wider text-navy-700">
          {t("applicability.whyHeading")}
        </div>
        <ul className="mt-1.5 list-disc space-y-1 pl-5">
          {reasons.map((reason) => (
            <ReasonLine key={reason.code} reason={reason} />
          ))}
        </ul>
      </div>

      {notes.length > 0 && (
        <div className="mt-3 rounded-xl border border-slate-200 bg-slate-50/70 p-3 text-xs text-slate-600">
          <div className="text-[11px] font-bold uppercase tracking-wider text-navy-700">
            {t("applicability.packSaysHeading")}
          </div>
          <ul className="mt-1.5 list-disc space-y-1 pl-5">
            {notes.map((note) => (
              <ReasonLine key={note.code} reason={note} />
            ))}
          </ul>
        </div>
      )}

      <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500">
        <span>
          {pack.scope
            ? `${t("applicability.reviewStatus")} ${pack.review_status ? humanize(pack.review_status) : t("applicability.reviewStatusUnknown")}`
            : ""}
        </span>
        <Link
          href="/controls"
          className="inline-flex items-center gap-1 font-semibold text-navy-700 underline-offset-2 hover:underline"
        >
          {t("applicability.viewControls")}
          <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
        </Link>
      </div>
    </li>
  );
}

export default function ApplicabilityPage() {
  const [packs, setPacks] = useState<PackApplicability[]>([]);
  const [answers, setAnswers] = useState<Answers>(EMPTY_ANSWERS);
  const [restored, setRestored] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .applicabilityPacks()
      .then((res) => setPacks(res.packs))
      .catch((err) => setError(err instanceof Error ? err.message : t("applicability.loadFailed")))
      .finally(() => setLoading(false));
  }, []);

  // Answers stay in this browser only. Nothing about them is sent to the server.
  useEffect(() => {
    try {
      setAnswers(parseSavedAnswers(window.localStorage.getItem(STORAGE_KEY)));
    } catch {
      // Storage unavailable: start blank.
    }
    setRestored(true);
  }, []);

  useEffect(() => {
    if (!restored) return;
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(answers));
    } catch {
      // Storage unavailable: answers just will not survive a reload.
    }
  }, [answers, restored]);

  const regions = useMemo(() => regionOptions(packs), [packs]);
  const complete = isComplete(answers);
  const ranked = useMemo(() => (complete ? rankPacks(packs, answers) : []), [complete, packs, answers]);
  const counts = useMemo(() => countByVerdict(ranked), [ranked]);

  const toggleRegion = (code: string) =>
    setAnswers((prev) => {
      const current = prev.regions ?? [];
      const next = current.includes(code) ? current.filter((c) => c !== code) : [...current, code];
      return { ...prev, regions: next };
    });

  return (
    <AppShell>
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-extrabold tracking-tight text-navy-900">{t("applicability.title")}</h1>
          <p className="mt-1 max-w-3xl text-sm text-slate-600">{t("applicability.subtitle")}</p>
        </div>
        <button
          type="button"
          onClick={() => setAnswers(EMPTY_ANSWERS)}
          className="inline-flex items-center gap-2 rounded-xl border border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-navy-800 shadow-2xs transition hover:border-navy-300"
        >
          <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
          {t("applicability.reset")}
        </button>
      </div>

      <div
        role="note"
        className="mt-5 flex gap-3 rounded-2xl border border-saffron-200 bg-saffron-50/70 p-4 text-sm text-saffron-700"
      >
        <Scale className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
        <div>
          <p className="font-bold">{t("applicability.disclaimerTitle")}</p>
          <p className="mt-1 leading-relaxed">{t("applicability.disclaimerBody")}</p>
        </div>
      </div>

      {error && (
        <div role="alert" className="mt-4 rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-800">
          {error}
        </div>
      )}

      {loading ? (
        <div className="mt-6 space-y-3">
          {Array.from({ length: 3 }).map((_, i) => (
            <div key={i} className="h-24 animate-pulse rounded-2xl bg-white" />
          ))}
        </div>
      ) : packs.length === 0 && !error ? (
        <div className="mt-6 rounded-2xl border border-dashed border-slate-300 bg-white p-10 text-center text-sm font-medium text-slate-500 shadow-card">
          {t("applicability.noPacks")}{" "}
          <Link href="/plugins?install=1" className="font-semibold text-navy-700 underline">
            {t("applicability.installPack")}
          </Link>
        </div>
      ) : (
        <>
          <div className="mt-6 grid gap-4 lg:grid-cols-3">
            <fieldset className="rounded-2xl border border-slate-200/80 bg-white p-5 shadow-card">
              <legend className="float-left w-full text-sm font-bold text-navy-900">
                {t("applicability.q1.legend")}
              </legend>
              <p className="clear-both pt-1 text-xs text-slate-500">{t("applicability.q1.hint")}</p>
              <div className="mt-3 flex flex-wrap gap-2">
                {regions.map((region) => {
                  const selected = answers.regions?.includes(region.code) ?? false;
                  return (
                    <button
                      key={region.code}
                      type="button"
                      aria-pressed={selected}
                      onClick={() => toggleRegion(region.code)}
                      className={choiceClass(selected)}
                    >
                      {region.label}
                    </button>
                  );
                })}
                <button
                  type="button"
                  aria-pressed={answers.regions !== null && answers.regions.length === 0}
                  onClick={() => setAnswers((prev) => ({ ...prev, regions: [] }))}
                  className={choiceClass(answers.regions !== null && answers.regions.length === 0)}
                >
                  {t("applicability.q1.none")}
                </button>
              </div>
            </fieldset>
            <TriQuestion
              legend={t("applicability.q2.legend")}
              hint={t("applicability.q2.hint")}
              value={answers.personalData}
              onChange={(personalData) => setAnswers((prev) => ({ ...prev, personalData }))}
            />
            <TriQuestion
              legend={t("applicability.q3.legend")}
              hint={t("applicability.q3.hint")}
              value={answers.wantsStandard}
              onChange={(wantsStandard) => setAnswers((prev) => ({ ...prev, wantsStandard }))}
            />
          </div>

          <section className="mt-8" aria-live="polite">
            <h2 className="text-base font-bold tracking-tight text-navy-900">{t("applicability.resultsHeading")}</h2>
            {!complete ? (
              <p className="mt-2 rounded-2xl border border-dashed border-slate-300 bg-white p-6 text-sm text-slate-500">
                {t("applicability.answerAll")}
              </p>
            ) : (
              <>
                <p className="mt-1 text-xs text-slate-600">
                  {(["recommended", "check", "optional", "unlikely", "unknown"] as const)
                    .filter((v) => counts[v] > 0)
                    .map((v) => `${counts[v]} ${t(`applicability.verdict.${v}`).toLowerCase()}`)
                    .join(" · ")}
                </p>
                <ul className="mt-3 space-y-3">
                  {ranked.map((assessment) => (
                    <PackCard key={assessment.pack.plugin_id} assessment={assessment} />
                  ))}
                </ul>
                <p className="mt-4 text-xs leading-relaxed text-slate-500">{t("applicability.footnote")}</p>
              </>
            )}
          </section>
        </>
      )}
    </AppShell>
  );
}
