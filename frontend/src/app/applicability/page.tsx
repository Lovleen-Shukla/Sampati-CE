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
import type { ApplicabilityAnswersState, PackApplicability } from "@/lib/openapi.types";
import { useAuth } from "@/lib/auth-context";

const STORAGE_KEY = "sampati.applicability.answers.v1";
const TRI_OPTIONS: Tri[] = ["yes", "no", "unsure"];

const VERDICT_STYLE: Record<Verdict, { icon: typeof CircleCheck; className: string }> = {
  recommended: { icon: CircleCheck, className: "border-success-line bg-success-soft text-success-strong" },
  check: { icon: CircleHelp, className: "border-accent-line bg-accent-soft text-accent-strong" },
  optional: { icon: CirclePlus, className: "border-line bg-surface-muted text-primary" },
  unlikely: { icon: CircleMinus, className: "border-line bg-surface-muted text-muted" },
  unknown: { icon: CircleDashed, className: "border-line bg-card text-muted" },
};

function choiceClass(selected: boolean): string {
  return selected
    ? "rounded-xl border border-action bg-action px-3.5 py-2 text-sm font-semibold text-action-text shadow-sm"
    : "rounded-xl border border-line-strong bg-card px-3.5 py-2 text-sm font-medium text-primary shadow-2xs transition hover:border-line-strong";
}

function ReasonLine({ reason }: { reason: Reason }) {
  return (
    <li className="leading-relaxed">
      {t(`applicability.reason.${reason.code}`)}
      {reason.values.length > 0 && (
        <span className="font-semibold text-primary"> {reason.values.join(", ")}</span>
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
    <fieldset className="rounded-2xl border border-line bg-card p-5 shadow-card">
      <legend className="float-left w-full text-sm font-bold text-primary">{legend}</legend>
      <p className="clear-both pt-1 text-xs text-muted">{hint}</p>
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
    <li className="rounded-2xl border border-line bg-card p-5 shadow-card">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h3 className="text-base font-bold text-primary">{pack.framework || pack.name}</h3>
          <p className="text-xs text-muted">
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

      <div className="mt-3 text-sm text-primary">
        <div className="text-[11px] font-bold uppercase tracking-wider text-primary">
          {t("applicability.whyHeading")}
        </div>
        <ul className="mt-1.5 list-disc space-y-1 pl-5">
          {reasons.map((reason) => (
            <ReasonLine key={reason.code} reason={reason} />
          ))}
        </ul>
      </div>

      {notes.length > 0 && (
        <div className="mt-3 rounded-xl border border-line bg-surface-muted p-3 text-xs text-muted">
          <div className="text-[11px] font-bold uppercase tracking-wider text-primary">
            {t("applicability.packSaysHeading")}
          </div>
          <ul className="mt-1.5 list-disc space-y-1 pl-5">
            {notes.map((note) => (
              <ReasonLine key={note.code} reason={note} />
            ))}
          </ul>
        </div>
      )}

      <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-xs text-muted">
        <span />
        <Link
          href="/controls"
          className="inline-flex items-center gap-1 font-semibold text-primary underline-offset-2 hover:underline"
        >
          {t("applicability.viewControls")}
          <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
        </Link>
      </div>
    </li>
  );
}

export default function ApplicabilityPage() {
  const { hasRole } = useAuth();
  const [packs, setPacks] = useState<PackApplicability[]>([]);
  const [applied, setApplied] = useState<ApplicabilityAnswersState | null>(null);
  const [applyBusy, setApplyBusy] = useState(false);
  const [applyNotice, setApplyNotice] = useState<string | null>(null);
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
    api
      .applicabilityAnswers()
      .then((state) => {
        setApplied(state);
        // Answers already applied to posture are the workspace's
        // answers: show those, not a stale browser copy.
        if (state.applied && state.answers) {
          setAnswers({
            regions: state.answers.regions,
            personalData: state.answers.personalData,
            wantsStandard: state.answers.wantsStandard,
          });
        }
      })
      .catch(() => setApplied(null));
  }, []);

  // Answers stay in this browser until the user explicitly applies
  // them to posture; only then are they saved for the workspace.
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

  const handleApply = async () => {
    if (!complete || applyBusy) return;
    setApplyBusy(true);
    setError(null);
    setApplyNotice(null);
    try {
      const state = await api.applyApplicabilityAnswers(answers);
      setApplied(state);
      setApplyNotice(
        state.excluded_frameworks.length > 0
          ? t("applicability.appliedNotice").replace("{frameworks}", () =>
              state.excluded_frameworks.join(", ")
            )
          : t("applicability.appliedNoneExcluded")
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : t("applicability.applyFailed"));
    } finally {
      setApplyBusy(false);
    }
  };

  const handleClearApplied = async () => {
    if (applyBusy) return;
    setApplyBusy(true);
    setError(null);
    try {
      setApplied(await api.clearApplicabilityAnswers());
      setApplyNotice(t("applicability.clearedNotice"));
    } catch (err) {
      setError(err instanceof Error ? err.message : t("applicability.applyFailed"));
    } finally {
      setApplyBusy(false);
    }
  };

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
          <h1 className="text-2xl font-extrabold tracking-tight text-primary">{t("applicability.title")}</h1>
          <p className="mt-1 max-w-3xl text-sm text-muted">{t("applicability.subtitle")}</p>
        </div>
        <button
          type="button"
          onClick={() => {
            setAnswers(EMPTY_ANSWERS);
            setApplyNotice(null);
            if (applied?.applied && hasRole("editor")) void handleClearApplied();
          }}
          className="inline-flex items-center gap-2 rounded-xl border border-line-strong bg-card px-3.5 py-2 text-xs font-semibold text-primary shadow-2xs transition hover:border-line-strong"
        >
          <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
          {t("applicability.reset")}
        </button>
      </div>

      <div
        role="note"
        className="mt-5 flex gap-3 rounded-2xl border border-accent-line bg-accent-soft p-4 text-sm text-accent-strong"
      >
        <Scale className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
        <div>
          <p className="font-bold">{t("applicability.disclaimerTitle")}</p>
          <p className="mt-1 leading-relaxed">{t("applicability.disclaimerBody")}</p>
        </div>
      </div>

      {error && (
        <div role="alert" className="mt-4 rounded-xl border border-danger-line bg-danger-soft px-4 py-3 text-sm text-danger-strong">
          {error}
        </div>
      )}

      {loading ? (
        <div className="mt-6 space-y-3">
          {Array.from({ length: 3 }).map((_, i) => (
            <div key={i} className="h-24 animate-pulse rounded-2xl bg-card" />
          ))}
        </div>
      ) : packs.length === 0 && !error ? (
        <div className="mt-6 rounded-2xl border border-dashed border-line-strong bg-card p-10 text-center text-sm font-medium text-muted shadow-card">
          {t("applicability.noPacks")}{" "}
          <Link href="/plugins?install=1" className="font-semibold text-primary underline">
            {t("applicability.installPack")}
          </Link>
        </div>
      ) : (
        <>
          <div className="mt-6 grid gap-4 lg:grid-cols-3">
            <fieldset className="rounded-2xl border border-line bg-card p-5 shadow-card">
              <legend className="float-left w-full text-sm font-bold text-primary">
                {t("applicability.q1.legend")}
              </legend>
              <p className="clear-both pt-1 text-xs text-muted">{t("applicability.q1.hint")}</p>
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
            <h2 className="text-base font-bold tracking-tight text-primary">{t("applicability.resultsHeading")}</h2>
            {!complete ? (
              <p className="mt-2 rounded-2xl border border-dashed border-line-strong bg-card p-6 text-sm text-muted">
                {t("applicability.answerAll")}
              </p>
            ) : (
              <>
                <div className="mt-3 rounded-2xl border border-line bg-card p-4 shadow-card">
                  <p className="text-xs leading-relaxed text-muted">
                    {applied?.applied
                      ? applied.excluded_frameworks.length > 0
                        ? t("applicability.appliedNotice").replace(
                            "{frameworks}",
                            () => applied.excluded_frameworks.join(", ")
                          )
                        : t("applicability.appliedNoneExcluded")
                      : t("applicability.notApplied")}
                  </p>
                  <p className="mt-1 text-xs leading-relaxed text-muted">
                    {t("applicability.applyHint")}
                  </p>
                  {applyNotice && (
                    <p role="status" className="mt-2 text-xs font-semibold text-success-strong">
                      {applyNotice}
                    </p>
                  )}
                  {hasRole("editor") && (
                    <div className="mt-3 flex flex-wrap gap-2">
                      <button
                        type="button"
                        disabled={applyBusy}
                        onClick={() => void handleApply()}
                        className="rounded-xl bg-action px-4 py-2 text-xs font-semibold text-action-text shadow-sm transition hover:bg-action-hover disabled:opacity-60"
                      >
                        {t("applicability.applyToPosture")}
                      </button>
                      {applied?.applied && (
                        <button
                          type="button"
                          disabled={applyBusy}
                          onClick={() => void handleClearApplied()}
                          className="rounded-xl border border-line-strong bg-card px-4 py-2 text-xs font-semibold text-primary transition hover:bg-surface-muted disabled:opacity-60"
                        >
                          {t("applicability.clearApplied")}
                        </button>
                      )}
                    </div>
                  )}
                </div>
                <p className="mt-3 text-xs text-muted">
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
                <p className="mt-4 text-xs leading-relaxed text-muted">{t("applicability.footnote")}</p>
              </>
            )}
          </section>
        </>
      )}
    </AppShell>
  );
}
