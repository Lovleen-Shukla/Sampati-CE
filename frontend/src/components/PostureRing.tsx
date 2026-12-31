"use client";

import { HelpCircle, ShieldAlert, ShieldCheck } from "lucide-react";
import { t } from "@/i18n";

export function PostureRing({
  score,
  label,
  passingControls,
  totalControls,
  unevaluated = false,
}: {
  score: number;
  label: string;
  passingControls?: number;
  totalControls?: number;
  /** Nothing evaluated yet: neutral state, never a red 0% (#128). */
  unevaluated?: boolean;
}) {
  const clamped = Math.max(0, Math.min(100, score));
  const radius = 52;
  const circumference = 2 * Math.PI * radius;
  const strokeDashoffset = circumference - ((unevaluated ? 0 : clamped) / 100) * circumference;

  const isHealthy = !unevaluated && clamped >= 80;
  const isWarning = !unevaluated && clamped >= 50 && clamped < 80;
  const gradStart = unevaluated
    ? "#94A3B8"
    : isHealthy
      ? "#10B981"
      : isWarning
        ? "#C8102E"
        : "#F43F5E";
  const gradEnd = unevaluated
    ? "#64748B"
    : isHealthy
      ? "#059669"
      : isWarning
        ? "#D97706"
        : "#E11D48";
  const badgeStyle = unevaluated
    ? "bg-surface-muted text-muted border-line"
    : isHealthy
      ? "bg-success-soft text-success-strong border-success-line"
      : isWarning
        ? "bg-accent-soft text-accent-strong border-accent-line"
        : "bg-danger-soft text-danger-strong border-danger-line";
  const badgeText = unevaluated
    ? t("postureRing.notYetEvaluated")
    : isHealthy
      ? t("postureRing.strong")
      : isWarning
        ? t("postureRing.moderate")
        : totalControls === 0
          ? t("postureRing.awaitingControls")
          : t("postureRing.attentionRequired");

  return (
    <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:gap-5">
      <div
        className="relative h-32 w-32 shrink-0 self-center sm:self-auto"
        role="img"
        aria-label={unevaluated ? `${label}: ${t("postureRing.notYetEvaluated")}` : `${label}: ${clamped.toFixed(1)}%`}
      >
        <svg
          viewBox="0 0 128 128"
          className="h-32 w-32 -rotate-90 drop-shadow-sm"
          aria-hidden="true"
        >
          <defs>
            <linearGradient id="posture-ring-grad" x1="0%" y1="0%" x2="100%" y2="100%">
              <stop offset="0%" stopColor={gradStart} />
              <stop offset="100%" stopColor={gradEnd} />
            </linearGradient>
          </defs>
          <circle
            cx="64"
            cy="64"
            r={radius}
            fill="none"
            stroke="var(--surface-strong)"
            strokeWidth="11"
          />
          <circle
            cx="64"
            cy="64"
            r={radius}
            fill="none"
            stroke="url(#posture-ring-grad)"
            strokeWidth="11"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={strokeDashoffset}
            className="transition-all duration-700 ease-out"
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center" aria-hidden="true">
          <span className="tabular-nums text-2xl font-extrabold tracking-tight text-primary">
            {unevaluated ? "—" : `${clamped.toFixed(0)}%`}
          </span>
          <span className="text-[10px] font-bold uppercase tracking-widest text-muted">
            {t("postureRing.pass")}
          </span>
        </div>
      </div>

      <div className="min-w-0 flex-1 space-y-2">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-sm font-bold text-primary">{label}</span>
          <span
            className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider ${badgeStyle}`}
          >
            {unevaluated ? (
              <HelpCircle className="h-3 w-3" aria-hidden="true" />
            ) : isHealthy ? (
              <ShieldCheck className="h-3 w-3" aria-hidden="true" />
            ) : (
              <ShieldAlert className="h-3 w-3" aria-hidden="true" />
            )}
            {badgeText}
          </span>
        </div>

        <p className="text-xs leading-relaxed text-muted">
          {unevaluated
            ? t("postureRing.notYetEvaluatedExplanation")
            : t("postureRing.explanation")}
        </p>

        {typeof passingControls === "number" && typeof totalControls === "number" && (
          <div className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-lg bg-surface-muted px-2.5 py-1 text-xs font-semibold text-primary">
            <span className="tabular-nums font-bold">{passingControls}</span>
            <span className="text-muted">{t("trend.of")}</span>
            <span className="tabular-nums font-bold">{totalControls}</span>
            <span className="text-muted">{t("trend.controlsPassing")}</span>
          </div>
        )}
      </div>
    </div>
  );
}
