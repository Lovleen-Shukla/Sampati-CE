"use client";

import { t } from "@/i18n";
import type { ControlStatus } from "@/lib/openapi.types";

const STYLES: Record<ControlStatus, string> = {
  pass: "bg-emerald-500/10 text-success-strong border-emerald-500/30 ring-1 ring-emerald-500/15",
  fail: "bg-rose-500/10 text-danger-strong border-rose-500/30 ring-1 ring-rose-500/15",
  partial: "bg-amber-500/10 text-warning-strong border-amber-500/30 ring-1 ring-amber-500/15",
  unknown: "bg-surface-muted text-primary border-line-strong ring-1 ring-line",
  accepted_risk: "bg-warning-soft text-warning-strong border-warning-line ring-1 ring-warning-line",
  false_positive: "bg-info-soft text-info-strong border-info-line ring-1 ring-info-line",
};

const DOT_STYLES: Record<ControlStatus, string> = {
  pass: "bg-emerald-500",
  fail: "bg-rose-500 shadow-[0_0_6px_rgba(244,63,94,0.65)]",
  partial: "bg-amber-500",
  unknown: "bg-faint",
  accepted_risk: "bg-amber-500",
  false_positive: "bg-blue-500",
};

export function StatusBadge({ status }: { status: ControlStatus }) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-semibold tracking-wide ${STYLES[status] || STYLES.unknown}`}
    >
      <span
        className={`h-1.5 w-1.5 rounded-full ${DOT_STYLES[status] || DOT_STYLES.unknown}`}
        aria-hidden="true"
      />
      {t(`status.${status}`)}
    </span>
  );
}
