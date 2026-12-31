"use client";

import type { Severity } from "@/lib/openapi.types";

const STYLES: Record<Severity, string> = {
  critical: "bg-rose-950 text-rose-100 border-rose-800 shadow-sm",
  high: "bg-accent-soft text-accent-strong border-accent-line",
  medium: "bg-surface-muted text-primary border-line",
  low: "bg-surface-muted text-muted border-line",
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider ${STYLES[severity] || STYLES.medium}`}
    >
      {severity}
    </span>
  );
}
