"use client";

import { BadgeCheck, HelpCircle } from "lucide-react";
import { t } from "@/i18n";
import {
  reviewStatusLabel,
  type CommonControlSummary,
} from "@/lib/common-controls";

/** Mapping chip: shipped mappings are final; unstated stays unstated. */
export function MappingReviewChip({
  reviewStatus,
}: {
  reviewStatus: string | null;
}) {
  const label = reviewStatusLabel(reviewStatus);
  const final = label === "Final mapping";
  const styles = final
    ? "border-emerald-300 bg-emerald-50 text-emerald-800"
    : "border-slate-300 bg-slate-50 text-slate-600";
  const Icon = final ? BadgeCheck : HelpCircle;
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] font-semibold ${styles}`}
    >
      <Icon className="h-3 w-3" aria-hidden="true" />
      {label}
    </span>
  );
}

/** "Covers N requirements in M frameworks", or an honest unknown. */
export function coversLabel(control: CommonControlSummary): string {
  if (control.coversCount === null) return t("commonControls.coversUnknown");
  const frameworks = control.frameworksCount;
  if (frameworks === null) {
    return `Covers ${control.coversCount} ${control.coversCount === 1 ? "requirement" : "requirements"}`;
  }
  return t("commonControls.covers")
    .replace("{count}", String(control.coversCount))
    .replace("{frameworks}", String(frameworks));
}
