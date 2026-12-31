"use client";

import { BadgeCheck } from "lucide-react";
import { t } from "@/i18n";
import type { CommonControlSummary } from "@/lib/common-controls";

/** Mapping chip: shipped mappings are final. */
export function MappingReviewChip() {
  return (
    <span className="inline-flex items-center gap-1 rounded-full border border-success-line bg-success-soft px-2 py-0.5 text-[11px] font-semibold text-success-strong">
      <BadgeCheck className="h-3 w-3" aria-hidden="true" />
      Final mapping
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
