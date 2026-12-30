"use client";

import { AlertTriangle, BadgeCheck, HelpCircle } from "lucide-react";
import { t } from "@/i18n";
import {
  isDraftReview,
  reviewStatusLabel,
  type CommonControlSummary,
} from "@/lib/common-controls";

/**
 * Honest mapping-review chip: draft is amber and says so, expert-reviewed is
 * green, and an unstated review status is shown as unstated — never implied
 * to be reviewed.
 */
export function MappingReviewChip({
  reviewStatus,
  draftMapping = false,
}: {
  reviewStatus: string | null;
  draftMapping?: boolean;
}) {
  const draft = draftMapping || isDraftReview(reviewStatus);
  const label = draft ? "Draft mapping" : reviewStatusLabel(reviewStatus);
  const reviewed = !draft && label === "Expert reviewed";
  const styles = draft
    ? "border-amber-300 bg-amber-50 text-amber-800"
    : reviewed
      ? "border-emerald-300 bg-emerald-50 text-emerald-800"
      : "border-slate-300 bg-slate-50 text-slate-600";
  const Icon = draft ? AlertTriangle : reviewed ? BadgeCheck : HelpCircle;
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] font-semibold ${styles}`}
      title={
        draft
          ? "This mapping has not had expert review yet. It is not proof that the clauses are legally equivalent."
          : undefined
      }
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
