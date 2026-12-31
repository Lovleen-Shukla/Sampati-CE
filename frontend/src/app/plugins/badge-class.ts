import type { BadgeTone } from "@/lib/marketplace-badges";

export function badgeClass(tone: BadgeTone): string {
  if (tone === "verified") return "border-success-line bg-success-soft text-success-strong";
  if (tone === "danger") return "border-danger-line bg-danger-soft text-danger-strong";
  if (tone === "warning") return "border-warning-line bg-warning-soft text-warning-strong";
  return "border-line bg-surface-muted text-primary";
}
