"use client";

import React from "react";
import { ArrowUpRight } from "lucide-react";
import { t } from "@/i18n";
import { ENTERPRISE_URL, type EnterpriseHintSurface } from "@/lib/enterprise";

/**
 * One-click path from an Enterprise Edition hint to pricing/contact.
 * Always a visible link (never hover-only, so it works on mobile) and
 * never a prompt: single-admin users who are happy in CE are not nagged.
 */
export function EnterpriseUpgradeLink({
  surface,
  className = "inline-flex items-center gap-1 text-xs font-bold text-accent-strong hover:underline",
}: {
  surface: EnterpriseHintSurface;
  className?: string;
}) {
  return (
    <a
      href={ENTERPRISE_URL}
      target="_blank"
      rel="noreferrer"
      data-enterprise-hint={surface}
      className={className}
    >
      {t("enterprise.linkLabel")}
      <ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />
    </a>
  );
}

/** Settings-sized explanation: what EE adds and how data moves to it. */
export function EnterpriseUpgradeCard() {
  return (
    <div className="mt-3 rounded-xl border border-line bg-surface-muted px-3.5 py-3">
      <p className="text-sm text-muted">{t("enterprise.cardBody")}</p>
      <p className="mt-2 text-xs leading-relaxed text-muted">
        <strong className="text-primary">{t("enterprise.migrationTitle")}</strong>{" "}
        {t("enterprise.migrationBody")}
      </p>
      <p className="mt-2.5">
        <EnterpriseUpgradeLink surface="settings" />
      </p>
    </div>
  );
}
