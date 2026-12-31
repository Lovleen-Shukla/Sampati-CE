"use client";

import React, { useState } from "react";
import { Check, Copy } from "lucide-react";
import { t } from "@/i18n";

export function CopyChip({
  value,
  display,
  prefix,
  className = "",
}: {
  value: string;
  display?: string;
  prefix?: string;
  className?: string;
}) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async (e: React.MouseEvent) => {
    e.stopPropagation();
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      // Clipboard API unavailable in restricted contexts
    }
  };

  const accessibleLabel = copied
    ? t("copyChip.copiedLabel").replace("{value}", () => String(value))
    : t("copyChip.copyLabel").replace("{value}", () => String((prefix ? `${prefix}` : "") + value));

  return (
    <>
      <button
        type="button"
        onClick={handleCopy}
        aria-label={accessibleLabel}
        title={t("copyChip.copyLabel").replace("{value}", () => String(value))}
        className={`inline-flex items-center gap-1.5 rounded-md border border-line bg-surface-muted px-2 py-0.5 font-mono text-[11px] font-medium text-primary transition hover:border-line-strong hover:bg-surface-muted hover:text-primary ${className}`}
      >
        {prefix && <span className="text-muted">{prefix}</span>}
        <span className="tabular-nums">{display || value}</span>
        {copied ? (
          <Check className="h-3 w-3 text-success-strong" aria-hidden="true" />
        ) : (
          <Copy className="h-3 w-3 text-muted" aria-hidden="true" />
        )}
      </button>
      <span className="sr-only" aria-live="polite">
        {copied ? t("copyChip.copiedToClipboard") : ""}
      </span>
    </>
  );
}
