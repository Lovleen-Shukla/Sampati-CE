"use client";

import React, { useEffect, useState } from "react";
import { t } from "@/i18n";
import {
  applyThemePreference,
  isThemePreference,
  storedThemePreference,
  type ThemePreference,
} from "@/lib/theme";

/**
 * Theme override: System (follow the OS), Light or Dark. The choice is
 * kept in localStorage, so it survives reload and sign-in on this device.
 */
export function ThemeSelect({ variant = "sidebar" }: { variant?: "sidebar" | "login" }) {
  const [preference, setPreference] = useState<ThemePreference>("system");

  useEffect(() => {
    const stored = storedThemePreference();
    setPreference(stored);
    applyThemePreference(stored);
    // Follow live OS changes while the preference is "system".
    const media = window.matchMedia("(prefers-color-scheme: dark)");
    const onChange = () => {
      if (storedThemePreference() === "system") applyThemePreference("system");
    };
    media.addEventListener("change", onChange);
    return () => media.removeEventListener("change", onChange);
  }, []);

  const onSelect = (value: string) => {
    if (!isThemePreference(value)) return;
    setPreference(value);
    applyThemePreference(value);
  };

  const sidebar = variant === "sidebar";
  return (
    <div>
      <label
        htmlFor={sidebar ? "theme-select" : "theme-select-login"}
        className={
          sidebar
            ? "mb-1 block text-[11px] font-medium text-navy-200"
            : "mb-1 block text-[11px] font-medium text-white/80"
        }
      >
        {t("theme.label")}
      </label>
      <select
        id={sidebar ? "theme-select" : "theme-select-login"}
        value={preference}
        onChange={(event) => onSelect(event.target.value)}
        className={
          sidebar
            ? "w-full rounded-xl border border-white/15 bg-white/5 px-3 py-2 text-xs font-semibold text-white"
            : "rounded-xl border border-white/20 bg-navy-950/60 px-3 py-2 text-xs font-semibold text-white"
        }
      >
        <option value="system" className="text-navy-950">
          {t("theme.system")}
        </option>
        <option value="light" className="text-navy-950">
          {t("theme.light")}
        </option>
        <option value="dark" className="text-navy-950">
          {t("theme.dark")}
        </option>
      </select>
    </div>
  );
}
