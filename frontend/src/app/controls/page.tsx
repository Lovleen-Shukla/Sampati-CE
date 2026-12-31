"use client";

import React, { useDeferredValue, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { BookOpenCheck, ChevronDown, Layers, Search, Sparkles } from "lucide-react";
import { AppShell } from "@/components/AppShell";
import { EnterpriseUpgradeLink } from "@/components/EnterpriseUpgrade";
import { SeverityBadge } from "@/components/SeverityBadge";
import { t } from "@/i18n";
import { api } from "@/lib/api-client";
import {
  NO_REQUIREMENT,
  groupByRequirement,
  mappedFrameworks,
  requirementLabel,
  searchControls,
  summarizeMapping,
  type RequirementGroup,
} from "@/lib/control-mapping";
import {
  mappedCommonControlsByRow,
  rowMappingKey,
} from "@/lib/common-controls";
import type { Control, MappingSuggestionResponse } from "@/lib/openapi.types";

type RowCommonControls = Map<string, Array<{ id: string; title: string }>>;

type ViewMode = "controls" | "requirements";

function plural(count: number, oneKey: string, manyKey: string): string {
  return t(count === 1 ? oneKey : manyKey);
}

// Rendering every control of a large requirement group at once is slow and unreadable.
const GROUP_PREVIEW_SIZE = 25;

function ControlCard({
  control: c,
  allGroups,
  rowCommonControls,
}: {
  control: Control;
  allGroups: RequirementGroup[];
  rowCommonControls: RowCommonControls;
}) {
  const mapped = mappedFrameworks(c, allGroups);
  // Only shown when the server actually returned row-level mapping data;
  // missing data must never read as "not yet mapped".
  const commonControls = rowCommonControls.get(rowMappingKey(c.framework, c.control_id));
  const mappingKnown = rowCommonControls.size > 0;
  const otherFrameworks = new Set(mapped.flatMap((m) => m.frameworks.map((f) => f.framework))).size;
  return (
    <details className="group overflow-hidden rounded-2xl border border-line bg-card shadow-card transition hover:border-line">
      <summary className="flex cursor-pointer flex-wrap items-center justify-between gap-2 px-5 py-3.5 text-sm">
        <div className="flex flex-wrap items-center gap-2.5">
          <span className="rounded bg-surface-muted px-2 py-0.5 font-mono text-xs font-bold text-primary">
            {c.control_id}
          </span>
          <span className="font-bold text-primary">{c.title}</span>
          <SeverityBadge severity={c.severity} />
          {mappingKnown &&
            (commonControls && commonControls.length > 0 ? (
              commonControls.map((cc) => (
                <Link
                  key={cc.id}
                  href={`/common-controls/${encodeURIComponent(cc.id)}`}
                  onClick={(e) => e.stopPropagation()}
                  title={`${t("commonControls.mappedTo")}: ${cc.title}`}
                  className="inline-flex items-center gap-1 rounded-md border border-accent-line bg-accent-soft px-2 py-0.5 text-[11px] font-semibold text-accent-strong transition hover:bg-accent-soft"
                >
                  <Layers className="h-3 w-3" aria-hidden="true" />
                  {cc.id}
                </Link>
              ))
            ) : (
              <span className="inline-flex items-center rounded-md border border-dashed border-line-strong bg-surface-muted px-2 py-0.5 text-[11px] font-medium text-muted">
                {t("commonControls.notYetMapped")}
              </span>
            ))}
        </div>
        <div className="flex items-center gap-2.5 text-xs text-muted">
          {mapped.length > 0 && (
            <span
              className="inline-flex items-center gap-1 rounded-md border border-accent-line bg-accent-soft px-2 py-0.5 text-[11px] font-semibold text-accent-strong"
              title={t("controls.sharedEvidenceHint")}
            >
              <Layers className="h-3 w-3" aria-hidden="true" />+{otherFrameworks}{" "}
              {plural(otherFrameworks, "controls.frameworkOne", "controls.frameworksShort")}
            </span>
          )}
          <span className="rounded-md border border-line/60 bg-surface-muted/70 px-2 py-0.5 font-mono text-[11px] font-semibold text-primary">
            {String(c.rule.engine || "yaml")}
          </span>
          <span className="font-medium">
            {c.framework} v{c.framework_version}
          </span>
          <ChevronDown className="h-4 w-4 text-muted transition group-open:rotate-180" aria-hidden="true" />
        </div>
      </summary>
      <div className="space-y-4 border-t border-line bg-surface-muted p-5 text-xs">
        <p className="text-sm leading-relaxed text-primary">{c.description}</p>
        {c.evidence_guidance && (
          <div className="rounded-xl border border-line bg-card p-3">
            <div className="text-[11px] font-bold uppercase tracking-wider text-primary">
              {t("controls.evidenceGuidance")}
            </div>
            <p className="mt-1 leading-relaxed text-muted">{c.evidence_guidance.summary}</p>
            {c.evidence_guidance.missing.map((m) => (
              <div key={m.evidence_type} className="mt-2 rounded-lg bg-surface-muted p-2.5">
                <span className="font-mono font-bold text-primary">
                  {t("controls.missingEvidence")}: {m.evidence_type}
                </span>
                <p className="mt-1 leading-relaxed text-muted">
                  {t("controls.evidenceProvider")}: {m.provider}. {m.action}
                </p>
                {m.required_fields.length > 0 && (
                  <p className="mt-1 font-mono text-[11px] text-muted">
                    {m.required_fields.join(", ")}
                  </p>
                )}
              </div>
            ))}
          </div>
        )}
        {mapped.length > 0 && (
          <div className="rounded-xl border border-accent-line/80 bg-card p-3">
            <div className="text-[11px] font-bold uppercase tracking-wider text-primary">
              {t("controls.mappedHeading")}
            </div>
            <ul className="mt-2 space-y-1.5">
              {mapped.map((m) => (
                <li key={m.requirement} className="flex flex-wrap items-center gap-1.5">
                  <span className="rounded bg-surface-muted px-1.5 py-0.5 font-mono text-[11px] font-semibold text-primary">
                    {m.requirement}
                  </span>
                  <span className="text-muted">{t("controls.alsoUsedBy")}</span>
                  {m.frameworks.map((f) => (
                    <span
                      key={f.framework}
                      className="rounded-full border border-line bg-surface-muted px-2 py-0.5 font-medium text-primary"
                    >
                      {f.framework} <span className="tabular-nums text-muted">({f.count})</span>
                    </span>
                  ))}
                </li>
              ))}
            </ul>
            <p className="mt-2 leading-relaxed text-muted">{t("controls.mappedNote")}</p>
          </div>
        )}
        <div className="grid gap-4 md:grid-cols-2">
          <div>
            <div className="text-[11px] font-bold uppercase tracking-wider text-primary">
              {t("controls.ruleSpecification")}
            </div>
            <pre className="mt-1.5 overflow-x-auto rounded-xl bg-navy-950 p-3.5 font-mono text-[11px] text-navy-100">
              {JSON.stringify(c.rule, null, 2)}
            </pre>
          </div>
          <div className="space-y-2.5">
            <div className="text-[11px] font-bold uppercase tracking-wider text-primary">
              {t("controls.citationsRemediation")}
            </div>
            {c.citations.map((cit, i) => (
              <div key={i} className="rounded-xl border border-line bg-card p-3">
                <div className="font-bold text-primary">
                  {cit.source} — {cit.clause}
                </div>
                {cit.excerpt && <p className="mt-1 leading-relaxed text-muted">{cit.excerpt}</p>}
              </div>
            ))}
            <div className="rounded-xl border border-success-line/70 bg-success-soft p-3 text-primary">
              <span className="font-bold text-success-strong">{t("controls.remediationLabel")} </span>
              {c.remediation}
            </div>
          </div>
        </div>
      </div>
    </details>
  );
}

function RequirementCard({
  group,
  allGroups,
  rowCommonControls,
}: {
  group: RequirementGroup;
  allGroups: RequirementGroup[];
  rowCommonControls: RowCommonControls;
}) {
  const [showAll, setShowAll] = useState(false);
  const shown = showAll ? group.controls : group.controls.slice(0, GROUP_PREVIEW_SIZE);
  const hidden = group.controls.length - shown.length;
  return (
    <details className="group/req overflow-hidden rounded-2xl border border-line bg-card shadow-card transition hover:border-line">
      <summary className="flex cursor-pointer flex-wrap items-center justify-between gap-3 px-5 py-3.5 text-sm">
        <div className="flex flex-wrap items-center gap-2.5">
          <span className="font-bold text-primary">{requirementLabel(group.requirement, t("controls.noEvidenceRequirement"))}</span>
          {group.requirement !== NO_REQUIREMENT && (
            <span className="rounded bg-surface-muted px-2 py-0.5 font-mono text-xs font-semibold text-primary">
              {group.requirement}
            </span>
          )}
          <span className="tabular-nums text-xs text-muted">
            {group.controls.length}{" "}
            {plural(group.controls.length, "controls.controlOne", "controls.controlsShort")} ·{" "}
            {group.frameworks.length}{" "}
            {plural(group.frameworks.length, "controls.frameworkOne", "controls.frameworksShort")}
          </span>
        </div>
        <div className="flex flex-wrap items-center gap-1.5 text-xs">
          {group.frameworks.map((f) => (
            <span
              key={f.framework}
              className="rounded-full border border-line bg-surface-muted px-2 py-0.5 font-medium text-primary"
            >
              {f.framework} <span className="tabular-nums text-muted">({f.count})</span>
            </span>
          ))}
          <ChevronDown
            className="h-4 w-4 text-muted transition group-open/req:rotate-180"
            aria-hidden="true"
          />
        </div>
      </summary>
      <div className="space-y-2.5 border-t border-line bg-surface-muted p-4">
        {shown.map((c) => (
          <ControlCard
            key={c.id}
            control={c}
            allGroups={allGroups}
            rowCommonControls={rowCommonControls}
          />
        ))}
        {hidden > 0 && (
          <button
            type="button"
            onClick={() => setShowAll(true)}
            className="rounded-xl border border-line-strong bg-card px-3.5 py-2 text-xs font-semibold text-primary shadow-2xs transition hover:border-line-strong"
          >
            {t("controls.showRemaining").replace("{count}", String(hidden))}
          </button>
        )}
      </div>
    </details>
  );
}

export default function ControlsPage() {
  const [controls, setControls] = useState<Control[]>([]);
  const [frameworkFilter, setFrameworkFilter] = useState("");
  const [search, setSearch] = useState("");
  const [view, setView] = useState<ViewMode>("controls");
  const [policyText, setPolicyText] = useState("");
  const [suggestions, setSuggestions] = useState<MappingSuggestionResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [rowCommonControls, setRowCommonControls] = useState<RowCommonControls>(new Map());

  useEffect(() => {
    // Best-effort: the framework view must keep working when the
    // common-control layer is not deployed on this server yet.
    api
      .listCommonControlsRaw()
      .then((payload) => setRowCommonControls(mappedCommonControlsByRow(payload)))
      .catch(() => setRowCommonControls(new Map()));
  }, []);

  useEffect(() => {
    api
      .listControls()
      .then(setControls)
      .catch((err) => setError(err instanceof Error ? err.message : t("controls.loadFailed")))
      .finally(() => setLoading(false));
  }, []);

  const deferredSearch = useDeferredValue(search);
  const frameworks = useMemo(
    () => Array.from(new Set(controls.map((c) => c.framework))).sort(),
    [controls]
  );
  // Mapping is always worked out over every synced control, so a control still
  // shows the other frameworks it shares evidence with while a filter is on.
  const allGroups = useMemo(() => groupByRequirement(controls), [controls]);
  const visible = useMemo(() => {
    const inFramework = frameworkFilter
      ? controls.filter((c) => c.framework === frameworkFilter)
      : controls;
    return searchControls(inFramework, deferredSearch);
  }, [controls, frameworkFilter, deferredSearch]);
  const visibleGroups = useMemo(() => groupByRequirement(visible), [visible]);
  const summary = useMemo(() => summarizeMapping(visible, controls), [visible, controls]);
  const filtered = Boolean(frameworkFilter || deferredSearch.trim());

  const handleSuggest = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!policyText.trim()) return;
    setBusy(true);
    setError(null);
    try {
      setSuggestions(await api.suggestMappings(policyText.trim(), frameworkFilter || undefined));
    } catch (err) {
      setError(err instanceof Error ? err.message : t("controls.suggestionFailed"));
    } finally {
      setBusy(false);
    }
  };

  return (
    <AppShell>
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5">
            <h1 className="text-2xl font-extrabold tracking-tight text-primary">
              {t("controls.title")}
            </h1>
            <span className="tabular-nums rounded-full bg-surface-strong px-2.5 py-0.5 text-xs font-bold text-primary">
              {visible.length}
            </span>
          </div>
          <p className="mt-1 text-sm text-muted">{t("controls.subtitle")}</p>
          <p className="mt-2 max-w-3xl text-xs leading-relaxed text-muted">
            {t("controls.standardsDisclaimer")}
          </p>
          <p className="mt-2 max-w-3xl text-xs leading-relaxed text-muted">
            {t("enterprise.frameworkNote")}{" "}
            <EnterpriseUpgradeLink surface="framework-packs" />
          </p>
        </div>
        <select
          aria-label={t("controls.frameworkFilterLabel")}
          value={frameworkFilter}
          onChange={(e) => setFrameworkFilter(e.target.value)}
          className="rounded-xl border border-line-strong bg-card px-3.5 py-2 text-sm font-medium text-primary shadow-2xs"
        >
          <option value="">{t("findings.allFrameworks")}</option>
          {frameworks.map((fw) => (
            <option key={fw} value={fw}>
              {fw}
            </option>
          ))}
        </select>
      </div>

      {error && (
        <div role="alert" className="mt-4 rounded-xl border border-danger-line bg-danger-soft px-4 py-3 text-sm text-danger-strong">
          {error}
        </div>
      )}

      <div className="mt-5 rounded-2xl border border-line bg-card p-4 shadow-card">
        <div className="flex flex-wrap items-center gap-3">
          <div className="relative min-w-[240px] flex-1">
            <Search
              className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted"
              aria-hidden="true"
            />
            <input
              type="search"
              aria-label={t("controls.searchLabel")}
              placeholder={t("controls.searchPlaceholder")}
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="w-full rounded-xl border border-line-strong bg-card py-2 pl-10 pr-3.5 text-sm text-primary shadow-2xs transition focus:border-navy-500"
            />
          </div>
          <div
            role="group"
            aria-label={t("controls.viewLabel")}
            className="inline-flex rounded-xl border border-line-strong bg-surface-muted p-0.5 text-xs font-semibold"
          >
            {(["controls", "requirements"] as const).map((mode) => (
              <button
                key={mode}
                type="button"
                aria-pressed={view === mode}
                onClick={() => setView(mode)}
                className={
                  view === mode
                    ? "rounded-[10px] bg-action px-3 py-1.5 text-action-text shadow-sm"
                    : "rounded-[10px] px-3 py-1.5 text-primary transition hover:bg-card"
                }
              >
                {t(mode === "controls" ? "controls.viewByControl" : "controls.viewByRequirement")}
              </button>
            ))}
          </div>
        </div>
        {!loading && controls.length > 0 && (
          <dl
            aria-live="polite"
            className="mt-3 flex flex-wrap items-center gap-x-5 gap-y-1.5 text-xs text-muted"
          >
            {(
              [
                [summary.controls, filtered ? "controls.summaryMatching" : "controls.summaryControls"],
                [
                  summary.frameworks,
                  summary.frameworks === 1 ? "controls.frameworkOne" : "controls.summaryFrameworks",
                ],
                [summary.requirements, "controls.summaryRequirements"],
                [summary.sharedRequirements, "controls.summaryShared"],
                [summary.controlsOnSharedRequirements, "controls.summarySharedControls"],
              ] as const
            ).map(([value, label]) => (
              <div key={label} className="flex items-baseline gap-1.5">
                <dd className="font-bold tabular-nums text-primary">{value}</dd>
                <dt>{t(label)}</dt>
              </div>
            ))}
            <span className="text-muted">{t("controls.summaryNote")}</span>
          </dl>
        )}
      </div>

      <section className="mt-6 rounded-2xl border border-accent-line/90 bg-gradient-to-br from-saffron-50/80 via-card to-card p-5 shadow-card">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-sm font-bold text-accent-strong">
            <Sparkles className="h-4 w-4" aria-hidden="true" />
            <h2>{t("controls.assistantHeading")}</h2>
          </div>
          <span className="rounded-full border border-accent-line bg-accent-soft px-2.5 py-0.5 text-[10px] font-bold uppercase tracking-wider text-accent-strong">
            {t("controls.piiAutoRedacted")}
          </span>
        </div>
        <p id="policy-mapping-warning" className="mt-1 text-xs text-accent-strong">
          {t("controls.confirmWarning")}
        </p>

        <form onSubmit={handleSuggest} className="mt-3 space-y-3">
          <label htmlFor="policy-mapping-text" className="sr-only">
            {t("controls.policyExcerptLabel")}
          </label>
          <textarea
            id="policy-mapping-text"
            rows={3}
            required
            aria-describedby="policy-mapping-warning"
            value={policyText}
            onChange={(e) => setPolicyText(e.target.value)}
            placeholder={t("controls.assistantPlaceholder")}
            className="w-full rounded-xl border border-accent-line bg-card px-3.5 py-2.5 text-sm text-primary shadow-2xs transition focus:border-navy-500"
          />
          <button
            type="submit"
            disabled={busy}
            className="inline-flex items-center gap-2 rounded-xl bg-action px-4 py-2 text-xs font-semibold text-action-text shadow-sm transition hover:bg-action-hover disabled:opacity-60"
          >
            <Sparkles className="h-3.5 w-3.5 text-saffron-300" aria-hidden="true" />
            {busy ? t("controls.analyzing") : t("controls.suggestButton")}
          </button>
        </form>

        {suggestions && (
          <div
            aria-live="polite"
            className="mt-4 space-y-3 rounded-xl border border-accent-line bg-card p-4 text-xs"
          >
            <div className="flex flex-wrap items-center justify-between gap-2 font-semibold text-primary">
              <span>{t("controls.modeLabel")} {suggestions.mode}</span>
              <span className="font-mono text-[11px] text-muted">
                {t("controls.redactedPiiLabel")} {JSON.stringify(suggestions.pii_redacted_counts)}
              </span>
            </div>
            <p className="leading-relaxed text-muted">{suggestions.note}</p>
            {suggestions.suggestions.length === 0 ? (
              <p className="text-muted">{t("controls.noCandidates")}</p>
            ) : (
              <ul className="divide-y divide-line">
                {suggestions.suggestions.map((s) => (
                  <li key={`${s.framework}-${s.control_id}`} className="flex flex-wrap items-center justify-between gap-2 py-2.5">
                    <div>
                      <span className="rounded bg-surface-muted px-1.5 py-0.5 font-mono font-bold text-primary">
                        {s.control_id}
                      </span>{" "}
                      <span className="font-semibold text-primary">{s.title}</span>{" "}
                      <span className="text-muted">({s.framework})</span>
                    </div>
                    <span className="tabular-nums rounded-full bg-success-soft px-2 py-0.5 font-mono text-[11px] font-bold text-success-strong">
                      {t("controls.scoreLabel")} {s.score}
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}
      </section>

      <div className="mt-6 space-y-3">
        {loading ? (
          Array.from({ length: 4 }).map((_, i) => (
            <div key={i} className="h-14 animate-pulse rounded-2xl bg-card" />
          ))
        ) : controls.length === 0 ? (
          <div className="flex flex-col items-center rounded-2xl border border-dashed border-line-strong bg-card p-10 text-center shadow-card">
            <BookOpenCheck className="h-8 w-8 text-faint" aria-hidden="true" />
            <p className="mt-2 text-sm font-medium text-muted">{t("controls.noControls")}</p>
          </div>
        ) : visible.length === 0 ? (
          <div className="flex flex-col items-center rounded-2xl border border-dashed border-line-strong bg-card p-10 text-center shadow-card">
            <Search className="h-8 w-8 text-faint" aria-hidden="true" />
            <p className="mt-2 text-sm font-medium text-muted">{t("controls.noMatches")}</p>
            <button
              type="button"
              onClick={() => {
                setSearch("");
                setFrameworkFilter("");
              }}
              className="mt-3 rounded-xl border border-line-strong bg-card px-3.5 py-2 text-xs font-semibold text-primary shadow-2xs transition hover:border-line-strong"
            >
              {t("controls.clearFilters")}
            </button>
          </div>
        ) : view === "requirements" ? (
          visibleGroups.map((group) => (
            <RequirementCard
              key={group.requirement || "none"}
              group={group}
              allGroups={allGroups}
              rowCommonControls={rowCommonControls}
            />
          ))
        ) : (
          visible.map((c) => (
            <ControlCard
              key={c.id}
              control={c}
              allGroups={allGroups}
              rowCommonControls={rowCommonControls}
            />
          ))
        )}
      </div>
    </AppShell>
  );
}
