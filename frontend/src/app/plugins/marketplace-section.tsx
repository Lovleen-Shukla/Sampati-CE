"use client";

import React from "react";
import {
  AlertTriangle,
  ArrowUpCircle,
  CheckCircle2,
  ExternalLink,
  GitCommitHorizontal,
  Loader2,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Store,
  X,
} from "lucide-react";
import { currentLocale, formatDateTime } from "@/i18n/locale";
import { t } from "@/i18n";
import {
  getMarketplaceInstallState,
  installedSourceLabel,
  type MarketplaceErrorInfo,
  type MarketplaceStatusFilter,
} from "@/lib/marketplace";
import {
  derivePublisherStatus,
  deriveQualityBadges,
  isReleaseReviewed,
} from "@/lib/marketplace-badges";
import type {
  InstalledPluginRecord,
  MarketplaceFetchResponse,
  MarketplaceListing,
  MarketplaceVersionEntry,
  Role,
} from "@/lib/openapi.types";
import { badgeClass } from "./badge-class";

export interface MarketplaceSectionProps {
  activeTab: "platform" | "compliance";
  marketplace: MarketplaceFetchResponse | null;
  mktLoading: boolean;
  mktFilter: MarketplaceStatusFilter;
  mktSearch: string;
  mktErrors: Record<string, MarketplaceErrorInfo>;
  installedMeta: Record<string, InstalledPluginRecord>;
  busyId: string | null;
  tabMarketplaceListings: MarketplaceListing[];
  visibleMarketplace: MarketplaceListing[];
  tabUpdateCount: number;
  hasMktFilterActive: boolean;
  hasRole: (min: Role) => boolean;
  loadMarketplace: () => void;
  setMktFilter: (filter: MarketplaceStatusFilter) => void;
  setMktSearch: (query: string) => void;
  clearMktError: (pluginId: string) => void;
  handleInstallFromMarketplace: (
    listing: MarketplaceListing,
    version?: string
  ) => void;
  setDetailTarget: (
    target: {
      listing: MarketplaceListing;
      versionEntry: MarketplaceVersionEntry | null;
    } | null
  ) => void;
}

/**
 * The community marketplace section of the plugins page: search/filter,
 * offline-cache notice, and the listing cards with install/update actions.
 * State lives in the page; this component only renders and calls back.
 */
export function MarketplaceSection({
  activeTab,
  marketplace,
  mktLoading,
  mktFilter,
  mktSearch,
  mktErrors,
  installedMeta,
  busyId,
  tabMarketplaceListings,
  visibleMarketplace,
  tabUpdateCount,
  hasMktFilterActive,
  hasRole,
  loadMarketplace,
  setMktFilter,
  setMktSearch,
  clearMktError,
  handleInstallFromMarketplace,
  setDetailTarget,
}: MarketplaceSectionProps) {
  return (
    <section id="marketplace" className="mt-8 scroll-mt-24 rounded-2xl border border-line bg-card p-5 shadow-card">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <Store className="h-4 w-4 text-accent-strong" aria-hidden="true" />
            <h2 className="text-base font-bold tracking-tight text-primary">
              {t("plugins.marketplaceHeading")}
            </h2>
            <span className="inline-flex items-center gap-1 rounded-full bg-success-soft px-2.5 py-0.5 text-[11px] font-semibold text-success-strong">
              <ShieldCheck className="h-3 w-3" aria-hidden="true" />
              {t("plugins.pinnedReleaseLabel")}
            </span>
            {tabUpdateCount > 0 && (
              <button
                type="button"
                onClick={() => setMktFilter("updates")}
                className="inline-flex items-center gap-1 rounded-full border border-accent-line bg-accent-soft px-2.5 py-0.5 text-[11px] font-semibold text-accent-strong transition hover:opacity-90"
              >
                <ArrowUpCircle className="h-3 w-3" aria-hidden="true" />
                {tabUpdateCount} {tabUpdateCount === 1 ? "update" : "updates"} available
              </button>
            )}
          </div>
          <p className="mt-1 text-xs text-muted">
            {t("plugins.marketplaceSubtitle")} {t("plugins.reverificationNote")}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search
              className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-muted"
              aria-hidden="true"
            />
            <input
              type="search"
              aria-label={t("plugins.marketplaceSearchLabel")}
              placeholder={t("plugins.marketplaceSearchPlaceholder")}
              value={mktSearch}
              onChange={(e) => setMktSearch(e.target.value)}
              className="w-48 rounded-xl border border-line bg-surface-muted py-1.5 pl-8 pr-3 text-xs text-primary focus:bg-card"
            />
          </div>
            <div
              role="group"
              aria-label={t("plugins.marketplaceFilterLabel")}
              className="inline-flex flex-wrap rounded-xl border border-line bg-surface-muted p-0.5"
            >
              {(["all", "verified", "unverified", "installed", "updates"] as const).map((kind) => (
                <button
                  key={kind}
                  type="button"
                  aria-pressed={mktFilter === kind}
                  onClick={() => setMktFilter(kind)}
                  className={`rounded-lg px-2.5 py-1 text-[11px] font-semibold capitalize transition ${
                    mktFilter === kind
                      ? "bg-action text-action-text"
                      : "text-muted hover:text-primary"
                  }`}
                >
                  {kind === "updates" && tabUpdateCount > 0
                    ? `${t(`plugins.marketplaceFilter.${kind}`)} (${tabUpdateCount})`
                    : t(`plugins.marketplaceFilter.${kind}`)}
                </button>
              ))}
            </div>
            <button
              type="button"
              disabled={mktLoading}
              aria-busy={mktLoading}
              onClick={loadMarketplace}
              className="inline-flex items-center gap-1.5 rounded-xl border border-line bg-card px-3 py-1.5 text-xs font-semibold text-primary hover:bg-surface-muted disabled:opacity-60"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${mktLoading ? "animate-spin" : ""}`}
                aria-hidden="true"
              />
              {t("plugins.refresh")}
            </button>
          </div>
        </div>

        {!mktLoading && marketplace?.enabled !== false && (!marketplace?.fetch_error || marketplace?.cached) && tabMarketplaceListings.length > 0 && (
          <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted">
            <span className="tabular-nums">
              Showing <strong className="text-primary">{visibleMarketplace.length}</strong> of{" "}
              <strong className="text-primary">{tabMarketplaceListings.length}</strong>{" "}
              {activeTab} {tabMarketplaceListings.length === 1 ? "plugin" : "plugins"}
            </span>
            {hasMktFilterActive && (
              <button
                type="button"
                onClick={() => {
                  setMktSearch("");
                  setMktFilter("all");
                }}
                className="font-semibold text-primary hover:underline"
              >
                Clear filters
              </button>
            )}
          </div>
        )}

        <div className="mt-3 rounded-xl border border-line bg-surface-muted px-3.5 py-2.5 text-[11px] leading-relaxed text-muted">
          <strong className="text-primary">Community &amp; Independent Plugins (AS-IS):</strong>{" "}
          Every listing pins an exact release version, 40-char Git commit SHA, and SHA-256 artifact checksum. Archives must be served from the claimed source repository, and an install only proceeds with the exact version, commit and checksum you approved. Third-party plugins run under their authors&apos; licenses with zero warranty or liability by VayuX Systems LLP.
        </div>

        {marketplace && marketplace.enabled && !mktLoading && (
          marketplace.signature_status === "verified" ? (
            <div
              role="status"
              className="mt-3 flex items-start gap-2 rounded-xl border border-success-line bg-success-soft px-3.5 py-2.5 text-[11px] leading-relaxed text-success-strong"
            >
              <ShieldCheck className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>
                <strong>{t("plugins.registryVerifiedTitle")}</strong>{" "}
                {t("plugins.registryVerifiedBody").replace(
                  "{keyId}",
                  marketplace.signing_key_id ? ` (key ${marketplace.signing_key_id})` : ""
                )}
              </span>
            </div>
          ) : (
            <div
              role="status"
              className="mt-3 flex items-start gap-2 rounded-xl border border-warning-line bg-warning-soft px-3.5 py-2.5 text-[11px] leading-relaxed text-warning-strong"
            >
              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>
                <strong>{t("plugins.registryUnsignedTitle")}</strong>{" "}
                {marketplace.signature_detail ?? t("plugins.registryUnsignedBody")}
              </span>
            </div>
          )
        )}

        {marketplace?.cached && (
          <div
            role="status"
            className="mt-4 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-warning-line bg-warning-soft px-4 py-3 text-xs text-warning-strong"
          >
            <span>
              You are offline or the Marketplace index is unreachable, so these listings come from the cached index
              {marketplace.cached_at ? ` saved at ${formatDateTime(currentLocale(), marketplace.cached_at)}` : ""}. They may be out of date; installing still verifies the pinned commit and checksums.
            </span>
            <button
              type="button"
              disabled={mktLoading}
              onClick={loadMarketplace}
              className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-warning-line bg-card px-3 py-1 text-xs font-semibold text-warning-strong hover:bg-surface-muted disabled:opacity-60"
            >
              <RefreshCw
                className={`h-3 w-3 ${mktLoading ? "animate-spin" : ""}`}
                aria-hidden="true"
              />
              Retry
            </button>
          </div>
        )}

        {mktLoading && !marketplace ? (
          <div role="status" aria-live="polite" className="mt-4 grid gap-4 md:grid-cols-2">
            <span className="sr-only">Loading Marketplace plugins...</span>
            <div className="h-44 animate-pulse rounded-2xl border border-line bg-surface-muted" />
            <div className="h-44 animate-pulse rounded-2xl border border-line bg-surface-muted" />
          </div>
        ) : marketplace?.enabled === false ? (
          <div className="mt-4 rounded-xl border border-line bg-surface-muted px-4 py-3 text-xs text-muted">
            Remote Marketplace discovery is disabled (`SAMPATI_MARKETPLACE_ENABLED=false`). Install verified bundles or YAML packs directly via <strong>Install Plugin</strong>.
          </div>
        ) : marketplace?.fetch_error && !marketplace?.cached ? (
          <div
            role="alert"
            className="mt-4 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-warning-line bg-warning-soft px-4 py-3 text-xs text-warning-strong"
          >
            <span>
              Marketplace index unreachable right now ({marketplace.fetch_error}). You can still install local plugin archives or YAML compliance packs directly above.
            </span>
            <button
              type="button"
              disabled={mktLoading}
              onClick={loadMarketplace}
              className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-warning-line bg-card px-3 py-1 text-xs font-semibold text-warning-strong hover:bg-surface-muted disabled:opacity-60"
            >
              <RefreshCw
                className={`h-3 w-3 ${mktLoading ? "animate-spin" : ""}`}
                aria-hidden="true"
              />
              Retry
            </button>
          </div>
        ) : visibleMarketplace.length === 0 ? (
          <div className="mt-4 flex flex-col items-center rounded-xl border border-dashed border-line bg-surface-muted/50 p-7 text-center">
            <Store className="h-7 w-7 text-faint" aria-hidden="true" />
            <p className="mt-2 max-w-lg text-xs leading-relaxed text-muted">
              {hasMktFilterActive
                ? "No Marketplace plugins match your current search or filter."
                : "No community plugins published in this Marketplace index yet. Built a plugin with @sampati/sdk or sampati-sdk? Submit it in one command (`sampati-sdk marketplace submit`) with your pinned commit SHA and SHA-256 digest."}
            </p>
            <div className="mt-3 flex flex-wrap items-center justify-center gap-2">
              {hasMktFilterActive && (
                <button
                  type="button"
                  onClick={() => {
                    setMktSearch("");
                    setMktFilter("all");
                  }}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-action px-3 py-1.5 text-xs font-semibold text-action-text hover:bg-action-hover"
                >
                  Clear filters
                </button>
              )}
              <a
                href="https://github.com/VayuX-Systems/sampati-plugin-sdk/tree/main/marketplace"
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-card px-3 py-1.5 text-xs font-semibold text-primary hover:bg-surface-muted"
              >
                Submit or browse sampati-sdk Marketplace
                <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
              </a>
            </div>
          </div>
        ) : (
          <div className="mt-4 grid min-w-0 gap-4 md:grid-cols-2">
            {visibleMarketplace.map((item) => {
              const installState = getMarketplaceInstallState(item, installedMeta);
              const verEntry = installState.targetVersion;
              const isReviewed = isReleaseReviewed(item, verEntry);
              const isRevoked = installState.status === "revoked";
              const isUnavailable = installState.status === "unavailable";
              const installed = installState.installed;
              const isInstalling = busyId === `mkt:${item.plugin_id}`;
              const cardError = mktErrors[item.plugin_id];
              const publisher = derivePublisherStatus(item, verEntry,t);
              const badges = deriveQualityBadges(item, verEntry,t);
              return (
                <div
                  key={item.plugin_id}
                  className={`flex min-w-0 flex-col overflow-hidden rounded-2xl border p-4 transition hover:bg-card ${
                    isRevoked
                      ? "border-danger-line bg-danger-soft/40"
                      : installState.status === "update_available"
                        ? "border-accent-line bg-accent-soft/40 hover:border-accent"
                        : isReviewed
                          ? "border-line bg-surface-muted/40 hover:border-line-strong"
                          : "border-warning-line bg-warning-soft/40 hover:border-warning-line"
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <h3 className="text-sm font-bold text-primary">{item.name}</h3>
                      <div className="mt-0.5 flex flex-wrap items-center gap-1.5 font-mono text-[11px] text-muted">
                        <span>
                          {item.plugin_id} · {item.license} {t("plugins.authorPrefix")}{" "}
                          {publisher.url ? (
                            <a
                              href={publisher.url}
                              target="_blank"
                              rel="noreferrer"
                              className="font-semibold text-primary hover:underline"
                            >
                              {item.author.name}
                            </a>
                          ) : (
                            item.author.name
                          )}
                        </span>
                        {publisher.label && (
                          <span
                            title={publisher.criteria}
                            aria-label={`${publisher.label}: ${publisher.criteria}`}
                            className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-sans text-[10px] font-semibold ${
                              publisher.verified
                                ? "border-success-line bg-success-soft text-success-strong"
                                : "border-line bg-surface-muted text-muted"
                            }`}
                          >
                            {publisher.verified ? (
                              <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
                            ) : (
                              <AlertTriangle className="h-3 w-3" aria-hidden="true" />
                            )}
                            {publisher.label}
                          </span>
                        )}
                      </div>
                    </div>
                    <span className="rounded-md bg-surface-muted px-2 py-0.5 text-[10px] font-bold uppercase text-primary">
                      {item.plugin_type}
                    </span>
                  </div>
                  <div
                    className="mt-2.5 flex flex-wrap gap-1.5"
                    aria-label={t("plugins.qualityBadgesLabel")}
                  >
                    {badges.map((badge) => (
                      <span
                        key={badge.id}
                        title={badge.criteria}
                        aria-label={`${badge.label}: ${badge.criteria}`}
                        className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[10px] font-semibold ${badgeClass(badge.tone)}`}
                      >
                        {badge.label}
                      </span>
                    ))}
                    {installed && (
                      <span
                        className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold ${
                          installState.isDisabled
                            ? "border-line-strong bg-surface-muted text-muted"
                            : installState.status === "up_to_date"
                              ? "border-success-line bg-success-soft text-success-strong"
                              : "border-line-strong bg-surface-muted text-primary"
                        }`}
                      >
                        <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
                        Installed v{installed.version}
                        {installState.isDisabled ? " (Disabled)" : ""}
                        {installed.source !== "marketplace" &&
                        installed.source !== "marketplace_unverified"
                          ? ` · ${installedSourceLabel(installed.source)}`
                          : ""}
                      </span>
                    )}
                    {installState.status === "update_available" && verEntry && installed && (
                      <span className="inline-flex items-center gap-1 rounded-full border border-accent-line bg-accent-soft px-2 py-0.5 text-[10px] font-semibold text-accent-strong">
                        <ArrowUpCircle className="h-3 w-3" aria-hidden="true" />
                        Update available: v{installed.version} → v{verEntry.version}
                      </span>
                    )}
                    {installState.status === "newer_installed" && verEntry && (
                      <span className="inline-flex items-center gap-1 rounded-full border border-line bg-surface-muted px-2 py-0.5 text-[10px] font-semibold text-muted">
                        Newer than v{verEntry.version}
                      </span>
                    )}
                  </div>
                  <p className="mt-2 min-w-0 flex-1 break-words text-xs leading-relaxed text-muted">
                    {item.description}
                  </p>
                  {installState.status === "update_available" &&
                    installed &&
                    installState.isDisabled && (
                      <p className="mt-2 rounded-lg border border-line bg-surface-muted px-2.5 py-1.5 text-[11px] text-muted">
                        This plugin is currently <strong>disabled</strong>. Re-enable it in the installed catalog above before updating (updating from Marketplace re-enables the plugin).
                      </p>
                    )}
                  {installState.status === "update_available" &&
                    installed &&
                    !installState.isDisabled &&
                    !installState.canUpdateFromMarketplace && (
                      <p className="mt-2 rounded-lg border border-line bg-surface-muted px-2.5 py-1.5 text-[11px] text-muted">
                        Installed locally via <strong>{installedSourceLabel(installed.source)}</strong>. Remove the local copy in the catalog above before switching to the Marketplace release.
                      </p>
                    )}
                  {installState.status === "update_available" &&
                    verEntry?.release_notes?.trim() && (
                      <p className="mt-2 line-clamp-2 rounded-lg border border-accent-line bg-accent-soft/60 px-2.5 py-1.5 text-[11px] text-accent-strong">
                        <strong>v{verEntry.version} notes:</strong> {verEntry.release_notes.trim()}
                      </p>
                    )}
                  {isUnavailable && (
                    <div className="mt-2.5 rounded-lg border border-line bg-surface-muted px-3 py-2 text-[11px] text-muted">
                      No installable release version is currently published for this listing.
                    </div>
                  )}
                  {!isReviewed && !isRevoked && !isUnavailable && (
                    <div className="mt-2.5 flex items-start gap-2 rounded-lg border border-warning-line bg-warning-soft px-3 py-2 text-[11px] text-warning-strong">
                      <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-warning-strong" aria-hidden="true" />
                      <span>
                        <strong>{t("plugins.unreviewedWarningTitle")}</strong> {t("plugins.unreviewedWarningBody")}
                      </span>
                    </div>
                  )}
                  {isRevoked && (
                    <div className="mt-2.5 flex items-start gap-2 rounded-lg border border-danger-line bg-danger-soft px-3 py-2 text-[11px] text-danger-strong">
                      <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-danger-strong" aria-hidden="true" />
                      <span>
                        <strong>{t("plugins.revokedWarningTitle")}</strong> {t("plugins.revokedWarningBody")}
                      </span>
                    </div>
                  )}
                  {verEntry && (
                    <div className="mt-3 min-w-0 space-y-1 overflow-hidden rounded-lg border border-line bg-card px-3 py-2 font-mono text-[11px] text-muted">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        {isReviewed ? (
                          <span className="inline-flex items-center gap-1 font-semibold text-success-strong">
                            <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                            {t("plugins.reviewedVersionPrefix")}{verEntry.version}
                          </span>
                        ) : isRevoked ? (
                          <span className="inline-flex items-center gap-1 font-semibold text-danger-strong">
                            <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                            {t("plugins.revokedVersionPrefix")}{verEntry.version}
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 font-semibold text-warning-strong">
                            <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
                            {t("plugins.unreviewedVersionPrefix")}{verEntry.version}
                          </span>
                        )}
                        <span className="inline-flex items-center gap-1 text-muted">
                          <GitCommitHorizontal className="h-3.5 w-3.5" aria-hidden="true" />
                          {verEntry.commit_sha.slice(0, 12)}
                        </span>
                      </div>
                      <div className="min-w-0 truncate text-[10px] text-muted">
                        SHA-256: {verEntry.artifact_sha256}
                      </div>
                    </div>
                  )}
                  {isInstalling && (
                    <div
                      role="status"
                      aria-live="polite"
                      className="mt-2.5 flex items-center gap-2 rounded-lg border border-line-strong bg-surface-muted px-3 py-2 text-[11px] font-medium text-primary"
                    >
                      <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin text-primary" aria-hidden="true" />
                      <span>Downloading archive, verifying SHA-256 checksum &amp; installing...</span>
                    </div>
                  )}
                  {cardError && (
                    <div
                      role="alert"
                      className="mt-2.5 rounded-lg border border-danger-line bg-danger-soft px-3 py-2 text-[11px] text-danger-strong"
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0">
                          <div className="font-bold">{cardError.title}</div>
                          <p className="mt-0.5 text-danger-strong">{cardError.guidance}</p>
                          <p className="mt-1 break-words font-mono text-[10px] text-danger-strong/90">
                            {cardError.detail}
                          </p>
                        </div>
                        <button
                          type="button"
                          aria-label={`Dismiss error for ${item.name}`}
                          onClick={() => clearMktError(item.plugin_id)}
                          className="shrink-0 rounded p-0.5 text-danger-strong hover:bg-card/60"
                        >
                          <X className="h-3.5 w-3.5" aria-hidden="true" />
                        </button>
                      </div>
                      {cardError.retryable && hasRole("admin") && verEntry && !isRevoked && (
                        <button
                          type="button"
                          disabled={busyId !== null}
                          onClick={() => handleInstallFromMarketplace(item, verEntry.version)}
                          className="mt-2 inline-flex items-center gap-1 rounded-md border border-danger-line bg-card px-2.5 py-1 text-[11px] font-semibold text-danger-strong hover:bg-surface-muted disabled:opacity-60"
                        >
                          <RefreshCw className="h-3 w-3" aria-hidden="true" />
                          Retry
                        </button>
                      )}
                    </div>
                  )}
                  <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-3">
                      <button
                        type="button"
                        onClick={() => setDetailTarget({ listing: item, versionEntry: verEntry })}
                        className="text-xs font-semibold text-primary hover:underline"
                      >
                        {t("plugins.viewDetails")}
                      </button>
                      <a
                        href={
                          verEntry
                            ? `${item.repository.replace(/\/$/, "")}/tree/${verEntry.commit_sha}`
                            : item.repository
                        }
                        target="_blank"
                        rel="noreferrer"
                        className="inline-flex items-center gap-1 text-xs font-semibold text-primary hover:underline"
                      >
                        {t("plugins.inspectCommit")}
                        <ExternalLink className="h-3 w-3" aria-hidden="true" />
                      </a>
                    </div>
                    {hasRole("admin") && verEntry && !isRevoked && (
                      <button
                        type="button"
                        disabled={
                          installState.status === "up_to_date" ||
                          installState.status === "newer_installed" ||
                          (installState.status === "update_available" &&
                            !installState.canUpdateFromMarketplace) ||
                          busyId !== null
                        }
                        aria-busy={isInstalling}
                        onClick={() => handleInstallFromMarketplace(item, verEntry.version)}
                        className={`inline-flex items-center gap-1.5 rounded-xl px-3.5 py-1.5 text-xs font-semibold transition disabled:bg-surface-strong disabled:text-muted ${
                          isReviewed
                            ? "bg-action text-action-text hover:bg-action-hover"
                            : "border border-amber-400 bg-warning-soft text-warning-strong hover:bg-amber-200"
                        }`}
                      >
                        {isInstalling && (
                          <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                        )}
                        {installState.status === "up_to_date"
                          ? `Installed v${verEntry.version}`
                          : installState.status === "newer_installed" && installed
                            ? `Installed v${installed.version}`
                            : isInstalling
                              ? "Installing..."
                              : installState.canUpdateFromMarketplace
                                ? `Update to v${verEntry.version}`
                                : installState.status === "update_available" && installState.isDisabled
                                  ? "Disabled"
                                  : installState.status === "update_available"
                                    ? "Managed locally"
                                    : !isReviewed
                                      ? `Install Unreviewed v${verEntry.version}`
                                      : `Install v${verEntry.version}`}
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
    </section>
  );
}
