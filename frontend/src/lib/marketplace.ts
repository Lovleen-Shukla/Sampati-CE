// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Pure helpers for Marketplace search, filtering, SemVer comparison,
// installed/update state derivation, and actionable error classification.
// Kept free of React and DOM globals so they can be unit tested with
// `npm run test:unit`.

import { isReleaseReviewed } from "./marketplace-badges.ts";
import type {
  InstalledPluginRecord,
  MarketplaceListing,
  MarketplaceVersionEntry,
} from "./openapi.types.ts";

export type MarketplaceStatusFilter = "all" | "verified" | "unverified" | "installed" | "updates";

export type MarketplaceInstallStatus =
  | "unavailable"
  | "revoked"
  | "not_installed"
  | "up_to_date"
  | "update_available"
  | "newer_installed";

export interface MarketplaceInstallState {
  installed: InstalledPluginRecord | null;
  targetVersion: MarketplaceVersionEntry | null;
  status: MarketplaceInstallStatus;
  /** True when the plugin is installed locally but currently disabled. */
  isDisabled: boolean;
  /**
   * True when a newer version is available, whatever the install source
   * and whether the plugin is enabled: updates are atomic, a disabled
   * plugin stays disabled, and permission/configuration changes need
   * explicit acknowledgement before the backend applies them (#147).
   */
  canUpdateFromMarketplace: boolean;
}

export interface MarketplaceFilterOptions {
  pluginType: "platform" | "compliance";
  filter: MarketplaceStatusFilter;
  query: string;
}

export type MarketplaceErrorCategory =
  | "auth"
  | "permission"
  | "integrity"
  | "revoked"
  | "unverified"
  | "local_edits"
  | "disabled"
  | "insecure_url"
  | "network"
  | "unknown";

export interface MarketplaceErrorInfo {
  category: MarketplaceErrorCategory;
  title: string;
  guidance: string;
  detail: string;
  retryable: boolean;
}

interface ParsedSemver {
  major: number;
  minor: number;
  patch: number;
  prerelease: string[];
}

const SEMVER_RE =
  /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z.-]+)?$/;

function parseSemver(raw: string): ParsedSemver | null {
  const m = SEMVER_RE.exec(raw.trim());
  if (!m) return null;
  return {
    major: Number(m[1]),
    minor: Number(m[2]),
    patch: Number(m[3]),
    prerelease: m[4] ? m[4].split(".") : [],
  };
}

/**
 * Compares two SemVer strings (`a` vs `b`).
 * Returns negative if `a < b`, `0` if equal, positive if `a > b`, or `null`
 * if either value is not a valid SemVer string.
 */
export function compareSemver(a: string, b: string): number | null {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (!pa || !pb) return null;

  if (pa.major !== pb.major) return pa.major - pb.major;
  if (pa.minor !== pb.minor) return pa.minor - pb.minor;
  if (pa.patch !== pb.patch) return pa.patch - pb.patch;

  if (pa.prerelease.length === 0 && pb.prerelease.length === 0) return 0;
  if (pa.prerelease.length === 0) return 1;
  if (pb.prerelease.length === 0) return -1;

  const len = Math.max(pa.prerelease.length, pb.prerelease.length);
  for (let i = 0; i < len; i++) {
    const idA = pa.prerelease[i];
    const idB = pb.prerelease[i];
    if (idA === undefined) return -1;
    if (idB === undefined) return 1;
    if (idA === idB) continue;

    const numA = /^\d+$/.test(idA);
    const numB = /^\d+$/.test(idB);
    if (numA && numB) return Number(idA) - Number(idB);
    if (numA) return -1;
    if (numB) return 1;
    return idA < idB ? -1 : 1;
  }
  return 0;
}

/**
 * Selects the target Marketplace release for a listing:
 * 1. Explicit `requested` version if present.
 * 2. `latest_verified_version` if published in `versions`.
 * 3. Highest SemVer non-revoked release, falling back to first non-revoked / first entry.
 */
export function pickMarketplaceVersion(
  listing: MarketplaceListing,
  requested?: string
): MarketplaceVersionEntry | undefined {
  if (requested) {
    return listing.versions.find((v) => v.version === requested);
  }
  if (listing.latest_verified_version) {
    const verifiedMatch = listing.versions.find(
      (v) => v.version === listing.latest_verified_version
    );
    if (verifiedMatch) return verifiedMatch;
  }
  const nonRevoked = listing.versions.filter((v) => v.verification.status !== "revoked");
  if (nonRevoked.length === 0) {
    return listing.versions[0];
  }
  return nonRevoked.reduce((best, cur) => {
    const cmp = compareSemver(cur.version, best.version);
    return cmp !== null && cmp > 0 ? cur : best;
  });
}

export function isMarketplaceManagedSource(source: string): boolean {
  return source === "marketplace" || source === "marketplace_unverified";
}

export function installedSourceLabel(source: string): string {
  switch (source) {
    case "marketplace":
      return "Marketplace";
    case "marketplace_unverified":
      return "Marketplace (Unreviewed)";
    case "ui_archive":
      return "UI Archive";
    case "ui_yaml":
      return "YAML Pack";
    default:
      return "Disk";
  }
}

/**
 * Derives installed version and SemVer-aware update status for a Marketplace listing.
 */
export function getMarketplaceInstallState(
  listing: MarketplaceListing,
  installedMeta: Record<string, InstalledPluginRecord>,
  requestedVersion?: string
): MarketplaceInstallState {
  const installed = installedMeta[listing.plugin_id] ?? null;
  const isDisabled = Boolean(installed && !installed.enabled);
  const targetVersion = pickMarketplaceVersion(listing, requestedVersion) ?? null;

  if (!targetVersion) {
    return {
      installed,
      targetVersion: null,
      status: "unavailable",
      isDisabled,
      canUpdateFromMarketplace: false,
    };
  }

  if (targetVersion.verification.status === "revoked") {
    return {
      installed,
      targetVersion,
      status: "revoked",
      isDisabled,
      canUpdateFromMarketplace: false,
    };
  }

  if (!installed) {
    return {
      installed: null,
      targetVersion,
      status: "not_installed",
      isDisabled: false,
      canUpdateFromMarketplace: false,
    };
  }

  const cmp = compareSemver(targetVersion.version, installed.version);
  let status: MarketplaceInstallStatus;
  if (cmp === 0 || installed.version.trim() === targetVersion.version.trim()) {
    status = "up_to_date";
  } else if (cmp !== null && cmp > 0) {
    status = "update_available";
  } else if (cmp !== null && cmp < 0) {
    status = "newer_installed";
  } else {
    // Non-SemVer strings that differ: treat as update available without claiming downgrade.
    status = "update_available";
  }

  return {
    installed,
    targetVersion,
    status,
    isDisabled,
    canUpdateFromMarketplace: status === "update_available",
  };
}

/**
 * Filters Marketplace listings by active plugin type tab, status filter, and
 * search query (across ID, name, description, framework, author, license, and
 * evidence types).
 */
export function filterMarketplaceListings(
  listings: MarketplaceListing[],
  installedMeta: Record<string, InstalledPluginRecord>,
  options: MarketplaceFilterOptions
): MarketplaceListing[] {
  const q = options.query.trim().toLowerCase();

  return listings.filter((item) => {
    if (item.plugin_type !== options.pluginType) return false;

    const state = getMarketplaceInstallState(item, installedMeta);
    const activeVer = state.targetVersion;
    const isReviewed = isReleaseReviewed(item, activeVer);
    const isUnavailableOrRevoked = state.status === "revoked" || state.status === "unavailable";

    if (options.filter === "verified" && !isReviewed) return false;
    if (options.filter === "unverified" && (isReviewed || isUnavailableOrRevoked)) return false;
    if (options.filter === "installed" && !state.installed) return false;
    if (options.filter === "updates" && !state.canUpdateFromMarketplace) return false;

    if (!q) return true;

    const haystacks = [
      item.plugin_id,
      item.name,
      item.description,
      item.framework ?? "",
      item.author.name,
      item.license,
      ...item.provides_evidence_types,
      ...item.requires_evidence_types,
    ];
    return haystacks.some((h) => h.toLowerCase().includes(q));
  });
}

/**
 * Counts listings with an actionable Marketplace update available
 * (SemVer-newer than the installed version, any source, enabled or
 * disabled), optionally scoped to one tab.
 */
export function countMarketplaceUpdates(
  listings: MarketplaceListing[],
  installedMeta: Record<string, InstalledPluginRecord>,
  pluginType?: "platform" | "compliance"
): number {
  let count = 0;
  for (const item of listings) {
    if (pluginType && item.plugin_type !== pluginType) continue;
    const state = getMarketplaceInstallState(item, installedMeta);
    if (state.canUpdateFromMarketplace) {
      count += 1;
    }
  }
  return count;
}

/**
 * Classifies a Marketplace installation or fetch error using HTTP status codes
 * and exact backend error phrases while preserving the raw backend detail.
 */
export function formatMarketplaceError(err: unknown): MarketplaceErrorInfo {
  const status =
    typeof err === "object" && err !== null && "status" in err && typeof err.status === "number"
      ? err.status
      : null;
  const rawDetail =
    err instanceof Error && err.message.trim()
      ? err.message.trim()
      : typeof err === "string" && err.trim()
        ? err.trim()
        : "Marketplace installation failed.";
  const lower = rawDetail.toLowerCase();

  if (status === 401) {
    return {
      category: "auth",
      title: "Session expired",
      guidance: "Sign in again and retry the installation.",
      detail: rawDetail,
      retryable: false,
    };
  }

  if (status === 403) {
    return {
      category: "permission",
      title: "Admin permission required",
      guidance: "Only workspace administrators can install or update Marketplace plugins.",
      detail: rawDetail,
      retryable: false,
    };
  }

  if (
    lower.includes("sha-256 verification failed") ||
    lower.includes("manifest integrity mismatch") ||
    lower.includes("does not match expected plugin_id") ||
    lower.includes("does not match pinned version") ||
    lower.includes("registry signature verification failed") ||
    lower.includes("registry signature is missing") ||
    lower.includes("not bound to the claimed source repository") ||
    lower.includes("registry changed since you reviewed")
  ) {
    return {
      category: "integrity",
      title: "Integrity verification failed",
      guidance:
        "Installation was aborted because the registry or the downloaded archive did not match the signature, source binding, or pinned checksum you approved. Reload the marketplace, inspect the upstream repository, and review the release again before retrying.",
      detail: rawDetail,
      retryable: false,
    };
  }

  if (
    lower.includes("blocked insecure marketplace url") ||
    lower.includes("https required")
  ) {
    return {
      category: "insecure_url",
      title: "Insecure Marketplace URL blocked",
      guidance:
        "Marketplace registry and archive URLs must use HTTPS in production. Check SAMPATI_MARKETPLACE_INDEX_URL and the plugin archive URL.",
      detail: rawDetail,
      retryable: false,
    };
  }

  if (lower.includes("downgrade")) {
    return {
      category: "integrity",
      title: "Downgrade blocked",
      guidance:
        "The installed version is newer than the selected release. Downgrades are blocked; uninstall first if you really need the older version.",
      detail: rawDetail,
      retryable: false,
    };
  }

  if (lower.includes("sdk_version") || lower.includes("schema_version")) {
    return {
      category: "integrity",
      title: "Incompatible plugin version",
      guidance:
        "This release needs a different Sampati plugin SDK or schema version. Update Sampati or choose a compatible release.",
      detail: rawDetail,
      retryable: false,
    };
  }

  if (lower.includes("revoked")) {
    return {
      category: "revoked",
      title: "Release revoked",
      guidance: "This plugin version has been revoked by maintainers and cannot be installed.",
      detail: rawDetail,
      retryable: false,
    };
  }

  if (lower.includes("confirm_overwrite_local_edits")) {
    return {
      category: "local_edits",
      title: "Local edits would be overwritten",
      guidance:
        "This pack was modified on disk since it was installed. Back up those edits first, then confirm the overwrite to update.",
      detail: rawDetail,
      retryable: true,
    };
  }

  if (lower.includes("allow_unsigned_registry")) {
    return {
      category: "unverified",
      title: "Confirmation required",
      guidance:
        "The marketplace registry signature could not be verified. Review the pinned commit and checksum and confirm the unsigned-registry warning to proceed.",
      detail: rawDetail,
      retryable: false,
    };
  }

  if (lower.includes("unverified") && lower.includes("allow_unverified")) {
    return {
      category: "unverified",
      title: "Confirmation required",
      guidance: "Review the pinned commit and confirm the unreviewed plugin warning to proceed.",
      detail: rawDetail,
      retryable: false,
    };
  }

  if (lower.includes("marketplace integration is disabled")) {
    return {
      category: "disabled",
      title: "Marketplace disabled",
      guidance:
        "Enable SAMPATI_MARKETPLACE_ENABLED or upload a local plugin archive or YAML pack instead.",
      detail: rawDetail,
      retryable: false,
    };
  }

  if (
    (status !== null && status >= 502) ||
    err instanceof TypeError ||
    lower.includes("marketplace request failed") ||
    lower.includes("marketplace server returned http") ||
    lower.includes("core engine connection failed") ||
    lower.includes("failed to fetch")
  ) {
    return {
      category: "network",
      title: "Network or registry error",
      guidance: "Could not reach the Marketplace registry or Sampati core engine. Check connectivity and retry.",
      detail: rawDetail,
      retryable: true,
    };
  }

  return {
    category: "unknown",
    title: "Installation failed",
    guidance: "Review the error details below and try again.",
    detail: rawDetail,
    retryable: true,
  };
}

export interface UpdateChangesAck {
  plugin_id: string;
  from_version: string;
  to_version: string;
  summary: string[];
}

/**
 * Parses the backend `UPDATE_CHANGES_REQUIRE_ACK:{...}` error returned
 * when an update changes permissions, configuration or evidence types.
 * The UI shows the summary and retries with `acknowledge_changes: true`
 * only after the admin confirms.
 */
export function parseUpdateChangesAck(err: unknown): UpdateChangesAck | null {
  const message =
    err instanceof Error ? err.message : typeof err === "string" ? err : "";
  const marker = "UPDATE_CHANGES_REQUIRE_ACK:";
  const start = message.indexOf(marker);
  if (start < 0) return null;
  try {
    const payload = JSON.parse(message.slice(start + marker.length));
    if (
      typeof payload?.plugin_id === "string" &&
      typeof payload?.from_version === "string" &&
      typeof payload?.to_version === "string" &&
      Array.isArray(payload?.summary)
    ) {
      return {
        plugin_id: payload.plugin_id,
        from_version: payload.from_version,
        to_version: payload.to_version,
        summary: payload.summary.filter(
          (line: unknown): line is string => typeof line === "string"
        ),
      };
    }
  } catch {
    return null;
  }
  return null;
}
