// Run with: npm run test:unit
import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  compareSemver,
  countMarketplaceUpdates,
  parseUpdateChangesAck,
  filterMarketplaceListings,
  formatMarketplaceError,
  getMarketplaceInstallState,
  installedSourceLabel,
  isMarketplaceManagedSource,
  pickMarketplaceVersion,
} from "../../src/lib/marketplace.ts";
import type {
  InstalledPluginRecord,
  MarketplaceListing,
  MarketplaceVersionEntry,
} from "../../src/lib/openapi.types.ts";

function makeVersion(overrides: Partial<MarketplaceVersionEntry> = {}): MarketplaceVersionEntry {
  return {
    version: "1.0.0",
    commit_sha: "a".repeat(40),
    archive_url: "https://example.com/plugin.tar.gz",
    artifact_sha256: "b".repeat(64),
    manifest_sha256: "c".repeat(64),
    sdk_version: "1.0.0",
    runtime: "node",
    release_notes: "Initial release",
    published_at: "2026-12-01T00:00:00Z",
    verification: {
      status: "verified",
      reviewed_by: "Priya Nair",
      reviewed_at: "2026-12-02T00:00:00Z",
      notes: null,
    },
    ...overrides,
  };
}

function makeListing(overrides: Partial<MarketplaceListing> = {}): MarketplaceListing {
  return {
    schema_version: "1.0.0",
    plugin_id: "platform.aws",
    name: "AWS Collector",
    description: "Collects IAM and S3 evidence from AWS.",
    plugin_type: "platform",
    license: "MIT",
    repository: "https://github.com/example/sampati-aws",
    homepage: null,
    author: { name: "VayuX Community", url: "https://github.com/example" },
    latest_verified_version: "1.2.0",
    permissions: [],
    provides_evidence_types: ["aws.iam_mfa", "aws.s3_encryption"],
    requires_evidence_types: [],
    framework: null,
    framework_version: null,
    versions: [makeVersion({ version: "1.2.0" })],
    ...overrides,
  };
}

function makeInstalled(overrides: Partial<InstalledPluginRecord> = {}): InstalledPluginRecord {
  return {
    plugin_id: "platform.aws",
    plugin_type: "platform",
    dir_name: "platform.aws",
    source: "marketplace",
    enabled: true,
    version: "1.0.0",
    name: "AWS Collector",
    installed_by: "admin@acme.in",
    installed_at: "2026-12-01T00:00:00Z",
    updated_at: "2026-12-01T00:00:00Z",
    control_count: 0,
    removable: true,
    commit_sha: "a".repeat(40),
    ...overrides,
  };
}

describe("compareSemver", () => {
  it("compares major, minor, patch, and prerelease versions accurately", () => {
    assert.ok((compareSemver("0.10.0", "0.2.0") ?? 0) > 0);
    assert.ok((compareSemver("1.2.0", "1.1.9") ?? 0) > 0);
    assert.ok((compareSemver("1.0.0", "1.0.0-rc.1") ?? 0) > 0);
    assert.ok((compareSemver("1.0.0-alpha.2", "1.0.0-alpha.10") ?? 0) < 0);
    assert.equal(compareSemver("v1.2.3", "1.2.3+build.5"), 0);
  });

  it("returns null for non-SemVer strings", () => {
    assert.equal(compareSemver("latest", "1.0.0"), null);
    assert.equal(compareSemver("1.0", "1.0.0"), null);
  });
});

describe("pickMarketplaceVersion", () => {
  it("prefers requested version, then latest_verified_version, then highest non-revoked SemVer", () => {
    const listing = makeListing({
      latest_verified_version: null,
      versions: [
        makeVersion({ version: "0.2.0", verification: { status: "pending" } }),
        makeVersion({ version: "0.10.0", verification: { status: "pending" } }),
        makeVersion({ version: "1.0.0", verification: { status: "revoked" } }),
      ],
    });
    assert.equal(pickMarketplaceVersion(listing)?.version, "0.10.0");
    assert.equal(pickMarketplaceVersion(listing, "0.2.0")?.version, "0.2.0");
  });
});

describe("getMarketplaceInstallState", () => {
  it("distinguishes up_to_date, update_available, newer_installed, and revoked states", () => {
    const listing = makeListing({ latest_verified_version: "1.2.0", versions: [makeVersion({ version: "1.2.0" })] });

    assert.equal(getMarketplaceInstallState(listing, {}).status, "not_installed");

    const upToDate = getMarketplaceInstallState(listing, {
      "platform.aws": makeInstalled({ version: "1.2.0" }),
    });
    assert.equal(upToDate.status, "up_to_date");
    assert.equal(upToDate.canUpdateFromMarketplace, false);

    const updateMkt = getMarketplaceInstallState(listing, {
      "platform.aws": makeInstalled({ version: "1.0.0", source: "marketplace" }),
    });
    assert.equal(updateMkt.status, "update_available");
    assert.equal(updateMkt.canUpdateFromMarketplace, true);

    const newerLocal = getMarketplaceInstallState(listing, {
      "platform.aws": makeInstalled({ version: "2.0.0", source: "marketplace" }),
    });
    assert.equal(newerLocal.status, "newer_installed");
    assert.equal(newerLocal.canUpdateFromMarketplace, false);

    const revokedListing = makeListing({
      latest_verified_version: null,
      versions: [makeVersion({ version: "1.2.0", verification: { status: "revoked" } })],
    });
    assert.equal(getMarketplaceInstallState(revokedListing, {}).status, "revoked");
  });

  it("shows update availability for filesystem, ui_archive, and ui_yaml installs too (#147)", () => {
    const listing = makeListing({ latest_verified_version: "1.2.0", versions: [makeVersion({ version: "1.2.0" })] });
    for (const [src, label] of [
      ["filesystem", "Disk"],
      ["ui_archive", "UI Archive"],
      ["ui_yaml", "YAML Pack"],
    ] as const) {
      const state = getMarketplaceInstallState(listing, {
        "platform.aws": makeInstalled({ version: "1.0.0", source: src }),
      });
      assert.equal(state.status, "update_available");
      // Updates are atomic and permission/configuration changes need
      // acknowledgement, so every source gets an actionable update.
      assert.equal(state.canUpdateFromMarketplace, true);
      assert.equal(isMarketplaceManagedSource(src), false);
      assert.equal(installedSourceLabel(src), label);
    }
    assert.equal(isMarketplaceManagedSource("marketplace_unverified"), true);
  });

  it("allows updating disabled plugins because they stay disabled (#147)", () => {
    const listing = makeListing({ latest_verified_version: "1.2.0", versions: [makeVersion({ version: "1.2.0" })] });
    const disabledState = getMarketplaceInstallState(listing, {
      "platform.aws": makeInstalled({ version: "1.0.0", source: "marketplace", enabled: false }),
    });
    assert.equal(disabledState.status, "update_available");
    assert.equal(disabledState.isDisabled, true);
    assert.equal(disabledState.canUpdateFromMarketplace, true);
  });

  it("classifies listings with empty versions as unavailable (not revoked) and handles non-SemVer versions", () => {
    const emptyListing = makeListing({ latest_verified_version: null, versions: [] });
    const emptyState = getMarketplaceInstallState(emptyListing, {});
    assert.equal(emptyState.status, "unavailable");
    assert.equal(emptyState.canUpdateFromMarketplace, false);

    const nonSemverListing = makeListing({
      latest_verified_version: "2026-q2",
      versions: [makeVersion({ version: "2026-q2" })],
    });
    assert.equal(
      getMarketplaceInstallState(nonSemverListing, {
        "platform.aws": makeInstalled({ version: "2026-q2" }),
      }).status,
      "up_to_date"
    );
    assert.equal(
      getMarketplaceInstallState(nonSemverListing, {
        "platform.aws": makeInstalled({ version: "2026-q1" }),
      }).status,
      "update_available"
    );
  });
});

describe("filterMarketplaceListings and countMarketplaceUpdates", () => {
  const verifiedPlatform = makeListing({
    plugin_id: "platform.aws",
    name: "AWS Collector",
    author: { name: "CloudTeam" },
    provides_evidence_types: ["aws.iam_mfa"],
    latest_verified_version: "1.2.0",
    versions: [makeVersion({ version: "1.2.0" })],
  });
  const unreviewedPlatform = makeListing({
    plugin_id: "platform.github",
    name: "GitHub Connector",
    license: "Apache-2.0",
    author: { name: "OctoDev" },
    provides_evidence_types: ["github.branch_protection"],
    latest_verified_version: null,
    versions: [makeVersion({ version: "0.3.0", verification: { status: "pending" } })],
  });
  const compliancePack = makeListing({
    plugin_id: "compliance.rbi",
    name: "RBI Cyber Pack",
    plugin_type: "compliance",
    framework: "RBI",
    latest_verified_version: "2.0.0",
    versions: [makeVersion({ version: "2.0.0" })],
  });
  const installedMeta: Record<string, InstalledPluginRecord> = {
    "platform.aws": makeInstalled({ plugin_id: "platform.aws", version: "1.0.0" }),
    "compliance.rbi": makeInstalled({
      plugin_id: "compliance.rbi",
      plugin_type: "compliance",
      version: "2.0.0",
    }),
  };

  it("filters by pluginType, status filter (verified/unverified/installed/updates), and extended search fields", () => {
    const all = [verifiedPlatform, unreviewedPlatform, compliancePack];

    assert.deepEqual(
      filterMarketplaceListings(all, installedMeta, {
        pluginType: "platform",
        filter: "verified",
        query: "",
      }).map((p) => p.plugin_id),
      ["platform.aws"]
    );
    assert.deepEqual(
      filterMarketplaceListings(all, installedMeta, {
        pluginType: "platform",
        filter: "unverified",
        query: "",
      }).map((p) => p.plugin_id),
      ["platform.github"]
    );
    assert.deepEqual(
      filterMarketplaceListings(all, installedMeta, {
        pluginType: "platform",
        filter: "installed",
        query: "",
      }).map((p) => p.plugin_id),
      ["platform.aws"]
    );
    assert.deepEqual(
      filterMarketplaceListings(all, installedMeta, {
        pluginType: "platform",
        filter: "updates",
        query: "",
      }).map((p) => p.plugin_id),
      ["platform.aws"]
    );
    // Search matches author, license, and evidence type
    assert.deepEqual(
      filterMarketplaceListings(all, installedMeta, {
        pluginType: "platform",
        filter: "all",
        query: "branch_protection",
      }).map((p) => p.plugin_id),
      ["platform.github"]
    );
    assert.deepEqual(
      filterMarketplaceListings(all, installedMeta, {
        pluginType: "platform",
        filter: "all",
        query: "octodev",
      }).map((p) => p.plugin_id),
      ["platform.github"]
    );
    // Combined filter + query
    assert.deepEqual(
      filterMarketplaceListings(all, installedMeta, {
        pluginType: "platform",
        filter: "updates",
        query: "aws",
      }).map((p) => p.plugin_id),
      ["platform.aws"]
    );
    assert.deepEqual(
      filterMarketplaceListings(all, installedMeta, {
        pluginType: "platform",
        filter: "updates",
        query: "github",
      }),
      []
    );
    // Empty versions listing must not appear under unverified filter
    const emptyPlatform = makeListing({
      plugin_id: "platform.empty",
      latest_verified_version: null,
      versions: [],
    });
    assert.deepEqual(
      filterMarketplaceListings([emptyPlatform], {}, {
        pluginType: "platform",
        filter: "unverified",
        query: "",
      }),
      []
    );
  });

  it("counts actionable updates for every source and disabled installs, excluding revoked and newer (#147)", () => {
    const revokedListing = makeListing({
      plugin_id: "platform.revoked",
      latest_verified_version: null,
      versions: [makeVersion({ version: "2.0.0", verification: { status: "revoked" } })],
    });
    const newerListing = makeListing({
      plugin_id: "platform.newer",
      latest_verified_version: "1.0.0",
      versions: [makeVersion({ version: "1.0.0" })],
    });
    const diskListing = makeListing({
      plugin_id: "platform.disk",
      latest_verified_version: "2.0.0",
      versions: [makeVersion({ version: "2.0.0" })],
    });
    const disabledListing = makeListing({
      plugin_id: "platform.disabled",
      latest_verified_version: "2.0.0",
      versions: [makeVersion({ version: "2.0.0" })],
    });
    const all = [
      verifiedPlatform,
      unreviewedPlatform,
      compliancePack,
      revokedListing,
      newerListing,
      diskListing,
      disabledListing,
    ];
    const extendedInstalled: Record<string, InstalledPluginRecord> = {
      ...installedMeta,
      "platform.revoked": makeInstalled({ plugin_id: "platform.revoked", version: "1.0.0" }),
      "platform.newer": makeInstalled({ plugin_id: "platform.newer", version: "2.0.0" }),
      "platform.disk": makeInstalled({ plugin_id: "platform.disk", version: "1.0.0", source: "filesystem" }),
      "platform.disabled": makeInstalled({ plugin_id: "platform.disabled", version: "1.0.0", enabled: false }),
    };

    assert.equal(countMarketplaceUpdates(all, extendedInstalled), 3);
    assert.equal(countMarketplaceUpdates(all, extendedInstalled, "platform"), 3);
    assert.equal(countMarketplaceUpdates(all, extendedInstalled, "compliance"), 0);
    // Updates filter matches countMarketplaceUpdates exactly
    assert.deepEqual(
      filterMarketplaceListings(all, extendedInstalled, {
        pluginType: "platform",
        filter: "updates",
        query: "",
      }).map((p) => p.plugin_id),
      ["platform.aws", "platform.disk", "platform.disabled"]
    );
  });
});

describe("formatMarketplaceError", () => {
  it("classifies auth, permission, integrity, revoked, unverified, disabled, and network errors accurately", () => {
    const auth = formatMarketplaceError(Object.assign(new Error("Invalid or expired session token"), { status: 401 }));
    assert.equal(auth.category, "auth");
    assert.equal(auth.retryable, false);

    const perm = formatMarketplaceError(Object.assign(new Error("Role 'admin' required for this operation"), { status: 403 }));
    assert.equal(perm.category, "permission");
    assert.equal(perm.retryable, false);

    const tamper = formatMarketplaceError(
      Object.assign(
        new Error("Marketplace SHA-256 verification failed for 'platform.aws@1.2.0' — possible post-commit tampering"),
        { status: 400 }
      )
    );
    assert.equal(tamper.category, "integrity");
    assert.equal(tamper.retryable, false);
    assert.ok(tamper.detail.includes("SHA-256 verification failed"));

    const insecureUrl = formatMarketplaceError(
      Object.assign(
        new Error("Blocked insecure marketplace URL 'http://evil.example/plugin.tar.gz' (HTTPS required)"),
        { status: 400 }
      )
    );
    assert.equal(insecureUrl.category, "insecure_url");
    assert.equal(insecureUrl.retryable, false);

    const revoked = formatMarketplaceError(
      Object.assign(new Error("Refusing to install 'platform.aws@1.0.0': status is 'revoked' (revoked/blocked)"), { status: 400 })
    );
    assert.equal(revoked.category, "revoked");
    assert.equal(revoked.retryable, false);

    const unverified = formatMarketplaceError(
      Object.assign(new Error("Plugin 'x@0.1.0' is UNVERIFIED (pending maintainer review). Acknowledge risk explicitly (`allow_unverified: true`) before installing."), { status: 400 })
    );
    assert.equal(unverified.category, "unverified");
    assert.equal(unverified.retryable, false);

    const localEdits = formatMarketplaceError(
      Object.assign(new Error("Pack 'x' has local edits on disk that this update would overwrite. Nothing was changed. Back up the pack directory if you need those edits, then retry with confirm_overwrite_local_edits set to true to replace them."), { status: 400 })
    );
    assert.equal(localEdits.category, "local_edits");
    assert.equal(localEdits.retryable, true);

    const disabled = formatMarketplaceError(
      Object.assign(new Error("Marketplace integration is disabled (SAMPATI_MARKETPLACE_ENABLED=false)"), { status: 400 })
    );
    assert.equal(disabled.category, "disabled");

    const net = formatMarketplaceError(new TypeError("Failed to fetch"));
    assert.equal(net.category, "network");
    assert.equal(net.retryable, true);

    const proxyErr = formatMarketplaceError(
      Object.assign(new Error("Core engine connection failed: connect ECONNREFUSED"), { status: 502 })
    );
    assert.equal(proxyErr.category, "network");
    assert.equal(proxyErr.retryable, true);
  });
});

describe("parseUpdateChangesAck", () => {
  it("parses the backend acknowledgement payload", () => {
    const err = new Error(
      'UPDATE_CHANGES_REQUIRE_ACK:{"plugin_id":"platform.aws","from_version":"1.0.0","to_version":"1.1.0","changes":{},"summary":["New permission requested: billing:read"]}'
    );
    const ack = parseUpdateChangesAck(err);
    assert.equal(ack?.plugin_id, "platform.aws");
    assert.equal(ack?.from_version, "1.0.0");
    assert.deepEqual(ack?.summary, ["New permission requested: billing:read"]);
    assert.equal(parseUpdateChangesAck(new Error("nope")), null);
    assert.equal(parseUpdateChangesAck("UPDATE_CHANGES_REQUIRE_ACK:not-json"), null);
  });
});
