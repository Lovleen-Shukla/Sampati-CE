// Run with: npm run test:unit
import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  fileExtension,
  formatBytes,
  validateEvidenceFile,
} from "../../src/lib/evidence-upload.ts";
import {
  findingsFiltersToParams,
  frameworkOptions,
  parseFindingsFilters,
} from "../../src/lib/findings-filters.ts";

describe("findings filters in the URL", () => {
  it("round-trips every filter through the query string", () => {
    const params = new URLSearchParams(
      "status=fail&severity=high&framework=DPDP&control_id=DPDP-01" +
        "&remediation_status=accepted_risk&search=mfa&sort=due_date&page=3&page_size=25"
    );
    const filters = parseFindingsFilters(params);
    assert.equal(filters.framework, "DPDP");
    assert.equal(filters.controlId, "DPDP-01");
    assert.equal(filters.remediationStatus, "accepted_risk");
    assert.equal(filters.sort, "due_date");
    assert.equal(findingsFiltersToParams(filters).toString(), params.toString());
  });

  it("defaults cleanly and drops unknown sort and remediation values", () => {
    const filters = parseFindingsFilters(
      new URLSearchParams("sort=banana&remediation_status=whatever&page=-2")
    );
    assert.equal(filters.sort, "severity");
    assert.equal(filters.remediationStatus, "");
    assert.equal(filters.page, 1);
    assert.equal(findingsFiltersToParams(filters).toString(), "");
  });

  it("never drops the selected framework from the options", () => {
    assert.deepEqual(frameworkOptions(["GDPR"], "DPDP"), ["DPDP", "GDPR"]);
    assert.deepEqual(frameworkOptions([], "DPDP"), ["DPDP"]);
    assert.deepEqual(frameworkOptions(["DPDP", "DPDP"], ""), ["DPDP"]);
  });
});

describe("evidence upload validation", () => {
  const limits = { max_upload_bytes: 1024, allowed_extensions: ["pdf", "png"] };

  it("accepts an allowed file within the size limit", () => {
    assert.deepEqual(validateEvidenceFile({ name: "policy.PDF", size: 1024 }, limits), {
      ok: true,
    });
  });

  it("rejects empty, oversized and wrong-type files before upload", () => {
    assert.equal(validateEvidenceFile({ name: "a.pdf", size: 0 }, limits).ok, false);
    const big = validateEvidenceFile({ name: "a.pdf", size: 1025 }, limits);
    assert.equal(big.ok, false);
    if (!big.ok) assert.equal(big.code, "too_large");
    const exe = validateEvidenceFile({ name: "a.exe", size: 10 }, limits);
    assert.equal(exe.ok, false);
    if (!exe.ok) {
      assert.equal(exe.code, "bad_type");
      assert.equal(exe.extension, "exe");
    }
    assert.equal(validateEvidenceFile({ name: "noext", size: 10 }, limits).ok, false);
  });

  it("formats sizes and extensions for display", () => {
    assert.equal(fileExtension("archive.tar.gz"), "gz");
    assert.equal(fileExtension("README"), "");
    assert.equal(formatBytes(512), "512 B");
    assert.equal(formatBytes(1536), "1.5 KB");
    assert.equal(formatBytes(10 * 1024 * 1024), "10.0 MB");
  });
});
