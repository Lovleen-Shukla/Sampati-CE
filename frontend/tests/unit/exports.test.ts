// Run with: npm run test:unit
import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  buildExportFallbackFilename,
  parseContentDispositionFilename,
  resolveDownloadFilename,
  runExportAndDownload,
} from "../../src/lib/export-utils.ts";
import type { ExportFormat, ExportRecord } from "../../src/lib/openapi.types.ts";

function makeRecord(overrides: Partial<ExportRecord> = {}): ExportRecord {
  return {
    id: "12345678-aaaa-bbbb-cccc-1234567890ab",
    scope: { framework: "DPDP", status: null },
    format: "pdf",
    status: "ready",
    created_by: "admin@acme.in",
    checksum: "a".repeat(64),
    row_count: 12,
    created_at: "2026-12-28T10:15:00Z",
    expires_at: "2027-03-28T10:15:00Z",
    ...overrides,
  };
}

describe("parseContentDispositionFilename", () => {
  it("extracts quoted and unquoted filenames", () => {
    assert.equal(
      parseContentDispositionFilename('attachment; filename="sampati-DPDP-2026-12-28.pdf"'),
      "sampati-DPDP-2026-12-28.pdf"
    );
    assert.equal(
      parseContentDispositionFilename("attachment; filename=sampati-ISO27001-2026-12-28.csv"),
      "sampati-ISO27001-2026-12-28.csv"
    );
  });

  it("returns null for absent or empty headers and neutralizes path separators", () => {
    assert.equal(parseContentDispositionFilename(null), null);
    assert.equal(parseContentDispositionFilename("inline"), null);
    assert.equal(parseContentDispositionFilename('attachment; filename=""'), null);
    assert.equal(parseContentDispositionFilename('attachment; filename="   "'), null);
    assert.equal(
      parseContentDispositionFilename('attachment; filename="../../etc/passwd.pdf"'),
      ".._.._etc_passwd.pdf"
    );
  });

  it("handles additional semicolon parameters and prefers valid RFC 5987 UTF-8 filename*", () => {
    assert.equal(
      parseContentDispositionFilename(
        'attachment; filename="sampati-DPDP-2026-12-28.pdf"; size=12345; creation-date="Mon, 28 Dec 2026"'
      ),
      "sampati-DPDP-2026-12-28.pdf"
    );
    assert.equal(
      parseContentDispositionFilename(
        "attachment; filename=\"fallback.pdf\"; filename*=UTF-8''sampati-ISO%2027001-2026-12-28.pdf"
      ),
      "sampati-ISO 27001-2026-12-28.pdf"
    );
    assert.equal(
      parseContentDispositionFilename(
        "attachment; filename*=utf-8'en'sampati-%E0%A4%B8%E0%A5%81%E0%A4%B0%E0%A4%95%E0%A5%8D%E0%A4%B7%E0%A4%BE.csv"
      ),
      "sampati-सुरक्षा.csv"
    );
  });

  it("handles malformed percent encoding in filename* safely by falling back", () => {
    assert.equal(
      parseContentDispositionFilename(
        "attachment; filename=\"safe-fallback.pdf\"; filename*=UTF-8''bad%E0%A4%A.pdf"
      ),
      "safe-fallback.pdf"
    );
    assert.equal(
      parseContentDispositionFilename("attachment; filename*=UTF-8''%ZZinvalid.pdf"),
      null
    );
  });
});

describe("resolveDownloadFilename", () => {
  it("prefers Content-Disposition filename and avoids double DEMO prefix", () => {
    assert.equal(
      resolveDownloadFilename(
        'attachment; filename="sampati-DPDP-2026-12-28.pdf"',
        "fallback.pdf",
        false
      ),
      "sampati-DPDP-2026-12-28.pdf"
    );
    assert.equal(
      resolveDownloadFilename(
        'attachment; filename="sampati-DEMO-DPDP-2026-12-28.pdf"',
        "fallback.pdf",
        true
      ),
      "sampati-DEMO-DPDP-2026-12-28.pdf"
    );
    assert.equal(
      resolveDownloadFilename(
        'attachment; filename="sampati-DPDP-2026-12-28.pdf"',
        "fallback.pdf",
        true
      ),
      "sampati-DEMO-DPDP-2026-12-28.pdf"
    );
  });

  it("falls back cleanly when Content-Disposition is missing", () => {
    assert.equal(
      resolveDownloadFilename(null, "sampati-DPDP-2026-12-28.csv", false),
      "sampati-DPDP-2026-12-28.csv"
    );
    assert.equal(
      resolveDownloadFilename(null, "sampati-DPDP-2026-12-28.csv", true),
      "sampati-DEMO-DPDP-2026-12-28.csv"
    );
  });
});

describe("buildExportFallbackFilename", () => {
  it("uses framework and date when framework-scoped, else export id prefix", () => {
    assert.equal(
      buildExportFallbackFilename(makeRecord({ format: "pdf", scope: { framework: "DPDP" } })),
      "sampati-DPDP-2026-12-28.pdf"
    );
    assert.equal(
      buildExportFallbackFilename(
        makeRecord({ format: "csv", scope: { framework: "ISO/IEC 27001" } })
      ),
      "sampati-ISO-IEC-27001-2026-12-28.csv"
    );
    assert.equal(
      buildExportFallbackFilename(makeRecord({ format: "json", scope: { framework: null } })),
      "sampati-export-12345678.json"
    );
  });

  it("falls back to today's ISO date when created_at is empty or invalid", () => {
    const today = new Date().toISOString().slice(0, 10);
    assert.equal(
      buildExportFallbackFilename(
        makeRecord({ format: "pdf", scope: { framework: "DPDP" }, created_at: "" })
      ),
      `sampati-DPDP-${today}.pdf`
    );
    assert.equal(
      buildExportFallbackFilename(
        makeRecord({ format: "csv", scope: { framework: "DPDP" }, created_at: "not-a-date" })
      ),
      `sampati-DPDP-${today}.csv`
    );
  });
});

describe("runExportAndDownload", () => {
  it("creates and downloads PDF, CSV, and JSON exports with framework scope", async () => {
    for (const format of ["pdf", "csv", "json"] as ExportFormat[]) {
      const calls: string[] = [];
      const rec = makeRecord({ format });
      const result = await runExportAndDownload(
        { format, framework: "DPDP", status: "fail" },
        {
          createExport: async (fmt, fw, st) => {
            calls.push(`create:${fmt}:${fw}:${st}`);
            return rec;
          },
          download: async (path, fallback) => {
            calls.push(`download:${path}:${fallback}`);
            return `sampati-DPDP-2026-12-28.${format}`;
          },
        }
      );

      assert.equal(result.record.id, rec.id);
      assert.equal(result.filename, `sampati-DPDP-2026-12-28.${format}`);
      assert.deepEqual(calls, [
        `create:${format}:DPDP:fail`,
        `download:/v1/exports/${rec.id}/download:sampati-DPDP-2026-12-28.${format}`,
      ]);
    }
  });

  it("does not trigger a download when export creation fails", async () => {
    let downloadCalled = false;
    await assert.rejects(
      () =>
        runExportAndDownload(
          { format: "pdf", framework: "DPDP" },
          {
            createExport: async () => {
              throw new Error("Backend unavailable");
            },
            download: async () => {
              downloadCalled = true;
              return "should-not-happen.pdf";
            },
          }
        ),
      /Backend unavailable/
    );
    assert.equal(downloadCalled, false);
  });

  it("propagates download errors when export creation succeeds but download fails", async () => {
    let createCalled = false;
    await assert.rejects(
      () =>
        runExportAndDownload(
          { format: "pdf", framework: "DPDP" },
          {
            createExport: async () => {
              createCalled = true;
              return makeRecord({ format: "pdf" });
            },
            download: async () => {
              throw new Error("Download failed (502)");
            },
          }
        ),
      /Download failed \(502\)/
    );
    assert.equal(createCalled, true);
  });
});
