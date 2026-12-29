// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Pure helpers for compliance export filenames and orchestration. Kept free of
// React and DOM globals so they can be unit tested with `npm run test:unit`.

import type { ExportFormat, ExportRecord } from "./openapi.types.ts";
import { labelledFileName } from "./workspace.ts";

function sanitizeHeaderFilename(raw: string): string | null {
  const cleaned = raw.trim().replace(/^["']|["']$/g, "").replace(/[/\\]+/g, "_").trim();
  return cleaned.length > 0 ? cleaned : null;
}

/**
 * Extracts a safe filename from an HTTP Content-Disposition header.
 * Prefers RFC 5987 `filename*=UTF-8''...` when valid, and falls back to
 * `filename="..."` or `filename=...`. Directory separators are neutralized and
 * empty filenames are rejected.
 */
export function parseContentDispositionFilename(header: string | null | undefined): string | null {
  if (!header) return null;

  const rfc5987 = /filename\*\s*=\s*([^;\s]+)/i.exec(header);
  if (rfc5987?.[1]) {
    const token = rfc5987[1].trim().replace(/^["']|["']$/g, "");
    const parts = token.split("'");
    if (parts.length >= 3) {
      const encoded = parts.slice(2).join("'");
      if (encoded.length > 0) {
        try {
          const decoded = decodeURIComponent(encoded);
          const safe = sanitizeHeaderFilename(decoded);
          if (safe) return safe;
        } catch {
          // Malformed percent encoding: fall through to standard filename parameter.
        }
      }
    }
  }

  const quoted = /(?:^|;)\s*filename\s*=\s*"([^"]*)"/i.exec(header);
  if (quoted) {
    return sanitizeHeaderFilename(quoted[1]);
  }

  const unquoted = /(?:^|;)\s*filename\s*=\s*([^;\s]+)/i.exec(header);
  if (unquoted?.[1]) {
    return sanitizeHeaderFilename(unquoted[1]);
  }

  return null;
}

/**
 * Resolves the final download filename, preferring the server's
 * Content-Disposition header and avoiding duplicate DEMO prefixes when the
 * backend already labelled a demo-workspace export.
 */
export function resolveDownloadFilename(
  contentDisposition: string | null | undefined,
  fallbackName: string,
  demo: boolean
): string {
  const fromHeader = parseContentDispositionFilename(contentDisposition);
  if (fromHeader) {
    if (demo && !/^(sampati-)?DEMO-/i.test(fromHeader)) {
      return labelledFileName(fromHeader, true);
    }
    return fromHeader;
  }
  return labelledFileName(fallbackName, demo);
}

/**
 * Builds a deterministic fallback filename if Content-Disposition is omitted
 * or blocked by a proxy.
 */
export function buildExportFallbackFilename(
  exp: Pick<ExportRecord, "id" | "format" | "scope" | "created_at">
): string {
  const rawFramework =
    typeof exp.scope?.framework === "string" ? exp.scope.framework.trim() : "";
  const safeFramework = rawFramework.replace(/[^a-zA-Z0-9._-]+/g, "-").replace(/^-+|-+$/g, "");
  if (safeFramework) {
    const datePart =
      typeof exp.created_at === "string" && /^\d{4}-\d{2}-\d{2}/.test(exp.created_at)
        ? exp.created_at.slice(0, 10)
        : new Date().toISOString().slice(0, 10);
    return `sampati-${safeFramework}-${datePart}.${exp.format}`;
  }
  return `sampati-export-${exp.id.slice(0, 8)}.${exp.format}`;
}

export interface ExportAndDownloadOptions {
  format: ExportFormat;
  framework?: string;
  status?: string;
}

export interface ExportAndDownloadResult {
  record: ExportRecord;
  filename: string;
}

export interface ExportAndDownloadDeps {
  createExport: (
    format: ExportFormat,
    framework?: string,
    status?: string
  ) => Promise<ExportRecord>;
  download: (path: string, fallbackName: string) => Promise<string>;
}

/**
 * Creates a compliance export and immediately triggers its authenticated
 * binary-safe download. If creation fails, no download is attempted.
 */
export async function runExportAndDownload(
  options: ExportAndDownloadOptions,
  deps: ExportAndDownloadDeps
): Promise<ExportAndDownloadResult> {
  const record = await deps.createExport(
    options.format,
    options.framework || undefined,
    options.status || undefined
  );
  const fallbackName = buildExportFallbackFilename(record);
  const filename = await deps.download(`/v1/exports/${record.id}/download`, fallbackName);
  return { record, filename };
}
