// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Client-side evidence upload validation. The limits come from the
// server (GET /v1/evidence/upload-limits) so the browser rule and the
// server rule cannot drift apart; this module only applies them.

export interface UploadLimitsLike {
  max_upload_bytes: number;
  allowed_extensions: string[];
}

export type UploadValidation =
  | { ok: true }
  | { ok: false; code: "empty" | "too_large" | "bad_type"; extension: string };

export function fileExtension(filename: string): string {
  const dot = filename.lastIndexOf(".");
  if (dot < 0 || dot === filename.length - 1) return "";
  return filename.slice(dot + 1).toLowerCase();
}

export function validateEvidenceFile(
  file: { name: string; size: number },
  limits: UploadLimitsLike
): UploadValidation {
  const extension = fileExtension(file.name);
  if (file.size <= 0) return { ok: false, code: "empty", extension };
  const allowed = limits.allowed_extensions.map((e) => e.toLowerCase());
  if (!allowed.includes(extension)) {
    return { ok: false, code: "bad_type", extension };
  }
  if (file.size > limits.max_upload_bytes) {
    return { ok: false, code: "too_large", extension };
  }
  return { ok: true };
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "0 B";
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  const units = ["KB", "MB", "GB"];
  let value = bytes / 1024;
  let unit = units[0];
  for (let i = 1; i < units.length && value >= 1024; i += 1) {
    value /= 1024;
    unit = units[i];
  }
  return `${value >= 100 ? Math.round(value) : value.toFixed(1)} ${unit}`;
}
