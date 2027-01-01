"use client";

import React, { useState } from "react";
import { Lock } from "lucide-react";
import { t } from "@/i18n";
import type { ConfigField, PluginManifest } from "@/lib/openapi.types";

/** Secret when either declaration says so (`secret: true` or `type: "secret"`). */
export function isSecretConfigField(field: ConfigField): boolean {
  return Boolean(field.secret) || field.type === "secret";
}

interface SchemaConfigFormProps {
  manifest: PluginManifest;
  mode?: "create" | "edit";
  initialDisplayName?: string;
  initialConfig?: Record<string, unknown>;
  initialScheduleCron?: string | null;
  submitting: boolean;
  onCancel: () => void;
  onSubmit: (payload: {
    display_name: string;
    config: Record<string, unknown>;
    secrets: Record<string, string>;
    schedule_cron?: string | null;
  }) => Promise<void>;
}

export function SchemaConfigForm({
  manifest,
  mode = "create",
  initialDisplayName,
  initialConfig,
  initialScheduleCron,
  submitting,
  onCancel,
  onSubmit,
}: SchemaConfigFormProps) {
  const [displayName, setDisplayName] = useState(initialDisplayName || `${manifest.name}`);
  const [scheduleCron, setScheduleCron] = useState(
    initialScheduleCron !== undefined ? initialScheduleCron || "" : "0 */6 * * *"
  );
  const [values, setValues] = useState<Record<string, unknown>>(() => {
    const initial: Record<string, unknown> = {};
    for (const f of manifest.config_schema) {
      if (!isSecretConfigField(f) && initialConfig && initialConfig[f.name] !== undefined) {
        initial[f.name] = initialConfig[f.name];
      } else if (!isSecretConfigField(f) && f.default !== null && f.default !== undefined) {
        initial[f.name] = f.default;
      } else if (f.type === "boolean") {
        initial[f.name] = false;
      } else {
        initial[f.name] = "";
      }
    }
    return initial;
  });
  const [error, setError] = useState<string | null>(null);

  const handleFieldChange = (field: ConfigField, next: unknown) => {
    setValues((prev) => ({ ...prev, [field.name]: next }));
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    const config: Record<string, unknown> = {};
    const secrets: Record<string, string> = {};

    for (const f of manifest.config_schema) {
      const raw = values[f.name];
      if (isSecretConfigField(f)) {
        if (mode === "edit") {
          continue;
        }
        const str = String(raw ?? "");
        if (f.required && !str) {
          setError(t("schemaConfig.requiredField").replace("{label}", () => String(f.label)));
          return;
        }
        if (str) secrets[f.name] = str;
      } else if (f.type === "integer") {
        if (raw === "" || raw === undefined || raw === null) {
          if (f.required) {
            setError(t("schemaConfig.requiredField").replace("{label}", () => String(f.label)));
            return;
          }
        } else {
          config[f.name] = Number(raw);
        }
      } else if (f.type === "boolean") {
        config[f.name] = Boolean(raw);
      } else {
        const str = String(raw ?? "");
        if (f.required && !str.trim()) {
          setError(t("schemaConfig.requiredField").replace("{label}", () => String(f.label)));
          return;
        }
        if (str !== "") config[f.name] = str;
      }
    }

    try {
      await onSubmit({
        display_name: displayName.trim() || manifest.name,
        config,
        secrets,
        schedule_cron: scheduleCron.trim() || null,
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : t("schemaConfig.saveFailed"));
    }
  };

  return (
    <form onSubmit={handleSubmit} className="space-y-4">
      <div>
        <label htmlFor="display_name" className="block text-xs font-bold uppercase tracking-wide text-primary">
          {t("schemaConfig.connectionName")}
        </label>
        <input
          id="display_name"
          type="text"
          required
          value={displayName}
          onChange={(e) => setDisplayName(e.target.value)}
          className="mt-1 w-full rounded-xl border border-line-strong bg-surface-muted px-3.5 py-2 text-sm text-primary focus:border-navy-500 focus:bg-card"
        />
      </div>

      {manifest.config_schema
        .filter((f) => !(mode === "edit" && isSecretConfigField(f)))
        .map((field) => {
          const inputId = `cfg-${field.name}`;
          const labelId = `${inputId}-label`;
          const enableId = `${inputId}-enable`;
          const descId = field.description ? `${inputId}-desc` : undefined;
          return (
        <div key={field.name}>
          {field.type === "boolean" ? (
            <div id={labelId} className="flex items-center gap-1.5 text-xs font-bold text-primary">
              <span>{field.label}</span>
              {field.required && (
                <span className="text-danger-strong" aria-hidden="true">
                  *
                </span>
              )}
            </div>
          ) : (
            <label
              htmlFor={inputId}
              className="flex items-center gap-1.5 text-xs font-bold text-primary"
            >
              {isSecretConfigField(field) && <Lock className="h-3.5 w-3.5 text-accent-strong" aria-hidden="true" />}
              <span>{field.label}</span>
              {field.required && (
                <span className="text-danger-strong" aria-hidden="true">
                  *
                </span>
              )}
            </label>
          )}
          {field.description && (
            <p id={descId} className="mt-0.5 text-xs text-muted">
              {field.description}
            </p>
          )}

          {field.type === "select" ? (
            <select
              id={inputId}
              required={field.required}
              aria-describedby={descId}
              value={String(values[field.name] ?? "")}
              onChange={(e) => handleFieldChange(field, e.target.value)}
              className="mt-1 w-full rounded-xl border border-line-strong bg-card px-3.5 py-2 text-sm text-primary"
            >
              <option value="">{t("schemaConfig.selectPlaceholder")}</option>
              {field.options.map((opt) => (
                <option key={opt} value={opt}>
                  {opt}
                </option>
              ))}
            </select>
          ) : field.type === "boolean" ? (
            <label
              htmlFor={inputId}
              className="mt-1 inline-flex items-center gap-2 text-sm text-primary"
            >
              <input
                id={inputId}
                type="checkbox"
                aria-labelledby={`${labelId} ${enableId}`}
                aria-describedby={descId}
                checked={Boolean(values[field.name])}
                onChange={(e) => handleFieldChange(field, e.target.checked)}
                className="h-4 w-4 rounded border-line-strong text-primary"
              />
              <span id={enableId}>{t("plugins.enable")}</span>
            </label>
          ) : field.type === "textarea" ? (
            <textarea
              id={inputId}
              required={field.required}
              aria-describedby={descId}
              rows={3}
              placeholder={field.placeholder ?? ""}
              value={String(values[field.name] ?? "")}
              onChange={(e) => handleFieldChange(field, e.target.value)}
              className="mt-1 w-full rounded-xl border border-line-strong bg-surface-muted px-3.5 py-2 text-sm text-primary focus:bg-card"
            />
          ) : (
            <input
              id={inputId}
              type={
                isSecretConfigField(field)
                  ? "password"
                  : field.type === "integer"
                    ? "number"
                    : field.type === "url"
                      ? "url"
                      : "text"
              }
              required={field.required}
              aria-describedby={descId}
              min={field.min_value ?? undefined}
              max={field.max_value ?? undefined}
              placeholder={field.placeholder ?? (isSecretConfigField(field) ? t("schemaConfig.encryptedPlaceholder") : "")}
              value={String(values[field.name] ?? "")}
              onChange={(e) => handleFieldChange(field, e.target.value)}
              className="mt-1 w-full rounded-xl border border-line-strong bg-surface-muted px-3.5 py-2 text-sm text-primary focus:bg-card"
            />
          )}
        </div>
          );
        })}

      <div>
        <label htmlFor="schedule_cron" className="block text-xs font-bold uppercase tracking-wide text-primary">
          {t("schemaConfig.scheduleLabel")}
        </label>
        <input
          id="schedule_cron"
          type="text"
          placeholder={t("schemaConfig.schedulePlaceholder")}
          value={scheduleCron}
          onChange={(e) => setScheduleCron(e.target.value)}
          className="mt-1 w-full rounded-xl border border-line-strong bg-surface-muted px-3.5 py-2 font-mono text-xs text-primary focus:border-navy-500 focus:bg-card"
        />
        <p className="mt-1 text-[11px] text-muted">
          {t("schemaConfig.scheduleHint")}
        </p>
      </div>

      {manifest.permissions.length > 0 && (
        <div className="rounded-xl border border-line/80 bg-surface-muted/70 p-3.5">
          <div className="text-[11px] font-bold uppercase tracking-wider text-primary">
            {t("schemaConfig.permissionsHeading")}
          </div>
          <ul className="mt-2 space-y-1.5 text-xs text-primary">
            {manifest.permissions.map((perm) => (
              <li key={perm.scope} className="flex flex-wrap items-center gap-1.5">
                <code className="rounded-md border border-line/70 bg-card px-1.5 py-0.5 font-mono text-[11px] font-semibold text-primary">
                  {perm.scope}
                </code>
                <span className="text-muted">— {perm.reason}</span>
              </li>
            ))}
          </ul>
        </div>
      )}

      <div className="rounded-xl border border-line/80 bg-surface-muted/70 p-3.5">
        <div className="text-[11px] font-bold uppercase tracking-wider text-primary">
          {t("schemaConfig.allowedHostsHeading")}
        </div>
        {(manifest.allowed_hosts || []).length > 0 ? (
          <ul className="mt-2 space-y-1.5 text-xs text-primary">
            {(manifest.allowed_hosts || []).map((host) => (
              <li key={host}>
                <code className="rounded-md border border-line/70 bg-card px-1.5 py-0.5 font-mono text-[11px] font-semibold text-primary">
                  {host}
                </code>
              </li>
            ))}
          </ul>
        ) : (
          <p className="mt-2 text-xs text-muted">{t("schemaConfig.noAllowedHosts")}</p>
        )}
      </div>

      {error && (
        <div
          id="schema-config-form-error"
          role="alert"
          className="rounded-xl border border-danger-line bg-danger-soft px-3.5 py-2 text-xs text-danger-strong"
        >
          {error}
        </div>
      )}

      <div className="flex justify-end gap-2 pt-2">
        <button
          type="button"
          onClick={onCancel}
          className="rounded-xl border border-line-strong px-4 py-2 text-sm font-medium text-primary transition hover:bg-surface-muted"
        >
          {t("settings.cancel")}
        </button>
        <button
          type="submit"
          disabled={submitting}
          className="rounded-xl bg-action px-4 py-2 text-sm font-semibold text-action-text shadow-sm transition hover:bg-action-hover disabled:opacity-60"
        >
          {submitting ? t("schemaConfig.saving") : mode === "edit" ? t("schemaConfig.update") : t("schemaConfig.save")}
        </button>
      </div>
    </form>
  );
}
