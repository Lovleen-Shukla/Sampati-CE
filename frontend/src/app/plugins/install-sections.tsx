"use client";

import React from "react";
import { Upload } from "lucide-react";
import { t } from "@/i18n";

/**
 * Plugin installation sections, extracted from the plugins page so each
 * install path is independently readable and testable. Behaviour and markup
 * are unchanged from the page; state stays owned by the page and is passed
 * in through typed props.
 */

export function TrustAcknowledgement({
  checked,
  onChange,
  children,
}: {
  checked: boolean;
  onChange: (checked: boolean) => void;
  children: React.ReactNode;
}) {
  return (
    <label className="flex items-start gap-2 rounded-xl border border-warning-line bg-warning-soft p-2.5 text-[11px] text-warning-strong">
      <input
        type="checkbox"
        checked={checked}
        onChange={(e) => onChange(e.target.checked)}
        className="mt-0.5 h-3.5 w-3.5 rounded border-warning-line text-primary"
      />
      <span>{children}</span>
    </label>
  );
}

export function ArchiveInstallSection({
  archiveFile,
  archiveTrustAck,
  overwriteLocalEdits,
  busy,
  archiveInputRef,
  onFileChange,
  onTrustAckChange,
  onOverwriteLocalEditsChange,
  onCancel,
  onSubmit,
}: {
  archiveFile: File | null;
  archiveTrustAck: boolean;
  overwriteLocalEdits: boolean;
  busy: boolean;
  archiveInputRef: React.RefObject<HTMLInputElement | null>;
  onFileChange: (file: File | null) => void;
  onTrustAckChange: (checked: boolean) => void;
  onOverwriteLocalEditsChange: (checked: boolean) => void;
  onCancel: () => void;
  onSubmit: (event: React.FormEvent) => void;
}) {
  return (
    <form
      id="install-panel-archive"
      role="tabpanel"
      aria-labelledby="install-tab-archive"
      onSubmit={onSubmit}
      className="mt-4 space-y-4"
    >
      <div className="rounded-xl border border-navy-100 bg-surface-muted/50 p-3.5 text-xs text-primary">
        {t("pluginInstall.archiveIntro")} <strong>{t("pluginInstall.platformLabel")}</strong> (<code className="font-mono font-semibold">dist/plugin.js</code> {t("pluginInstall.archiveBinaryAlternative")}{" "}
        <strong>{t("pluginInstall.complianceLabel")}</strong> {t("pluginInstall.builtWith")}{" "}
        <code className="font-mono font-semibold">@sampati/sdk</code> /{" "}
        <code className="font-mono font-semibold">sampati-sdk</code> {t("pluginInstall.containingManifest")}{" "}
        <code className="font-mono">manifest.yaml</code>.
      </div>

      <div>
        <label htmlFor="plugin-archive" className="block text-xs font-bold text-primary">
          {t("pluginInstall.selectBundlePrefix")}<code className="font-mono">.tar.gz</code>,{" "}
          <code className="font-mono">.tgz</code>{t("pluginInstall.extensionAlternative")} <code className="font-mono">.zip</code>{t("pluginInstall.selectBundleSuffix")}
        </label>
        <input
          ref={archiveInputRef}
          id="plugin-archive"
          type="file"
          required
          accept=".tar.gz,.tgz,.zip"
          onChange={(e) => onFileChange(e.target.files?.[0] || null)}
          className="mt-1.5 w-full rounded-xl border border-dashed border-line-strong bg-surface-muted/30 px-3.5 py-3 text-xs file:mr-3 file:rounded-lg file:border-0 file:bg-action file:px-3 file:py-1.5 file:text-xs file:font-semibold file:text-action-text hover:file:bg-action-hover"
        />
      </div>

      <TrustAcknowledgement checked={archiveTrustAck} onChange={onTrustAckChange}>
        {t("pluginInstall.archiveTrustPrefix")}{" "}
        <strong>{t("pluginInstall.osPrivilegesEmphasis")}</strong> {t("pluginInstall.archiveTrustSuffix")}
      </TrustAcknowledgement>

      <TrustAcknowledgement
        checked={overwriteLocalEdits}
        onChange={onOverwriteLocalEditsChange}
      >
        {t("pluginInstall.overwriteLocalEdits")}
      </TrustAcknowledgement>

      <div className="flex justify-end gap-2">
        <button
          type="button"
          onClick={onCancel}
          className="rounded-xl border border-line-strong px-4 py-2 text-xs font-semibold text-primary"
        >
          {t("settings.cancel")}
        </button>
        <button
          type="submit"
          disabled={!archiveFile || !archiveTrustAck || busy}
          className="inline-flex items-center gap-1.5 rounded-xl bg-action px-4 py-2 text-xs font-semibold text-action-text hover:bg-action-hover disabled:opacity-60"
        >
          <Upload className="h-3.5 w-3.5" aria-hidden="true" />
          {busy ? t("pluginInstall.validatingInstalling") : t("pluginInstall.installPackage")}
        </button>
      </div>
    </form>
  );
}

export function YamlInstallSection({
  manifestYaml,
  controlsYaml,
  yamlTrustAck,
  overwriteLocalEdits,
  busy,
  onManifestChange,
  onControlsChange,
  onTrustAckChange,
  onOverwriteLocalEditsChange,
  onCancel,
  onSubmit,
}: {
  manifestYaml: string;
  controlsYaml: string;
  yamlTrustAck: boolean;
  overwriteLocalEdits: boolean;
  busy: boolean;
  onManifestChange: (value: string) => void;
  onControlsChange: (value: string) => void;
  onTrustAckChange: (checked: boolean) => void;
  onOverwriteLocalEditsChange: (checked: boolean) => void;
  onCancel: () => void;
  onSubmit: (event: React.FormEvent) => void;
}) {
  return (
    <form
      id="install-panel-yaml"
      role="tabpanel"
      aria-labelledby="install-tab-yaml"
      onSubmit={onSubmit}
      className="mt-4 space-y-3.5"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-xs text-muted">
          {t("pluginInstall.yamlIntro")} <code className="font-mono">manifest.yaml</code> {t("pluginInstall.and")}{" "}
          <code className="font-mono">controls.yaml</code> {t("pluginInstall.yamlIntroSuffix")}
        </span>
        <div className="flex flex-wrap gap-2">
          <label className="cursor-pointer rounded-lg border border-line-strong bg-card px-2.5 py-1 text-[11px] font-semibold text-primary hover:bg-surface-muted focus-within:outline focus-within:outline-2 focus-within:outline-offset-2 focus-within:outline-navy-600">
            {t("pluginInstall.loadManifest")}
            <input
              type="file"
              accept=".yaml,.yml"
              className="sr-only"
              onChange={async (e) => {
                const f = e.target.files?.[0];
                if (f) onManifestChange(await f.text());
              }}
            />
          </label>
          <label className="cursor-pointer rounded-lg border border-line-strong bg-card px-2.5 py-1 text-[11px] font-semibold text-primary hover:bg-surface-muted focus-within:outline focus-within:outline-2 focus-within:outline-offset-2 focus-within:outline-navy-600">
            {t("pluginInstall.loadControls")}
            <input
              type="file"
              accept=".yaml,.yml"
              className="sr-only"
              onChange={async (e) => {
                const f = e.target.files?.[0];
                if (f) onControlsChange(await f.text());
              }}
            />
          </label>
        </div>
      </div>

      <div>
        <label htmlFor="yaml-manifest" className="block text-xs font-bold text-primary">
          manifest.yaml
        </label>
        <textarea
          id="yaml-manifest"
          rows={6}
          required
          value={manifestYaml}
          onChange={(e) => onManifestChange(e.target.value)}
          placeholder="schema_version: &quot;1.0.0&quot;..."
          className="mt-1 w-full rounded-xl border border-line-strong bg-surface-muted p-3 font-mono text-xs text-primary focus:bg-card"
        />
      </div>

      <div>
        <label htmlFor="yaml-controls" className="block text-xs font-bold text-primary">
          controls.yaml
        </label>
        <textarea
          id="yaml-controls"
          rows={8}
          required
          value={controlsYaml}
          onChange={(e) => onControlsChange(e.target.value)}
          placeholder="controls: ..."
          className="mt-1 w-full rounded-xl border border-line-strong bg-surface-muted p-3 font-mono text-xs text-primary focus:bg-card"
        />
      </div>

      <TrustAcknowledgement checked={yamlTrustAck} onChange={onTrustAckChange}>
        {t("pluginInstall.yamlTrustPrefix")} <strong>{t("pluginInstall.osPrivilegesEmphasis")}</strong> {t("pluginInstall.yamlTrustSuffix")}
      </TrustAcknowledgement>

      <TrustAcknowledgement
        checked={overwriteLocalEdits}
        onChange={onOverwriteLocalEditsChange}
      >
        {t("pluginInstall.overwriteLocalEdits")}
      </TrustAcknowledgement>

      <div className="flex justify-end gap-2">
        <button
          type="button"
          onClick={onCancel}
          className="rounded-xl border border-line-strong px-4 py-2 text-xs font-semibold text-primary"
        >
          {t("settings.cancel")}
        </button>
        <button
          type="submit"
          disabled={!yamlTrustAck || busy}
          className="inline-flex items-center gap-1.5 rounded-xl bg-action px-4 py-2 text-xs font-semibold text-action-text hover:bg-action-hover disabled:opacity-60"
        >
          <Upload className="h-3.5 w-3.5" aria-hidden="true" />
          {busy ? t("pluginInstall.validating") : t("pluginInstall.installYaml")}
        </button>
      </div>
    </form>
  );
}
