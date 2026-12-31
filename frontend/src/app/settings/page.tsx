"use client";

import React, { useEffect, useState } from "react";
import { currentLocale, formatDateTime } from "@/i18n/locale";
import { Bot, CheckCircle2, KeyRound, Lock, Shield, Users } from "lucide-react";
import { AppShell } from "@/components/AppShell";
import { t } from "@/i18n";
import { api } from "@/lib/api-client";
import { useAuth } from "@/lib/auth-context";
import { useDialogFocus } from "@/lib/use-dialog-focus";
import { IntegrationSettings } from "@/components/IntegrationSettings";
import type { AIStatus, AuditEvent, User } from "@/lib/openapi.types";

export default function SettingsPage() {
  const { hasRole, setSession } = useAuth();
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [auditFilter, setAuditFilter] = useState("");
  const [ai, setAi] = useState<AIStatus | null>(null);


  const [curPwd, setCurPwd] = useState("");
  const [newPwd, setNewPwd] = useState("");
  const [resetTarget, setResetTarget] = useState<User | null>(null);
  const [resetPasswordVal, setResetPasswordVal] = useState("");
  const resetDialogRef = useDialogFocus(Boolean(resetTarget), () => {
    setResetTarget(null);
    setResetPasswordVal("");
  });

  const [aiProvider, setAiProvider] = useState<"none" | "openai" | "anthropic" | "ollama">("none");
  const [aiModel, setAiModel] = useState("");
  const [aiBaseUrl, setAiBaseUrl] = useState("");
  const [aiApiKey, setAiApiKey] = useState("");

  const [sampleText, setSampleText] = useState("");
  const [redactedOut, setRedactedOut] = useState<{ redacted_text: string; counts: Record<string, number> } | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = async (filterVal = auditFilter) => {
    try {
      const [a, s] = await Promise.all([
        api.listAuditEvents(filterVal.trim() || undefined),
        api.aiStatus(),
      ]);
      setEvents(a);
      setAi(s);
      setAiProvider((s.provider as "none" | "openai" | "anthropic" | "ollama") || "none");
      setAiModel(s.model || "");
      setAiBaseUrl(s.base_url || "");
    } catch (err) {
      setError(err instanceof Error ? err.message : t("settings.loadFailed"));
    }
  };

  useEffect(() => {
    load();
  }, []);

  const handleResetUserPassword = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!resetTarget || resetPasswordVal.length < 10) return;
    setError(null);
    setMessage(null);
    try {
      await api.updateUser(resetTarget.id, { new_password: resetPasswordVal });
      setMessage(t("settings.passwordResetNotice").replace("{email}", () => resetTarget.email));
      setResetTarget(null);
      setResetPasswordVal("");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : t("settings.passwordResetFailed"));
    }
  };

  const handlePasswordChange = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setMessage(null);
    try {
      const resp = await api.changePassword(curPwd, newPwd);
      setSession(resp.access_token, resp.user);
      setCurPwd("");
      setNewPwd("");
      setMessage(t("settings.passwordUpdated"));
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : t("settings.passwordChangeFailed"));
    }
  };

  const handleSaveAi = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setMessage(null);
    try {
      const updated = await api.updateAiConfig({
        provider: aiProvider,
        model: aiModel,
        base_url: aiBaseUrl,
        api_key: aiApiKey || undefined,
        enabled: aiProvider !== "none",
      });
      setAi(updated);
      setAiApiKey("");
      setMessage(t("settings.aiConfigSaved"));
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : t("settings.aiConfigSaveFailed"));
    }
  };

  const handleRedactTest = async () => {
    try {
      setRedactedOut(await api.redactPreview(sampleText));
    } catch (err) {
      setError(err instanceof Error ? err.message : t("settings.redactionPreviewFailed"));
    }
  };

  return (
    <AppShell>
      <div>
        <h1 className="text-2xl font-extrabold tracking-tight text-navy-900">
          {t("settings.title")}
        </h1>
        <p className="mt-1 text-sm text-slate-600">{t("settings.subtitle")}</p>
      </div>

      {message && (
        <div
          role="status"
          className="mt-4 flex items-center gap-2 rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm font-medium text-emerald-800"
        >
          <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-600" aria-hidden="true" />
          <span>{message}</span>
        </div>
      )}
      {error && (
        <div role="alert" className="mt-4 rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-800">
          {error}
        </div>
      )}

      <div className="mt-6 grid gap-6 lg:grid-cols-2">
        <section className="space-y-6">
          <div className="rounded-2xl border border-slate-200/80 bg-white p-5 shadow-card">
            <div className="flex items-center gap-2">
              <Users className="h-4 w-4 text-navy-600" aria-hidden="true" />
              <h2 className="text-base font-bold tracking-tight text-navy-900">{t("settings.usersHeading")}</h2>
            </div>
            <p className="mt-2 text-sm text-slate-600">{t("settings.singleAdminNote")}</p>
          </div>

          <form
            onSubmit={handlePasswordChange}
            className="space-y-3 rounded-2xl border border-slate-200/80 bg-white p-5 shadow-card"
          >
            <div className="flex items-center gap-2">
              <KeyRound className="h-4 w-4 text-navy-600" aria-hidden="true" />
              <h2 className="text-base font-bold tracking-tight text-navy-900">{t("settings.changePassword")}</h2>
            </div>
            <label htmlFor="settings-current-password" className="sr-only">
              {t("settings.currentPassword")}
            </label>
            <input
              id="settings-current-password"
              type="password"
              required
              placeholder={t("settings.currentPassword")}
              value={curPwd}
              onChange={(e) => setCurPwd(e.target.value)}
              className="w-full rounded-xl border border-slate-300 bg-slate-50/50 px-3 py-1.5 text-sm focus:bg-white"
            />
            <label htmlFor="settings-new-password" className="sr-only">
              {t("settings.newPassword")}
            </label>
            <input
              id="settings-new-password"
              type="password"
              required
              minLength={10}
              placeholder={t("settings.newPassword")}
              value={newPwd}
              onChange={(e) => setNewPwd(e.target.value)}
              className="w-full rounded-xl border border-slate-300 bg-slate-50/50 px-3 py-1.5 text-sm focus:bg-white"
            />
            <button
              type="submit"
              className="rounded-xl bg-navy-600 px-4 py-2 text-xs font-semibold text-white shadow-2xs transition hover:bg-navy-700"
            >
              {t("settings.updatePassword")}
            </button>
          </form>
        </section>

        <section className="space-y-6">
          <div className="rounded-2xl border border-slate-200/80 bg-white p-5 shadow-card">
            <div className="flex items-center gap-2">
              <Bot className="h-4 w-4 text-navy-600" aria-hidden="true" />
              <h2 className="text-base font-bold tracking-tight text-navy-900">
                {t("settings.aiHeading")}
              </h2>
            </div>
            {ai && (
              <div className="mt-2 flex flex-wrap items-center gap-2 text-xs text-slate-600">
                <span className="inline-flex items-center gap-1 rounded-md bg-navy-50 px-2 py-0.5 font-mono font-bold text-navy-700">
                  {ai.provider}
                </span>
                <span>{t("settings.sourceLabel")} {ai.source}</span>
                <span className="inline-flex items-center gap-1 text-emerald-700">
                  <Lock className="h-3 w-3" aria-hidden="true" />
                  {t("settings.keyStoredLabel")} {ai.has_api_key ? t("settings.keyStoredYes") : t("settings.keyStoredNo")}
                </span>
              </div>
            )}
            {hasRole("admin") && (
              <form onSubmit={handleSaveAi} className="mt-3 space-y-2.5">
                <div className="grid gap-2 sm:grid-cols-2">
                  <select
                    aria-label={t("settings.aiProviderLabel")}
                    value={aiProvider}
                    onChange={(e) =>
                      setAiProvider(e.target.value as "none" | "openai" | "anthropic" | "ollama")
                    }
                    className="rounded-xl border border-slate-300 bg-white px-3 py-1.5 text-sm font-medium text-navy-800"
                  >
                    <option value="none">{t("settings.aiProviderNone")}</option>
                    <option value="openai">{t("settings.aiProviderOpenai")}</option>
                    <option value="anthropic">Anthropic</option>
                    <option value="ollama">{t("settings.aiProviderOllama")}</option>
                  </select>
                  <label htmlFor="settings-ai-model" className="sr-only">
                    {t("settings.aiModelLabel")}
                  </label>
                  <input
                    id="settings-ai-model"
                    placeholder={t("settings.aiModelPlaceholder")}
                    value={aiModel}
                    onChange={(e) => setAiModel(e.target.value)}
                    className="rounded-xl border border-slate-300 bg-slate-50/50 px-3 py-1.5 text-sm focus:bg-white"
                  />
                </div>
                <label htmlFor="settings-ai-base-url" className="sr-only">
                  {t("settings.aiBaseUrlLabel")}
                </label>
                <input
                  id="settings-ai-base-url"
                  placeholder={t("settings.aiBaseUrlPlaceholder")}
                  value={aiBaseUrl}
                  onChange={(e) => setAiBaseUrl(e.target.value)}
                  className="w-full rounded-xl border border-slate-300 bg-slate-50/50 px-3 py-1.5 text-sm focus:bg-white"
                />
                {aiProvider !== "none" && aiProvider !== "ollama" && (
                  <>
                    <label htmlFor="settings-ai-api-key" className="sr-only">
                      {t("settings.aiApiKeyLabel")}
                    </label>
                    <input
                      id="settings-ai-api-key"
                      type="password"
                      placeholder={t("settings.aiApiKeyPlaceholder")}
                      value={aiApiKey}
                      onChange={(e) => setAiApiKey(e.target.value)}
                      className="w-full rounded-xl border border-slate-300 bg-slate-50/50 px-3 py-1.5 text-sm focus:bg-white"
                    />
                  </>
                )}
                <button
                  type="submit"
                  className="rounded-xl bg-navy-600 px-4 py-2 text-xs font-semibold text-white shadow-2xs transition hover:bg-navy-700"
                >
                  {t("settings.saveAiConfig")}
                </button>
              </form>
            )}
          </div>

          <div className="rounded-2xl border border-slate-200/80 bg-white p-5 shadow-card">
            <div className="flex items-center gap-2">
              <Shield className="h-4 w-4 text-saffron-600" aria-hidden="true" />
              <h2 className="text-base font-bold tracking-tight text-navy-900">
                {t("settings.piiTesterHeading")}
              </h2>
            </div>
            <label htmlFor="settings-pii-sample" className="sr-only">
              {t("settings.piiSampleLabel")}
            </label>
            <textarea
              id="settings-pii-sample"
              rows={2}
              value={sampleText}
              placeholder={t("settings.piiSamplePlaceholder")}
              onChange={(e) => setSampleText(e.target.value)}
              className="mt-2.5 w-full rounded-xl border border-slate-300 bg-slate-50/50 px-3 py-2 text-xs focus:bg-white"
            />
            <button
              type="button"
              disabled={!sampleText.trim()}
              onClick={handleRedactTest}
              className="mt-2 rounded-xl bg-navy-600 px-3.5 py-2 text-xs font-semibold text-white shadow-2xs transition hover:bg-navy-700 disabled:opacity-60"
            >
              {t("settings.previewRedaction")}
            </button>
            {redactedOut && (
              <div className="mt-3 rounded-xl border border-slate-200 bg-navy-950 p-3 text-xs text-slate-100">
                <div className="font-mono leading-relaxed">{redactedOut.redacted_text}</div>
                <div className="mt-2 font-mono text-[11px] text-saffron-300">
                  {t("settings.detectedLabel")} {JSON.stringify(redactedOut.counts)}
                </div>
              </div>
            )}
          </div>
        </section>
      </div>

      <section className="mt-6 rounded-2xl border border-slate-200/80 bg-white p-5 shadow-card">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-base font-bold tracking-tight text-navy-900">
              {t("settings.auditHeading")}
            </h2>
            <p className="mt-0.5 text-xs text-slate-500">
              {t("settings.auditLedgerNote")}
            </p>
          </div>
          <div className="flex gap-2">
            <label htmlFor="settings-audit-filter" className="sr-only">
              {t("settings.auditFilterLabel")}
            </label>
            <input
              id="settings-audit-filter"
              placeholder={t("settings.auditFilterPlaceholder")}
              value={auditFilter}
              onChange={(e) => setAuditFilter(e.target.value)}
              className="w-60 sm:w-72 rounded-xl border border-slate-300 bg-slate-50/50 px-3 py-1.5 text-xs focus:bg-white"
            />
            <button
              type="button"
              onClick={() => load(auditFilter)}
              className="rounded-xl border border-navy-200 bg-white px-3 py-1.5 text-xs font-semibold text-navy-700 transition hover:bg-navy-50"
            >
              {t("settings.filter")}
            </button>
          </div>
        </div>
        <div className="mt-3 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <caption className="sr-only">{t("settings.auditHeading")}</caption>
            <thead className="border-b border-slate-200 text-[11px] font-bold uppercase tracking-wider text-slate-500">
              <tr>
                <th scope="col" className="py-2.5 pr-4">{t("settings.auditTimestamp")}</th>
                <th scope="col" className="py-2.5 pr-4">{t("settings.auditAction")}</th>
                <th scope="col" className="py-2.5 pr-4">{t("settings.auditActor")}</th>
                <th scope="col" className="py-2.5">{t("settings.auditTarget")}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {events.map((ev) => (
                <tr key={ev.id} className="hover:bg-slate-50/60">
                  <td className="tabular-nums py-2.5 pr-4 text-slate-500">
                    {formatDateTime(currentLocale(), ev.at)}
                  </td>
                  <td className="py-2.5 pr-4">
                    <code className="rounded bg-navy-50 px-1.5 py-0.5 font-mono font-semibold text-navy-700">
                      {ev.action}
                    </code>
                  </td>
                  <td className="py-2.5 pr-4 font-medium text-navy-900">{ev.actor}</td>
                  <td className="py-2.5 font-mono text-slate-500">{ev.target}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
      {hasRole("admin") && <IntegrationSettings />}
      {resetTarget && (
        <div
          ref={resetDialogRef}
          tabIndex={-1}
          className="fixed inset-0 z-40 flex items-center justify-center bg-navy-950/50 p-4 backdrop-blur-sm"
          role="dialog"
          aria-modal="true"
          aria-labelledby="reset-password-dialog-title"
        >
          <form
            onSubmit={handleResetUserPassword}
            className="w-full max-w-md space-y-4 rounded-2xl bg-white p-6 shadow-2xl"
          >
            <h2
              id="reset-password-dialog-title"
              className="text-lg font-extrabold tracking-tight text-navy-900"
            >
              {t("settings.resetPasswordTitle")}
            </h2>
            <p className="text-xs text-slate-600">
              {t("settings.resetPasswordHintBefore")} <strong>{resetTarget.email}</strong> {t("settings.resetPasswordHintAfter")}
            </p>
            <label htmlFor="settings-reset-password" className="sr-only">
              {t("settings.resetPasswordLabel").replace("{email}", () => resetTarget.email)}
            </label>
            <input
              id="settings-reset-password"
              type="password"
              required
              minLength={10}
              placeholder={t("settings.newPassword")}
              value={resetPasswordVal}
              onChange={(e) => setResetPasswordVal(e.target.value)}
              className="w-full rounded-xl border border-slate-300 px-3.5 py-2 text-sm"
            />
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => {
                  setResetTarget(null);
                  setResetPasswordVal("");
                }}
                className="rounded-xl border border-slate-300 px-4 py-2 text-xs font-semibold text-slate-700"
              >
                {t("settings.cancel")}
              </button>
              <button
                type="submit"
                className="rounded-xl bg-navy-600 px-4 py-2 text-xs font-semibold text-white hover:bg-navy-700"
              >
                {t("settings.setPassword")}
              </button>
            </div>
          </form>
        </div>
      )}
    </AppShell>
  );
}
