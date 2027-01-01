"use client";

import React, { useEffect, useState } from "react";
import { api } from "@/lib/api-client";
import { t } from "@/i18n";
import type { ApiKeyMetadata, PublicScope, WebhookAttempt, WebhookDelivery, WebhookEventType, WebhookSubscription } from "@/lib/openapi.types";

const scopes: PublicScope[] = ["controls:read", "findings:read", "evidence:read", "posture:read"];
const eventTypes: WebhookEventType[] = [
  "finding.created",
  "evidence.collected",
  "posture.changed",
  "collection.failed",
];

export function IntegrationSettings() {
  const [keys, setKeys] = useState<ApiKeyMetadata[]>([]);
  const [hooks, setHooks] = useState<WebhookSubscription[]>([]);
  const [keyName, setKeyName] = useState("");
  const [keyScopes, setKeyScopes] = useState<PublicScope[]>([]);
  const [keyExpiry, setKeyExpiry] = useState("");
  const [hookUrl, setHookUrl] = useState("");
  const [hookEvents, setHookEvents] = useState<WebhookEventType[]>([]);
  const [secret, setSecret] = useState<string | null>(null);
  const [selectedHook, setSelectedHook] = useState<string | null>(null);
  const [deliveries, setDeliveries] = useState<WebhookDelivery[]>([]);
  const [attempts, setAttempts] = useState<WebhookAttempt[]>([]);
  const [selectedDelivery, setSelectedDelivery] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const refresh = async () => {
    const [nextKeys, nextHooks] = await Promise.all([api.listApiKeys(), api.listWebhooks()]);
    setKeys(nextKeys);
    setHooks(nextHooks);
  };

  useEffect(() => { refresh().catch(e => setError(String(e))); }, []);

  const createKey = async (event: React.FormEvent) => {
    event.preventDefault();
    setError(null);
    try {
      const created = await api.createApiKey(keyName, keyScopes, keyExpiry ? new Date(keyExpiry).toISOString() : undefined);
      setSecret(created.key);
      setKeyName(""); setKeyScopes([]); setKeyExpiry("");
      await refresh();
    } catch (e) { setError(String(e)); }
  };

  const createHook = async (event: React.FormEvent) => {
    event.preventDefault();
    setError(null);
    try {
      const created = await api.createWebhook(hookUrl, hookEvents);
      setSecret(created.signing_secret);
      setHookUrl(""); setHookEvents([]);
      await refresh();
    } catch (e) { setError(String(e)); }
  };

  const toggleScope = (scope: PublicScope) => setKeyScopes(current =>
    current.includes(scope) ? current.filter(item => item !== scope) : [...current, scope]);
  const toggleEvent = (event: WebhookEventType) => setHookEvents(current =>
    current.includes(event) ? current.filter(item => item !== event) : [...current, event]);

  const showDeliveries = async (id: string) => {
    setSelectedHook(id); setSelectedDelivery(null); setAttempts([]);
    try { setDeliveries(await api.webhookDeliveries(id)); }
    catch (e) { setError(String(e)); }
  };

  const showAttempts = async (id: string) => {
    setSelectedDelivery(id);
    try { setAttempts(await api.webhookAttempts(id)); }
    catch (e) { setError(String(e)); }
  };

  return (
    <section className="mt-6 rounded-2xl border border-line bg-card p-5 shadow-card">
      <h2 className="text-base font-bold text-primary">{t("settings.integrationsHeading")}</h2>
      {error && <p role="alert" className="mt-3 text-sm text-danger-strong">{error}</p>}
      {secret && <div role="status" className="mt-3 rounded-lg border border-warning-line bg-warning-soft p-3 text-sm">
        <p>{t("settings.oneTimeSecret")}</p>
        <code className="mt-2 block break-all select-all">{secret}</code>
        <button type="button" className="mt-2 text-xs font-semibold text-primary underline" onClick={() => setSecret(null)}>{t("settings.dismiss")}</button>
      </div>}
      <div className="mt-5 grid gap-6 lg:grid-cols-2">
        <div>
          <h3 className="font-semibold text-primary">{t("settings.keysHeading")}</h3>
          <form onSubmit={createKey} className="mt-3 space-y-3">
            <label className="block text-xs font-medium text-primary">{t("settings.apiKeyName")}
              <input required maxLength={100} value={keyName} onChange={e => setKeyName(e.target.value)}
                className="mt-1 block w-full rounded-lg border border-line-strong px-3 py-2 text-sm" /></label>
            <fieldset><legend className="text-xs font-medium text-primary">{t("settings.apiKeyScopes")}</legend>
              <div className="mt-1 flex flex-wrap gap-x-4 gap-y-2">{scopes.map(scope =>
                <label key={scope} className="text-xs"><input type="checkbox" checked={keyScopes.includes(scope)}
                  onChange={() => toggleScope(scope)} className="mr-1" />{scope}</label>)}</div></fieldset>
            <label className="block text-xs font-medium text-primary">{t("settings.apiKeyExpiresAt")}
              <input type="datetime-local" value={keyExpiry} onChange={e => setKeyExpiry(e.target.value)}
                className="mt-1 block rounded-lg border border-line-strong px-3 py-2 text-sm" /></label>
            <button type="submit" disabled={keyScopes.length === 0} className="rounded-lg bg-action px-3 py-2 text-xs font-semibold text-action-text disabled:opacity-50">{t("settings.createKey")}</button>
          </form>
          <ul className="mt-4 divide-y divide-line">{keys.map(key => <li key={key.id} className="py-2 text-xs">
            <div className="font-semibold text-primary">{key.name}</div>
            <div className="break-all text-muted">{key.id} | {key.scopes.join(", ")}</div>
            <div className="text-muted">{key.revoked_at ? t("settings.apiKeyRevokedAt").replace("{date}", () => String(key.revoked_at)) : key.expires_at ? t("settings.apiKeyExpiry").replace("{date}", () => String(key.expires_at)) : t("settings.apiKeyNoExpiry")}</div>
            {!key.revoked_at && <button type="button" className="mt-1 text-danger-strong underline" onClick={async () => {
              try { await api.revokeApiKey(key.id); await refresh(); } catch (e) { setError(String(e)); }
            }}>{t("settings.revokeKey")}</button>}
          </li>)}</ul>
        </div>
        <div>
          <h3 className="font-semibold text-primary">{t("settings.webhooksHeading")}</h3>
          <form onSubmit={createHook} className="mt-3 space-y-3">
            <label className="block text-xs font-medium text-primary">{t("settings.webhookDestination")}
              <input required type="url" value={hookUrl} onChange={e => setHookUrl(e.target.value)}
                className="mt-1 block w-full rounded-lg border border-line-strong px-3 py-2 text-sm" /></label>
            <fieldset><legend className="text-xs font-medium text-primary">{t("settings.webhookEvents")}</legend>
              <div className="mt-1 flex flex-wrap gap-x-4 gap-y-2">{eventTypes.map(event =>
                <label key={event} className="text-xs"><input type="checkbox" checked={hookEvents.includes(event)}
                  onChange={() => toggleEvent(event)} className="mr-1" />{event}</label>)}</div></fieldset>
            <button type="submit" disabled={hookEvents.length === 0} className="rounded-lg bg-action px-3 py-2 text-xs font-semibold text-action-text disabled:opacity-50">{t("settings.createWebhook")}</button>
          </form>
          <ul className="mt-4 divide-y divide-line">{hooks.map(hook => <li key={hook.id} className="py-2 text-xs">
            <div className="break-all font-semibold text-primary">{hook.destination_url}</div>
            <div className="text-muted">{hook.events.join(", ")} | {hook.enabled ? t("settings.webhookEnabled") : t("settings.webhookDisabled")}</div>
            <button type="button" className="mt-1 mr-3 text-primary underline" onClick={() => showDeliveries(hook.id)}>{t("settings.deliveries")}</button>
            {hook.enabled && <button type="button" className="mt-1 text-danger-strong underline" onClick={async () => {
              try { await api.disableWebhook(hook.id); await refresh(); } catch (e) { setError(String(e)); }
            }}>{t("settings.disableWebhook")}</button>}
          </li>)}</ul>
        </div>
      </div>
      {selectedHook && <div className="mt-5 border-t border-line pt-4">
        <h3 className="text-sm font-semibold text-primary">{t("settings.deliveries")}</h3>
        <ul className="mt-2 divide-y divide-line">{deliveries.map(delivery => <li key={delivery.id} className="flex flex-wrap items-center gap-2 py-2 text-xs">
          <span className="font-mono">{delivery.event_id}</span><span>{delivery.event_type}</span><span>{delivery.status}</span>
          <span>{delivery.attempts} {t("settings.attemptsLowercase")}</span><button type="button" className="text-primary underline" onClick={() => showAttempts(delivery.id)}>{t("settings.attempts")}</button>
        </li>)}</ul>
      </div>}
      {selectedDelivery && <div className="mt-3 text-xs"><h4 className="font-semibold">{t("settings.attempts")}</h4>
        <ul>{attempts.map(item => <li key={item.number}>{item.number}: {item.outcome} {item.http_status ?? ""} | {item.attempted_at}</li>)}</ul>
      </div>}
    </section>
  );
}
