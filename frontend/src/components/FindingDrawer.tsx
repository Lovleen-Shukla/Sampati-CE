"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { currentLocale, formatDateTime } from "@/i18n/locale";
import { CheckCircle2, RefreshCw, Sparkles, X } from "lucide-react";
import { t } from "@/i18n";
import { api } from "@/lib/api-client";
import type { ExplainFindingResponse, FindingDetail, RemediationStatus, User } from "@/lib/openapi.types";
import {
  REMEDIATION_STATUSES,
  decisionReviewDateBounds,
  validateDecisionReviewDate,
} from "@/lib/findings-filters";
import { useDialogFocus } from "@/lib/use-dialog-focus";
import { CopyChip } from "./CopyChip";
import { SeverityBadge } from "./SeverityBadge";
import { StatusBadge } from "./StatusBadge";

interface FindingDrawerProps {
  findingId: string;
  users: User[];
  canEdit: boolean;
  onClose: () => void;
  onUpdated: () => void;
}

export function FindingDrawer({
  findingId,
  users,
  canEdit,
  onClose,
  onUpdated,
}: FindingDrawerProps) {
  const [detail, setDetail] = useState<FindingDetail | null>(null);
  const [ownerId, setOwnerId] = useState<string>("");
  const [note, setNote] = useState<string>("");
  const [dueDate, setDueDate] = useState<string>("");
  const [decisionReviewDate, setDecisionReviewDate] = useState<string>("");
  const [remediationStatus, setRemediationStatus] = useState<RemediationStatus>("open");
  const [remediationReason, setRemediationReason] = useState<string>("");
  const [aiResult, setAiResult] = useState<ExplainFindingResponse | null>(null);
  const [busyAction, setBusyAction] = useState<"save" | "recheck" | "ai" | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    try {
      const data = await api.getFinding(findingId);
      setDetail(data);
      setOwnerId(data.owner_user_id || "");
      setNote(data.triage_note || "");
      setDueDate(data.due_date || "");
      setDecisionReviewDate(data.decision_review_date || "");
      setRemediationStatus(data.remediation_status || "open");
      setRemediationReason(data.remediation_reason || "");
    } catch (err) {
      setError(err instanceof Error ? err.message : t("findings.detailLoadFailed"));
    }
  };

  useEffect(() => {
    load();
    setAiResult(null);
    setNotice(null);
  }, [findingId]);

  const drawerRef = useDialogFocus(true, onClose);

  const requiresReviewDate =
    remediationStatus === "accepted_risk" || remediationStatus === "false_positive";
  const reviewBounds = decisionReviewDateBounds();

  const handleSaveTriage = async () => {
    setError(null);
    setNotice(null);
    if (requiresReviewDate && !remediationReason.trim()) {
      setError(t("findings.remediationReasonRequired"));
      return;
    }
    const reviewErr = validateDecisionReviewDate(remediationStatus, decisionReviewDate);
    if (reviewErr === "required") {
      setError(t("findings.decisionReviewDateRequired"));
      return;
    }
    if (reviewErr === "past") {
      setError(t("findings.decisionReviewDatePast"));
      return;
    }
    if (reviewErr === "too_far") {
      setError(t("findings.decisionReviewDateTooFar"));
      return;
    }
    setBusyAction("save");
    try {
      await api.updateFinding(findingId, {
        owner_user_id: ownerId || null,
        triage_note: note,
        due_date: dueDate || null,
        decision_review_date: requiresReviewDate ? decisionReviewDate.trim() || null : null,
        remediation_status: remediationStatus,
        remediation_reason: remediationReason.trim(),
      });
      await load();
      onUpdated();
      setNotice(t("findings.triageSaved"));
    } catch (err) {
      setError(err instanceof Error ? err.message : t("findings.triageSaveFailed"));
    } finally {
      setBusyAction(null);
    }
  };

  const handleRecheck = async () => {
    setBusyAction("recheck");
    setError(null);
    setNotice(null);
    try {
      const refreshed = await api.recheckFinding(findingId);
      setDetail(refreshed);
      onUpdated();
      setNotice(
        t("findings.recheckNotice").replace(/\{(time|status)\}/g, (_, name: string) => {
          const values: Record<string, string> = {
            time: String(new Date(refreshed.last_seen).toLocaleTimeString()),
            status: String(refreshed.status.toUpperCase()),
          };
          return values[name];
        })
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : t("findings.recheckFailed"));
    } finally {
      setBusyAction(null);
    }
  };

  const handleExplain = async () => {
    setBusyAction("ai");
    setError(null);
    try {
      const resp = await api.explainFinding(findingId);
      setAiResult(resp);
    } catch (err) {
      setError(err instanceof Error ? err.message : t("findings.explanationFailed"));
    } finally {
      setBusyAction(null);
    }
  };

  return (
    <div
      ref={drawerRef}
      tabIndex={-1}
      className="fixed inset-0 z-40 flex justify-end bg-navy-950/50 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-labelledby="finding-drawer-title"
    >
      <div className="flex h-full w-full max-w-2xl flex-col bg-card shadow-2xl">
        <div className="flex items-start justify-between gap-3 border-b border-line bg-surface-muted px-6 py-4">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <span className="rounded bg-surface-strong px-2 py-0.5 font-mono text-xs font-bold text-primary">
                {detail?.control_id}
              </span>
              {detail && <StatusBadge status={detail.status} />}
              {detail && <SeverityBadge severity={detail.severity} />}
            </div>
            <h2
              id="finding-drawer-title"
              className="mt-1.5 text-lg font-extrabold tracking-tight text-primary"
            >
              {detail?.control_title || t("findings.loadingDetails")}
            </h2>
            {detail && (
              <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-muted">
                <span>
                  {detail.framework} v{detail.framework_version}
                </span>
                <span>·</span>
                <CopyChip value={detail.resource_id} prefix="res:" />
              </div>
            )}
            {detail && (
              <div className="mt-2.5 flex flex-wrap gap-2">
                <Link
                  href={`/controls?framework=${encodeURIComponent(detail.framework)}&control_id=${encodeURIComponent(detail.control_id)}`}
                  className="inline-flex items-center rounded-lg border border-line-strong bg-card px-2.5 py-1 text-xs font-semibold text-primary transition hover:bg-surface-muted"
                >
                  {t("findings.viewControl")}
                </Link>
                <Link
                  href={`/evidence?tab=manual&framework=${encodeURIComponent(detail.framework)}&control_id=${encodeURIComponent(detail.control_id)}`}
                  className="inline-flex items-center rounded-lg border border-line-strong bg-card px-2.5 py-1 text-xs font-semibold text-primary transition hover:bg-surface-muted"
                >
                  {t("findings.uploadEvidence")}
                </Link>
                {detail.remediation_status && detail.remediation_status !== "open" && (
                  <span className="inline-flex items-center rounded-lg border border-line bg-surface-strong px-2.5 py-1 text-xs font-semibold text-primary">
                    {t(`findings.remediation.${detail.remediation_status}`)}
                    {detail.due_date
                      ? ` · ${t("findings.dueOn").replace("{date}", () => String(detail.due_date))}`
                      : ""}
                    {detail.decision_review_date
                      ? ` · ${t("findings.reviewBy").replace("{date}", () => String(detail.decision_review_date))}`
                      : ""}
                  </span>
                )}
              </div>
            )}
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label={t("findings.closeDetails")}
            className="rounded-xl p-1.5 text-muted transition hover:bg-surface-strong hover:text-primary"
          >
            <X className="h-5 w-5" aria-hidden="true" />
          </button>
        </div>

        <div className="flex-1 space-y-6 overflow-y-auto px-6 py-5">
          {notice && (
            <div
              role="status"
              className="flex items-center gap-2 rounded-xl border border-success-line bg-success-soft px-3.5 py-2.5 text-xs font-semibold text-success-strong"
            >
              <CheckCircle2 className="h-4 w-4 shrink-0 text-success-strong" aria-hidden="true" />
              <span>{notice}</span>
            </div>
          )}

          {error && (
            <div
              role="alert"
              className="rounded-xl border border-danger-line bg-danger-soft px-3.5 py-2.5 text-xs font-medium text-danger-strong"
            >
              {error}
            </div>
          )}

          {detail && (
            <>
              <section className="space-y-4 rounded-2xl border border-line bg-surface-muted p-4">
                <div>
                  <h3 className="text-[11px] font-bold uppercase tracking-wider text-muted">
                    {t("findings.evaluationReason")}
                  </h3>
                  <p className="mt-1 text-sm leading-relaxed text-primary">{detail.reason}</p>
                </div>
                <div className="border-t border-line pt-3">
                  <h3 className="text-[11px] font-bold uppercase tracking-wider text-muted">
                    {t("findings.remediationGuidance")}
                  </h3>
                  <p className="mt-1 text-sm leading-relaxed text-primary">{detail.remediation}</p>
                </div>
              </section>

              <section className="rounded-2xl border border-accent-line bg-accent-soft p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 text-xs font-bold text-accent-strong">
                    <Sparkles className="h-4 w-4" aria-hidden="true" />
                    <span>{t("findings.explainWithAi")}</span>
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {canEdit && (
                      <button
                        type="button"
                        disabled={busyAction !== null}
                        onClick={handleRecheck}
                        className="inline-flex items-center gap-1.5 rounded-xl border border-line bg-card px-3 py-1.5 text-xs font-semibold text-primary shadow-2xs transition hover:bg-surface-muted disabled:opacity-60"
                      >
                        <RefreshCw
                          className={`h-3.5 w-3.5 ${busyAction === "recheck" ? "animate-spin" : ""}`}
                          aria-hidden="true"
                        />
                        {t("findings.recheck")}
                      </button>
                    )}
                    <button
                      type="button"
                      disabled={busyAction !== null}
                      onClick={handleExplain}
                      className="rounded-xl bg-action px-3 py-1.5 text-xs font-semibold text-action-text shadow-2xs transition hover:bg-action-hover disabled:opacity-60"
                    >
                      {busyAction === "ai" ? t("findings.explaining") : t("findings.generateExplanation")}
                    </button>
                  </div>
                </div>
                <p className="mt-2 text-[11px] text-accent-strong">{t("findings.aiBanner")}</p>
                {aiResult && (
                  <div
                    aria-live="polite"
                    className="mt-3 rounded-xl border border-accent-line bg-card p-3.5 text-xs leading-relaxed text-primary whitespace-pre-wrap"
                  >
                    <div className="mb-1.5 flex flex-wrap items-center gap-2 text-[11px] font-semibold text-primary">
                      <span className="rounded bg-surface-muted px-1.5 py-0.5 font-mono">
                        {t("controls.modeLabel")} {aiResult.mode}
                      </span>
                      <span className="rounded bg-surface-muted px-1.5 py-0.5 font-mono">
                        {t("findings.providerLabel")} {aiResult.provider}
                      </span>
                      <span>{t("findings.piiRedactedLabel")} {JSON.stringify(aiResult.pii_redacted_counts)}</span>
                    </div>
                    {aiResult.explanation}
                  </div>
                )}
              </section>

              {canEdit && (
                <section className="rounded-2xl border border-line bg-card p-4">
                  <h3 className="text-[11px] font-bold uppercase tracking-wider text-muted">
                    {t("findings.assignmentHeading")}
                  </h3>
                  <div className="mt-3 space-y-3">
                    <div>
                      <label htmlFor="finding-owner" className="block text-xs font-semibold text-primary">
                        {t("commonControls.owner")}
                      </label>
                      <select
                        id="finding-owner"
                        value={ownerId}
                        onChange={(e) => setOwnerId(e.target.value)}
                        className="mt-1 w-full rounded-xl border border-line-strong bg-card px-3 py-2 text-sm"
                      >
                        <option value="">{t("commonControls.unassigned")}</option>
                        {users.map((u) => (
                          <option key={u.id} value={u.id}>
                            {u.full_name} ({u.email})
                          </option>
                        ))}
                      </select>
                    </div>
                    <div>
                      <label htmlFor="finding-note" className="block text-xs font-semibold text-primary">
                        {t("findings.triageNote")}
                      </label>
                      <textarea
                        id="finding-note"
                        rows={2}
                        value={note}
                        placeholder={t("findings.triageNotePlaceholder")}
                        onChange={(e) => setNote(e.target.value)}
                        className="mt-1 w-full rounded-xl border border-line-strong px-3 py-2 text-sm"
                      />
                    </div>
                    <div className="grid gap-3 sm:grid-cols-2">
                      <div>
                        <label htmlFor="finding-remediation-status" className="block text-xs font-semibold text-primary">
                          {t("findings.remediationStatus")}
                        </label>
                        <select
                          id="finding-remediation-status"
                          value={remediationStatus}
                          onChange={(e) =>
                            setRemediationStatus(e.target.value as RemediationStatus)
                          }
                          className="mt-1 w-full rounded-xl border border-line-strong bg-card px-3 py-2 text-sm"
                        >
                          {REMEDIATION_STATUSES.map((value) => (
                            <option key={value} value={value}>
                              {t(`findings.remediation.${value}`)}
                            </option>
                          ))}
                        </select>
                      </div>
                      <div>
                        <label htmlFor="finding-due-date" className="block text-xs font-semibold text-primary">
                          {t("findings.dueDate")}
                        </label>
                        <input
                          id="finding-due-date"
                          type="date"
                          value={dueDate}
                          onChange={(e) => setDueDate(e.target.value)}
                          aria-describedby="finding-due-date-hint"
                          className="mt-1 w-full rounded-xl border border-line-strong px-3 py-2 text-sm"
                        />
                        <p id="finding-due-date-hint" className="mt-1 text-[11px] text-muted">
                          {t("findings.dueDateHint")}
                        </p>
                      </div>
                    </div>
                    {requiresReviewDate && (
                      <div>
                        <label
                          htmlFor="finding-decision-review-date"
                          className="block text-xs font-semibold text-primary"
                        >
                          {t("findings.decisionReviewDate")}
                        </label>
                        <input
                          id="finding-decision-review-date"
                          type="date"
                          required
                          min={reviewBounds.min}
                          max={reviewBounds.max}
                          value={decisionReviewDate}
                          onChange={(e) => setDecisionReviewDate(e.target.value)}
                          aria-describedby="finding-decision-review-date-hint"
                          className="mt-1 w-full rounded-xl border border-line-strong bg-card px-3 py-2 text-sm text-primary"
                        />
                        <p
                          id="finding-decision-review-date-hint"
                          className="mt-1 text-[11px] text-muted"
                        >
                          {t("findings.decisionReviewDateHint")}
                        </p>
                      </div>
                    )}
                    <div>
                      <label htmlFor="finding-remediation-reason" className="block text-xs font-semibold text-primary">
                        {t("findings.remediationReason")}
                      </label>
                      <textarea
                        id="finding-remediation-reason"
                        rows={2}
                        value={remediationReason}
                        placeholder={t("findings.remediationReasonPlaceholder")}
                        onChange={(e) => setRemediationReason(e.target.value)}
                        className="mt-1 w-full rounded-xl border border-line-strong px-3 py-2 text-sm"
                      />
                    </div>
                    <button
                      type="button"
                      disabled={busyAction !== null}
                      onClick={handleSaveTriage}
                      className="rounded-xl bg-action px-4 py-2 text-xs font-semibold text-action-text transition hover:bg-action-hover disabled:opacity-60"
                    >
                      {busyAction === "save" ? t("findings.saving") : t("findings.saveTriage")}
                    </button>
                  </div>
                </section>
              )}

              <section>
                <h3 className="text-[11px] font-bold uppercase tracking-wider text-muted">
                  {t("findings.citations")}
                </h3>
                {detail.citations.length === 0 ? (
                  <p className="mt-1.5 text-xs text-muted">{t("findings.noCitations")}</p>
                ) : (
                  <ul className="mt-2 space-y-2">
                    {detail.citations.map((c, idx) => (
                      <li key={idx} className="rounded-xl border border-line bg-surface-muted p-3 text-xs">
                        <div className="font-bold text-primary">
                          {c.source} — {c.clause}
                        </div>
                        {c.excerpt && <p className="mt-1 leading-relaxed text-muted">{c.excerpt}</p>}
                      </li>
                    ))}
                  </ul>
                )}
              </section>

              <section>
                <h3 className="text-[11px] font-bold uppercase tracking-wider text-muted">
                  {t("findings.evidenceTrail")} ({detail.evidence.length})
                </h3>
                {detail.evidence.length === 0 ? (
                  <p className="mt-1.5 text-xs text-muted">
                    {t("findings.evidenceIdsLabel")} {detail.evidence_ids.length ? detail.evidence_ids.join(", ") : t("findings.noEvidenceIds")}
                  </p>
                ) : (
                  <div className="mt-2 space-y-2">
                    {detail.evidence.map((ev) => (
                      <details key={ev.id} className="rounded-xl border border-line bg-card">
                        <summary className="flex cursor-pointer flex-wrap items-center justify-between gap-2 px-3.5 py-2.5 text-xs font-semibold text-primary">
                          <span>
                            {ev.evidence_type} · {ev.resource_name} ({ev.collection_status})
                          </span>
                          <CopyChip value={ev.content_hash} display={ev.content_hash.slice(0, 12)} prefix="sha256:" />
                        </summary>
                        <div className="border-t border-line bg-surface-muted p-3">
                          <div className="text-[11px] font-semibold text-muted">{t("findings.normalizedPayload")}</div>
                          <pre className="mt-1 overflow-x-auto rounded-lg bg-navy-950 p-3 font-mono text-[11px] text-navy-100">
                            {JSON.stringify(ev.normalized, null, 2)}
                          </pre>
                        </div>
                      </details>
                    ))}
                  </div>
                )}
              </section>

              <section>
                <h3 className="text-[11px] font-bold uppercase tracking-wider text-muted">
                  {t("findings.history")}
                </h3>
                <ol className="mt-2 space-y-2.5 border-l-2 border-navy-100 pl-4">
                  {detail.history.map((h) => (
                    <li key={h.id} className="relative rounded-xl border border-line bg-card px-3.5 py-2.5 text-xs">
                      <span
                        className="absolute -left-[21px] top-3.5 h-2.5 w-2.5 rounded-full border-2 border-card bg-faint"
                        aria-hidden="true"
                      />
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-bold text-primary">
                          {h.previous_status
                            ? `${h.previous_status.toUpperCase()} → ${h.new_status.toUpperCase()}`
                            : t("findings.initialStatus").replace("{status}", () => String(h.new_status.toUpperCase()))}
                        </span>
                        <span className="tabular-nums text-[11px] text-muted">
                          {formatDateTime(currentLocale(), h.created_at)}
                        </span>
                      </div>
                      <p className="mt-1 leading-relaxed text-muted">{h.reason}</p>
                      {h.remediation_status && (
                        <p className="mt-1 font-semibold text-primary">
                          {t("findings.historyDecision")}:{" "}
                          {t(`findings.remediation.${h.remediation_status}`)}
                          {h.due_date
                            ? ` · ${t("findings.dueOn").replace("{date}", () => String(h.due_date))}`
                            : ""}
                          {h.decision_review_date
                            ? ` · ${t("findings.reviewBy").replace("{date}", () => String(h.decision_review_date))}`
                            : ""}
                          {h.actor_id ? ` · ${h.actor_id}` : ""}
                        </p>
                      )}
                      {h.note && (
                        <p className="mt-1 leading-relaxed text-muted">
                          <span className="font-semibold text-primary">
                            {t("findings.historyNote")}:{" "}
                          </span>
                          {h.note}
                        </p>
                      )}
                    </li>
                  ))}
                </ol>
              </section>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
