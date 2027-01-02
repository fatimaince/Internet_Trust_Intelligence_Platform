import { useCallback, useEffect, useRef, useState } from "react";
import type { AssessmentDetail, AssessmentModuleRun, AssessmentSummary } from "../../types/integration";
import { prepareTarget } from "../reputation/services/api";
import SharedEvidence from "../evidence";
import TrustExplanation, { isProvisional } from "../trust";
import { createAssessment, getAssessmentDetail, listAssessmentHistory } from "./services/api";
import "./assessment.css";

const labels: Record<string, string> = {
  domain: "Domain", infrastructure: "Infrastructure", behavior: "Behavior", reputation: "Reputation",
};
const statusLabels: Record<string, string> = {
  pending: "Queued", running: "Running", completed: "Completed", partial: "Partial result",
  failed: "Failed", timed_out: "Timed out", skipped: "Skipped",
  not_calculated: "Not calculated", not_assessable: "Not assessable", calculated: "Calculated",
  success: "Successful", unknown: "Unknown", sufficient: "Sufficient",
  insufficient: "Insufficient", saved: "Saved", not_attempted: "Not attempted",
  conflict: "Conflict", storage_failed: "Shared persistence failed",
};
const score = (value: number | null | undefined) =>
  value == null ? "Not calculated" : `${new Intl.NumberFormat("en-US", { maximumFractionDigits: 2 }).format(value)} / 100`;
const date = (value?: string | null) => {
  if (!value) return "—";
  const parsed = new Date(value);
  return Number.isFinite(parsed.getTime()) ? parsed.toLocaleString("en-US") : "—";
};

function ModuleRun({ item }: { item: AssessmentModuleRun }) {
  return (
    <article className="shared-module">
      <header>
        <div><span className="shared-eyebrow">MODULE</span><h3>{labels[item.module] ?? item.module}</h3></div>
        <span className={`shared-status status-${item.execution_status}`}>
          {statusLabels[item.execution_status] ?? item.execution_status}
        </span>
      </header>
      <dl>
        <div><dt>Toplama</dt><dd>{statusLabels[item.collection_status ?? ""] ?? "—"}</dd></div>
        <div><dt>Data quality</dt><dd>{statusLabels[item.data_quality] ?? item.data_quality}</dd></div>
        <div><dt>Risk</dt><dd>{score(item.risk_score)}</dd></div>
        <div><dt>Confidence</dt><dd>{score(item.confidence_score)}</dd></div>
        <div><dt>Persistence</dt><dd>{statusLabels[item.persistence_status] ?? item.persistence_status}</dd></div>
        <div><dt>Analysis ID</dt><dd className="shared-id">{item.analysis_id ?? "—"}</dd></div>
      </dl>
      {item.error_code && <p className="shared-module-error">Status code: {item.error_code}</p>}
    </article>
  );
}

function HistoryItem({
  item, active, onSelect,
}: { item: AssessmentSummary; active: boolean; onSelect: () => void }) {
  return (
    <button type="button" className={"shared-history-item" + (active ? " is-active" : "")} onClick={onSelect}>
      <span className="shared-history-target">{item.display_target}</span>
      <span className="shared-history-meta">
        <span>{date(item.started_at)}</span>
        <span>{statusLabels[item.status] ?? item.status}</span>
      </span>
      <span className="shared-history-score">
        {"Trust"}: {item.trust.status === "calculated" ? score(item.trust.trust_score) : statusLabels[item.trust.status]}
      </span>
    </button>
  );
}

export default function AssessmentWorkspace({
  initialTarget = "", onExit,
}: { initialTarget?: string; onExit: () => void }) {
  const [target, setTarget] = useState(() => prepareTarget(initialTarget) ?? "");
  const [detail, setDetail] = useState<AssessmentDetail | null>(null);
  const [history, setHistory] = useState<AssessmentSummary[]>([]);
  const [historyLoading, setHistoryLoading] = useState(true);
  const [historyError, setHistoryError] = useState("");
  const [busy, setBusy] = useState(false);
  const [detailLoading, setDetailLoading] = useState(false);
  const [error, setError] = useState("");
  const [idempotencyKey, setIdempotencyKey] = useState<string | null>(null);
  const active = useRef<AbortController | null>(null);

  const refreshHistory = useCallback(async () => {
    setHistoryLoading(true);
    try {
      const items = await listAssessmentHistory(20);
      setHistory(items);
      setHistoryError("");
    } catch {
      setHistoryError("Assessment history could not be loaded.");
    } finally {
      setHistoryLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshHistory();
    return () => active.current?.abort();
  }, [refreshHistory]);

  async function submit() {
    if (active.current) return;
    const normalized = prepareTarget(target);
    if (!normalized) {
      setError("Enter a public domain or HTTP(S) URL. Private parameters are not accepted.");
      setDetail(null);
      return;
    }
    const controller = new AbortController();
    active.current = controller;
    setBusy(true);
    setError("");
    setDetail(null);
    const key = idempotencyKey ?? crypto.randomUUID();
    setIdempotencyKey(key);
    setTarget(normalized);
    try {
      const result = await createAssessment(normalized, key, controller.signal);
      if (controller.signal.aborted) return;
      setDetail(result);
      setIdempotencyKey(null);
      await refreshHistory();
    } catch (cause) {
      if (controller.signal.aborted) return;
      const status = cause instanceof Error && "status" in cause ? Number(cause.status) : 0;
      if (status === 409) setError("An assessment for this target is already running, or the idempotency key was used with a different target.");
      else if (status === 429) setError("Analysis capacity is full. Please try again shortly.");
      else if (status === 401 || status === 403) setError("API access is not authorized for this assessment.");
      else if (status === 503) setError("The assessment could not be saved, or the service is currently unavailable.");
      else setError("The assessment could not be started. Check your connection.");
    } finally {
      active.current = null;
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  async function openHistory(item: AssessmentSummary) {
    setDetailLoading(true);
    setError("");
    try {
      setDetail(await getAssessmentDetail(item.assessment_id));
    } catch {
      setError("The selected assessment details could not be loaded.");
    } finally {
      setDetailLoading(false);
    }
  }

  const trust = detail?.trust;
  return (
    <section className="shared-assessment" aria-labelledby="shared-assessment-title">
      <header className="shared-assessment-header">
        <button type="button" className="shared-back" onClick={onExit}>← Dashboard</button>
        <div>
          <span className="shared-eyebrow">INTERNET TRUST INTELLIGENCE / UNIFIED ENGINE</span>
          <h1 id="shared-assessment-title">Unified Trust Assessment</h1>
          <p>Run the Domain, Infrastructure, Behavior, and Reputation modules in a single assessment.</p>
        </div>
      </header>

      <form className="shared-assessment-form" onSubmit={event => { event.preventDefault(); void submit(); }}>
        <label htmlFor="shared-assessment-target">Domain or HTTP(S) URL</label>
        <div className="shared-assessment-input-row">
          <input id="shared-assessment-target" value={target} maxLength={2048}
            placeholder="example.com or https://example.com" disabled={busy}
            autoComplete="off" spellCheck={false}
            onChange={event => { setTarget(event.target.value); setIdempotencyKey(null); setError(""); }} />
          <button type="submit" disabled={busy || !target.trim()}>
            {busy ? "Running all four modules…" : "Run all four modules"}
          </button>
        </div>
        <p>During analysis, each module collects data about your target from its own sources. Raw URL details are not saved to history. Unified assessments do not accept standalone IP targets. IP and ASN records are available in the IP / ASN Network section of the Infrastructure results for a domain assessment.</p>
      </form>

      {error && <p className="shared-error" role="alert">{error}</p>}
      {busy && <p className="shared-progress" role="status">Modules are running in parallel. The unified risk and trust summary will appear when the results are ready.</p>}
      {detailLoading && <p className="shared-progress" role="status">Loading assessment details…</p>}

      {detail && (
        <section className="shared-result" aria-label="Unified assessment result">
          <header className="shared-result-header">
            <div>
              <span className="shared-eyebrow">ASSESSED TARGET</span>
              <h2>{detail.display_target}</h2>
              <p>{date(detail.started_at)} · {statusLabels[detail.status] ?? detail.status}</p>
            </div>
            <span className={`shared-status status-${detail.status}`}>{statusLabels[detail.status] ?? detail.status}</span>
          </header>
          {detail.error_code === "storage_failed" && (
            <p className="shared-error" role="alert">
              Module analyses are complete and the results are shown below. However, the unified assessment could not be confirmed as saved to history, so it may not appear there. Record the result before leaving this screen.
            </p>
          )}
          <div className="shared-trust-grid" style={{ gridTemplateColumns: trust && isProvisional(trust) ? "repeat(3, minmax(0, 1fr))" : undefined }}>
            <div><span>{"Trust score"}</span><strong>{score(trust?.trust_score)}</strong></div>
            <div><span>Risk score</span><strong>{score(trust?.risk_score)}</strong></div>
            <div><span>Confidence</span><strong>{score(trust?.confidence_score)}</strong></div>
            {(!trust || !isProvisional(trust)) && <div><span>Trust modeli</span><strong>{trust?.score_model_version ?? statusLabels[trust?.status ?? "not_calculated"]}</strong></div>}
          </div>
          <TrustExplanation detail={detail} />
          <div className="shared-module-grid">
            {detail.modules.map(item => <ModuleRun key={item.module_run_id} item={item} />)}
          </div>
          <SharedEvidence detail={detail} />
        </section>
      )}

      <section className="shared-history" aria-labelledby="shared-history-title">
        <header>
          <div><span className="shared-eyebrow">SAVED ASSESSMENTS</span><h2 id="shared-history-title">Assessment history</h2></div>
          <button type="button" onClick={() => void refreshHistory()} disabled={historyLoading}>Refresh</button>
        </header>
        {historyLoading && <p>Loading history…</p>}
        {historyError && <p className="shared-error" role="alert">{historyError}</p>}
        {!historyLoading && !historyError && history.length === 0 && <p>No unified assessments have been saved yet.</p>}
        <div className="shared-history-list">
          {history.map(item => (
            <HistoryItem key={item.assessment_id} item={item}
              active={detail?.assessment_id === item.assessment_id}
              onSelect={() => void openHistory(item)} />
          ))}
        </div>
      </section>
    </section>
  );
}
