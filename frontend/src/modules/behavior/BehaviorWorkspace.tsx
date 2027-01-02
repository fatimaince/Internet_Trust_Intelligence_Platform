import { useState } from "react";
import { analyzeBehavior, getSavedBehavior } from "./services/api";
import type { BehaviorLookup, BehaviorReport } from "./types/api";
import { formatDate, safeAddress } from "./lib/format";
import { FindingsList } from "./components/FindingsList";
import { HttpMetrics } from "./components/HttpMetrics";
import { ResponseDetails } from "./components/ResponseDetails";
import { RiskSummary } from "./components/RiskSummary";
import "./styles/behavior.css";

const collectionLabels: Record<string, string> = {
  success: "Collection completed",
  partial: "Partial collection",
  failed: "No HTTP response received",
};

function collectionNote(result: BehaviorReport) {
  const status = result.normalized_data.status_code;
  if (result.collection_error === "tls_certificate_invalid")
    return "The TLS certificate could not be verified. Certificate validation was not bypassed, and the request was not downgraded to HTTP.";
  if (result.collection_error === "collection_timeout")
    return "HTTP collection timed out. No risk score was calculated for the incomplete observation.";
  if (result.collection_error === "body_limit")
    return "The response body exceeded the 1 MB limit. Headers are shown, but no risk score was calculated for the partial result.";
  if (status === 403 || status === 503)
    return `HTTP ${status} · ${status === 403 ? "Access denied" : "Service temporarily unavailable"}. The assessment covers only this error response.`;
  if (!result.snapshot && result.collection_error)
    return "Make sure the target is a publicly accessible web address. Incomplete measurements were excluded from the assessment.";
  return null;
}

export default function BehaviorWorkspace({ initialTarget = "", initialAssessmentId }: { initialTarget?: string; initialAssessmentId?: string }) {
  const [target, setTarget] = useState(initialTarget);
  const [result, setResult] = useState<BehaviorReport | null>(null);
  const [loading, setLoading] = useState<"analysis" | "saved" | null>(null);
  const busy = loading !== null;
  const note = result && collectionNote(result);
  const [lookup, setLookup] = useState<BehaviorLookup>(initialAssessmentId ? "assessment_id" : "analysis_id");
  const [recordId, setRecordId] = useState(initialAssessmentId || "");
  const [readError, setReadError] = useState("");
  const [error, setError] = useState("");
  const [retryable, setRetryable] = useState(false);

  const openSaved = async () => {
    if (busy || !recordId.trim()) return;
    setError("");
    setRetryable(false);
    setReadError("");
    setResult(null);
    setLoading("saved");
    try {
      setResult(await getSavedBehavior(lookup, recordId.trim()));
    } catch (reason) {
      const status = reason instanceof Error && "status" in reason ? Number(reason.status) : 0;
      setReadError(status === 404 ? "No Behavior record was found for this ID."
        : status === 422 ? "Enter a valid UUID."
        : status === 401 || status === 403 ? "Check your access permissions for this record."
        : "The record cannot be opened right now. Please try again.");
    } finally {
      setLoading(null);
    }
  };

  const submit = async () => {
    setReadError("");
    setRetryable(false);
    const value = target.trim();
    if (!value || busy) return;

    try {
      const url = new URL(value.includes("://") ? value : "https://" + value);
      if (!["http:", "https:"].includes(url.protocol) || url.username || url.password || url.port) {
        throw new Error();
      }
    } catch {
      setResult(null);
      setError("Enter a domain or an HTTP(S) URL on a standard port without embedded credentials.");
      return;
    }
    setLoading("analysis");
    setError("");
    setResult(null);
    try {
      setResult(await analyzeBehavior(value));
    } catch (reason) {
      const status = reason instanceof Error && "status" in reason ? Number(reason.status) : 0;
      if (status === 401 || status === 403) {
        setError("Check your access permissions for this action.");
      } else if (status === 400 || status === 422) {
        setError("Check the domain or web address and submit it again.");
      } else {
        setRetryable(true);
        setError("Results are unavailable right now. Please try again shortly.");
      }
    } finally {
      setLoading(null);
    }
  };

  return (
    <section className="behavior-workspace" aria-labelledby="behavior-heading">
      <div className="behavior-workspace-kicker"><span /> WEB SIGNALS / MODULE 03</div>
      <div className="behavior-workspace-heading">
        <div>
          <h1 id="behavior-heading">Behavior <span>Analysis</span></h1>
          <p>Inspect HTTP responses, redirects, and browser security headers through explainable technical findings.</p>
        </div>
        <div className="behavior-module-mark" aria-hidden="true">HTTP<span>03</span></div>
      </div>

      <form className="behavior-search" onSubmit={event => { event.preventDefault(); void submit(); }}>
        <label htmlFor="behavior-target">
          <small>URL OR DOMAIN TO ANALYZE</small>
          <input
            id="behavior-target"
            maxLength={2048}
            disabled={busy}
            value={target}
            onChange={event => { setTarget(event.target.value); setError(""); }}
            placeholder="https://example.com"
            aria-label="URL or domain to analyze"
            autoComplete="url"
            spellCheck={false}
          />
        </label>
        <button type="submit" disabled={busy || !target.trim()}>
          {loading === "analysis" ? <><span className="behavior-button-spinner" /> Analyzing</> : <>Analyze HTTP behavior <span>↗</span></>}
        </button>
      </form>
      <p className="behavior-search-hint">Only HTTP(S) targets publicly accessible on the internet are supported. Local network and private IP targets are rejected for security reasons.</p>

      <details className="behavior-technical behavior-history">
        <summary>Open a saved report</summary>
        <p className="behavior-search-hint">Enter the ID shown in the technical details. An assessment ID opens the latest record. No new analysis will be run.</p>
        <form className="behavior-search" onSubmit={event => { event.preventDefault(); void openSaved(); }}>
          <label>
            <select aria-label="ID type" disabled={busy} value={lookup}
              onChange={event => { setLookup(event.target.value as BehaviorLookup); setReadError(""); }}>
              <option value="analysis_id">Analysis ID</option>
              <option value="assessment_id">Assessment ID</option>
            </select>
            <input aria-label="Record ID" value={recordId} placeholder="UUID" autoComplete="off"
              disabled={busy} maxLength={36} spellCheck={false}
              onChange={event => { setRecordId(event.target.value); setReadError(""); }} />
          </label>
          <button type="submit" disabled={busy || !recordId.trim()}>
            {loading === "saved" ? "Opening record…" : "Open report"}
          </button>
        </form>
        {readError && <div className="behavior-inline-error" role="alert">{readError}</div>}
      </details>

      {loading === "analysis" && <div className="behavior-inline-state" role="status"><span className="behavior-loading-orbit" /> Secure HTTP collection and analysis in progress…</div>}
      {error && (
        <div className="behavior-inline-error" role="alert">
          <strong>Analysis could not be completed</strong>
          <span>{error}</span>
          {retryable && <button type="button" onClick={submit}>Tekrar dene</button>}
        </div>
      )}

      {!result && !busy && !error && !readError && (
        <div className="behavior-empty-state">
          <div className="behavior-empty-icon">↗</div>
          <div><strong>Start a web behavior analysis</strong><p>Enter a URL or domain to assess HTTP status, HTTPS, HSTS, CSP, response time, and the redirect chain.</p></div>
        </div>
      )}

      {result && (
        <div className="behavior-report" aria-live="polite">
          <div className="behavior-report-header">
            <div><div className="behavior-overline">{result.snapshot ? "SAVED BEHAVIOR REPORT" : "BEHAVIOR REPORT"}</div><h2>{safeAddress(result.target)}</h2><p>Observed: {formatDate(result.analysis.observed_at)} <span>·</span> Analyzed: {formatDate(result.analysis.analyzed_at)}</p></div>
            <span className={`behavior-collection-status ${result.collection_status}`}>{collectionLabels[result.collection_status]}</span>
          </div>

          <RiskSummary result={result} />
          {note && <div className="behavior-collection-note">{note}</div>}
          <HttpMetrics result={result} />
          <ResponseDetails result={result} />
          <FindingsList result={result} />
        </div>
      )}

      <div className="behavior-disclaimer">
        <strong>Scope</strong> HTTP risk covers this observation only. A low score does not guarantee that the site is safe.
      </div>
    </section>
  );
}
