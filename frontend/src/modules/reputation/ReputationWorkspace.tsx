import { useEffect, useRef, useState } from "react";
import { analyzeReputation, getReputationHistory, prepareTarget } from "./services/api";
import type { ReputationBaselineComparison, ReputationResponse } from "./types/api";
import { Coverage } from "./components/Coverage";
import { Report } from "./components/Report";
import "./styles/reputation.css";

export default function ReputationWorkspace({ initialTarget = "" }: { initialTarget?: string }) {
  const [target, setTarget] = useState(() => prepareTarget(initialTarget) ?? "");
  const [result, setResult] = useState<ReputationResponse | null>(null);
  const [baseline, setBaseline] = useState<ReputationBaselineComparison | null>(null);
  const [baselineLoading, setBaselineLoading] = useState(false);
  const [baselineError, setBaselineError] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const active = useRef<AbortController | null>(null);
  useEffect(() => () => active.current?.abort(), []);

  async function submit() {
    if (active.current) return;
    const value = prepareTarget(target);
    setResult(null);
    setBaseline(null);
    setBaselineError("");
    setBaselineLoading(false);
    if (!value) {
      setError("Check the domain, IP address, or HTTP(S) URL. Remove credentials and private parameters.");
      return;
    }
    const controller = new AbortController();
    active.current = controller;
    setBusy(true);
    setError("");
    setTarget(value);
    try {
      const report = await analyzeReputation(value, controller.signal);
      if (controller.signal.aborted) return;
      setResult(report);
      if (report.persistence_status === "saved") {
        setBaselineLoading(true);
        try {
          const history = await getReputationHistory(value, 1, controller.signal);
          if (!controller.signal.aborted) {
            setBaseline(history[0]?.baseline_comparison ?? { status: "no_baseline" });
          }
        } catch {
          if (!controller.signal.aborted) setBaselineError("Historical comparison could not be loaded right now.");
        } finally {
          if (!controller.signal.aborted) setBaselineLoading(false);
        }
      }
    } catch (cause) {
      if (controller.signal.aborted) return;
      const status = cause instanceof Error && "status" in cause ? Number(cause.status) : 0;
      if (status === 400 || status === 422) setError("Check the target. Only publicly accessible addresses and URLs without sensitive information are accepted.");
      else if (status === 401 || status === 403) setError("Check your access permissions for this analysis.");
      else if (status === 503) setError("The analysis service is not ready yet. Contact the system administrator.");
      else setError("No result was returned. Check your connection and try again.");
    } finally {
      active.current = null;
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return (
    <section className="rep-workspace" aria-labelledby="rep-title">
      <div className="rep-kicker"><i /> THREAT INTELLIGENCE / MODULE 04</div>
      <header className="rep-heading">
        <div>
          <h1 id="rep-title">Reputation <span>Analysis</span></h1>
          <p>Inspect blacklist, phishing, and malware records for an address, together with their sources.</p>
        </div>
        <span className="rep-mark" aria-hidden="true">REP <b>04</b></span>
      </header>
      <form className="rep-search" onSubmit={e => { e.preventDefault(); void submit(); }}>
        <label>
          <span className="rep-caption">DOMAIN, URL, OR IP ADDRESS</span>
          <input aria-label="Domain, URL, or IP to analyze" aria-describedby="rep-hint"
            placeholder="example.com, https://example.com veya 8.8.8.8"
            value={target} disabled={busy} maxLength={2048} autoComplete="off" spellCheck={false}
            autoCapitalize="none" onChange={e => { setTarget(e.target.value); setError(""); setResult(null); }} />
        </label>
        <button disabled={busy || !target.trim()}>
          {busy ? "Analyzing…" : "Analyze reputation"} <span aria-hidden="true">↗</span>
        </button>
      </form>
      <p className="rep-hint" id="rep-hint">Your address may be shared with external threat intelligence sources. Do not enter passwords, session details, or private URLs.</p>
      {error && <p className="rep-note rep-error" role="alert">{error}</p>}
      {busy && <div className="rep-note" role="status"><i className="rep-spinner" /> Collecting data from available sources…</div>}
      {result && <Report
        data={result}
        baseline={baseline}
        baselineLoading={baselineLoading}
        baselineError={baselineError}
      />}
      {!result && !busy && !error && <Coverage />}
    </section>
  );
}
