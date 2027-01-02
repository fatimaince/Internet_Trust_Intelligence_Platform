import { findingText } from "./findingText";
import { useState } from "react";
import type { EvidenceItem, Severity } from "../../../types/integration";
import type { ReputationBaselineComparison, ReputationResponse } from "../types/api";

const severity: Record<Severity, string> = {
  info: "Info", low: "Low", medium: "Medium", high: "High", critical: "Critical",
};
const labels = { success: "Collection completed", partial: "Partial collection", failed: "Collection failed" };
const sources = new Map([
  ["virustotal", "VirusTotal"], ["urlhaus", "URLhaus"], ["abuseipdb", "AbuseIPDB"],
  ["openphish", "OpenPhish"], ["alienvault_otx", "AlienVault OTX"],
  ["reputation_history", "Historical comparison"], ["reputation_collection", "Data collection"],
]);
const verdicts = new Map([["malicious", "Malicious"], ["suspicious", "Suspicious"], ["harmless", "Harmless"], ["unknown", "Unknown"]]);
const categories = new Map([["phishing", "Phishing"], ["malware", "Malware"], ["blacklist", "Blacklist"]]);
const number = new Intl.NumberFormat("en-US", { maximumFractionDigits: 2 });
function date(value: string) {
  const when = new Date(value);
  return Number.isFinite(when.getTime()) ? when.toLocaleString("en-US", { timeZone: "UTC" }) + " UTC" : "—";
}
function display(value: string) {
  return value.replace(/(https?:\/\/)[^/\s]*@/gi, "$1").replace(/[?#][^\s]*/g, "…");
}

function Evidence({ item }: { item: EvidenceItem }) {
  const raw = item.raw;
  const verdict = typeof raw?.verdict === "string" && verdicts.get(raw.verdict);
  const category = typeof raw?.indicator_category === "string" && categories.get(raw.indicator_category);
  const omitted = raw?.omitted_count;
  return (
    <li>
      <div className="rep-row">
        <strong>{sources.get(item.source) ?? "Other source"}</strong>
        <time>{date(item.observed_at)}</time>
      </div>
      {verdict ? <p>Source verdict · {verdict}</p>
        : category && typeof raw?.value === "string" ? <p>{category} · {display(raw.value)}</p>
        : typeof omitted === "number" ? <p>{omitted} additional evidence was not included in the summary.</p>
        : item.source === "reputation_collection" && raw?.collection_status === "partial" ? <p>Partial data collection</p>
        : <p>{display(item.description)}</p>}
    </li>
  );
}

function Score({ value, risk = false }: { value: number | null; risk?: boolean }) {
  return (
    <div className="rep-metric">
      <span className="rep-caption">{risk ? "RISK SCORE" : "ANALYSIS CONFIDENCE"}</span>
      <strong>{value === null ? "Not calculated" : <>{number.format(value)} <small>/ 100</small></>}</strong>
      <div className="rep-track" aria-hidden="true">{value !== null && <i style={{ width: value + "%", background: risk ? "var(--warning)" : "var(--cyan)" }} />}</div>
      <p>{risk ? "A higher score indicates greater risk." : "Indicates data quality. It does not measure whether the address is safe."}</p>
    </div>
  );
}

export function Report({
  data,
  baseline,
  baselineLoading = false,
  baselineError = "",
}: {
  data: ReputationResponse;
  baseline: ReputationBaselineComparison | null;
  baselineLoading?: boolean;
  baselineError?: string;
}) {
  const [source, setSource] = useState("");
  const [level, setLevel] = useState("");
  const { module_result: result, collection_status: status } = data;
  const items = result.findings.flatMap(f => f.evidence);
  const names = Array.from(new Set(items.map(e => e.source))).filter(s => sources.has(s)).sort();
  const shown = result.findings.filter(f => (!level || f.severity === level) &&
    (!source || f.evidence.some(e => e.source === source)));
  return (
    <section className="rep-report" aria-label="Reputation report">
      <header className="rep-row">
        <div>
          <div className="rep-caption">REPUTATION REPORT</div>
          <h2>{display(result.entity)}</h2>
          <time>{date(data.collected_at)}</time>
        </div>
        <span className={"rep-badge rep-" + status} role="status">{labels[status]}</span>
      </header>
      {status === "partial" && <p className="rep-note">Some sources did not return a response. Scores are based on the data that was retrieved.</p>}
      {status === "failed" && <p className="rep-note rep-error">No usable data was retrieved. Risk is unknown. Try again later.</p>}
      {data.persistence_status === "saved" && <p className="rep-note">This result was saved to analysis history.</p>}
      {data.persistence_status === "failed" && <p className="rep-note rep-error">The analysis result was generated but could not be saved to persistent history.</p>}
      <div className="rep-metrics">
        <Score value={result.risk_score} risk />
        <Score value={result.confidence_score} />
        <div className="rep-metric">
          <div className="rep-caption">FINDINGS / EVIDENCE</div>
          <strong>{result.findings.length} <small>findings</small> · {items.length} <small>records</small></strong>
          <p>Only evidence records included in the report are counted.</p>
        </div>
      </div>
      <section className="rep-history-comparison" aria-label="Historical comparison">
        <div className="rep-caption">COMPARISON WITH PREVIOUS ANALYSIS</div>
        {baselineLoading && <p role="status">Loading previous analysis…</p>}
        {!baselineLoading && baselineError && <p className="rep-history-muted">{baselineError}</p>}
        {!baselineLoading && !baselineError && data.persistence_status !== "saved" && (
          <p className="rep-history-muted">This result cannot be compared because it was not saved to history.</p>
        )}
        {!baselineLoading && !baselineError && data.persistence_status === "saved" && baseline?.status === "no_baseline" && (
          <p className="rep-history-muted">There is no comparable previous record for this target. This analysis may serve as the baseline.</p>
        )}
        {!baselineLoading && !baselineError && baseline?.status === "comparable" && (
          <div className="rep-history-values">
            <div>
              <span>Previous risk</span>
              <strong>{baseline.previous_risk_score === null ? "—" : number.format(baseline.previous_risk_score) + " / 100"}</strong>
              {baseline.previous_analyzed_at && <time>{date(baseline.previous_analyzed_at)}</time>}
            </div>
            <div>
              <span>Risk change</span>
              <strong className={
                baseline.risk_score_delta !== null && baseline.risk_score_delta > 0
                  ? "rep-history-up"
                  : baseline.risk_score_delta !== null && baseline.risk_score_delta < 0
                    ? "rep-history-down"
                    : ""
              }>
                {baseline.risk_score_delta === null ? "—" :
                  (baseline.risk_score_delta > 0 ? "+" : "") + number.format(baseline.risk_score_delta) + " points"}
              </strong>
              <small>
                {baseline.risk_score_delta !== null && baseline.risk_score_delta > 0
                  ? "Risk increased"
                  : baseline.risk_score_delta !== null && baseline.risk_score_delta < 0
                    ? "Risk decreased"
                    : "No change"}
              </small>
            </div>
            {baseline.confidence_score_delta !== null && (
              <div>
                <span>Confidence change</span>
                <strong>{(baseline.confidence_score_delta > 0 ? "+" : "") + number.format(baseline.confidence_score_delta) + " points"}</strong>
              </div>
            )}
          </div>
        )}
        {!baselineLoading && baseline?.status === "version_mismatch" && (
          <p className="rep-history-muted">A previous record exists, but the analysis rules or scoring engine version has changed. Different versions were not compared.</p>
        )}
        {!baselineLoading && baseline?.status === "insufficient_data" && (
          <p className="rep-history-muted">A previous record exists, but score change was not calculated because both analyses were not completed successfully with sufficient data.</p>
        )}
      </section>
      <div className="rep-row rep-filters">
        <h3>Findings and evidence ({shown.length})</h3>
        {result.findings.length > 0 && <div>
          <select aria-label="Finding severity" value={level} onChange={e => setLevel(e.target.value)}>
            <option value="">All severities</option>
            {Object.entries(severity).map(([key, label]) => <option key={key} value={key}>{label}</option>)}
          </select>
          <select aria-label="Evidence source" value={source} onChange={e => setSource(e.target.value)}>
            <option value="">All sources</option>
            {names.map(n => <option key={n} value={n}>{sources.get(n)}</option>)}
          </select>
        </div>}
      </div>
      {!shown.length && <p>{result.findings.length ? "No findings match these filters." : "No findings were reported in this analysis."}</p>}
      {shown.map((f, index) => {
        const copy = findingText.get(f.code);
        const contribution = f.evidence[0]?.raw?.risk_contribution;
        const scored = contribution && typeof contribution === "object" &&
          "included" in contribution && typeof contribution.included === "boolean"
          ? contribution.included : null;
        const evidence = f.evidence.filter(e => !source || e.source === source);
        return (
          <details className="rep-finding" key={f.code + index + source + level}>
            <summary>
              <span className={"rep-badge rep-" + f.severity}>{severity[f.severity]}</span>
              <strong>{f.is_anomaly && "Anomali · "}{copy?.[0] ?? display(f.title)}</strong>
              <span>{evidence.length} evidence</span>
            </summary>
            <p>{copy?.[1] ?? display(f.rationale)}</p>
            {scored !== null && <p>{scored ? "Included in the risk calculation." : "Not added separately to the risk calculation."}</p>}
            {copy && <details className="rep-tech"><summary>Technical rationale</summary><p>{display(f.rationale)}</p></details>}
            <ul>{evidence.map((item, i) => <Evidence key={i} item={item} />)}</ul>
          </details>
        );
      })}
      <p className="rep-hint">Low risk or the absence of findings does not guarantee safety. The source list is based only on the evidence shown.</p>
    </section>
  );
}
