import type { BehaviorReport } from "../types/api";
import { formatDate } from "../lib/format";

const severityLabels: Record<string, string> = {
  info: "Info",
  low: "Low",
  medium: "Medium",
  high: "High",
  critical: "Critical",
};

const categoryLabels = {
  characteristic: "Observation", anomaly: "Anomaly", indicator: "Indicator", data_quality: "Data quality",
};

const findingTitles: Record<string, string> = {
  HTTPS_ENABLED: "HTTPS is enabled",
  HTTPS_NOT_USED: "HTTPS is not used",
  HTTPS_REDIRECT_DOWNGRADE: "HTTPS redirect downgraded to HTTP",
  HSTS_NOT_EFFECTIVE: "HSTS is not enabled",
  CSP_MISSING: "CSP header is missing",
};
const findingRationales: Record<string, string> = {
  HTTPS_ENABLED: "The response was received over HTTPS.",
  HTTPS_NOT_USED: "The final response was delivered without encryption.",
  HTTPS_REDIRECT_DOWNGRADE: "The redirect downgraded the connection from HTTPS to HTTP.",
  HSTS_NOT_EFFECTIVE: "The response did not provide an effective HSTS policy.",
  CSP_MISSING: "No CSP HTTP header was found in the response.",
};

export function FindingsList({ result }: { result: BehaviorReport }) {
  const observed = result.normalized_data.status_code != null || result.normalized_data.redirect_count > 0;
  const points = result.risk_contributions ?? {};
  const references = new Map(result.references?.map(ref => [ref.code, ref]));
  const findings = [...result.analysis.findings].sort(
    (a, b) => (points[b.code] ?? 0) - (points[a.code] ?? 0),
  );
  return (
    <section className="behavior-panel behavior-findings-panel">
      <div className="behavior-findings-heading"><div><div className="behavior-overline">RULE RESULTS</div><h3>Analysis findings</h3></div><span>{findings.length} findings</span></div>
      {findings.length ? (
        <div className="behavior-findings-list">
          {findings.map((finding, index) => {
            const ref = references.get(finding.code);
            return (
              <article className="behavior-finding" key={`${finding.code}-${index}`}>
                <div className="behavior-finding-meta">
                  <span className={`behavior-severity ${finding.severity}`}>{severityLabels[finding.severity] ?? finding.severity}</span>
                  <span>{finding.is_anomaly ? "Anomaly" : categoryLabels[finding.category]}</span><code>{finding.code}</code>
                </div>
                <h4>{findingTitles[finding.code] ?? finding.title}</h4>{"rationale" in finding && <p>{findingRationales[finding.code] ?? finding.rationale}</p>}
                {ref?.evidence_id ? <details>
                  <summary>Saved HTTP evidence</summary>
                  <p>{ref.description} · {formatDate(result.analysis.observed_at)}</p>
                  <p className="behavior-id">Evidence ID · {ref.evidence_id}</p>
                </details> : null}
                {"basis" in finding && finding.basis.length > 0 && <details>
                  <summary>Evidence summary</summary>
                  <p>{observed ? "HTTP observation" : "Collection record"} · {formatDate(result.analysis.observed_at)}</p>
                  <ul>{finding.basis.map(({ feature, value }, i) => (
                    <li key={i}>{String(feature)} · {typeof value === "boolean" ? (value ? "Yes" : "No")
                      : typeof value === "number" ? value : value == null ? "No data" : "Details hidden"}</li>
                  ))}</ul>
                </details>}
              </article>
            );
          })}
        </div>
      ) : <p className="behavior-muted">No rule findings were generated for this observation.</p>}
    </section>
  );
}
