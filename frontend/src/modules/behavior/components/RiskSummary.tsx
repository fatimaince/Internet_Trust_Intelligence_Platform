import type { BehaviorReport, CoverageKey } from "../types/api";

const checkLabels: Record<CoverageKey, string> = {
  complete: "Collection completed", response: "HTTP response", timing: "Response time",
  protocol: "Connection protocol", redirects: "Redirect chain", content_type: "Content type check",
  hsts: "HSTS check", csp: "CSP check",
};

const storageLabels = {
  saved: "Saved to database",
  failed: "Persistence could not be verified",
  conflict: "Not saved due to an ID conflict",
  not_attempted: "Persistence not attempted",
};

const riskReasons: Record<string, string> = {
  HTTPS_REDIRECT_DOWNGRADE: "The redirect downgraded the connection from HTTPS to HTTP.",
  HTTPS_NOT_USED: "The final response was delivered without encryption.",
  HSTS_NOT_EFFECTIVE: "The browser is not instructed to use HTTPS on subsequent visits.",
  CSP_MISSING: "No CSP HTTP header was found in the HTML response.",
};

export function RiskSummary({ result }: { result: BehaviorReport }) {
  const contributions = Object.entries(result.risk_contributions ?? {});
  const findings = result.analysis.findings;
  const checks = result.confidence_checks;
  const keys = Object.keys(checkLabels) as CoverageKey[];
  return (
    <section className="behavior-panel behavior-summary" aria-label="ANALYSIS SUMMARY">
      <div>
        <div className="behavior-overline">HTTP RISK</div>
        {result.risk_score == null ? (
          <><strong>Not assessed</strong><p>There is not enough data to calculate a score.</p></>
        ) : (
          <>
            <strong className="behavior-score">{result.risk_score} <small>/ 100</small></strong>
            <p>A higher score indicates greater observed HTTP risk. This score is not a security percentage.</p>
            {contributions.length > 0 && (
              <ul className="behavior-contributions" aria-label="Risk score contributions">
                {contributions.map(([code, points]) => (
                  <li key={code}><b>+{points} points</b>
                    <span>{riskReasons[code] ?? findings.find(item => item.code === code)?.title ?? code}</span>
                  </li>
                ))}
              </ul>
            )}
          </>
        )}
      </div>
      <div>
        <div className="behavior-overline">MEASUREMENT CONFIDENCE</div>
        {result.confidence_score == null ? (
          <p>{result.snapshot && !checks ? "No confidence score is available for this record." : "There are not enough HTTP observations to calculate a score."}</p>
        ) : (
          <>
            <strong className="behavior-score">{result.confidence_score} <small>/ 100</small></strong>
            <p>This reflects data coverage. The absence of a checked header does not lower this score.</p>
            {checks && <details className="behavior-technical">
              <summary>{keys.filter(key => checks[key]).length} / {keys.length} checks completed</summary>
              {keys.map(key => <p key={key}>{checkLabels[key]} · {checks[key] ? "Complete" : "Missing"}</p>)}
            </details>}
          </>
        )}
      </div>
      <div>
        <div className="behavior-overline">DATABASE</div>
        <strong className={result.persistence_status === "saved" ? "saved" : ""}>
          {result.persistence_status ? storageLabels[result.persistence_status] : "Persistence status unknown"}
        </strong>
        {result.persistence_status === "failed" && <p>You can review the result on this screen. It may not appear in history.</p>}
        {result.persistence_status === "conflict" && <p>The existing record was preserved.</p>}
      </div>
    </section>
  );
}
