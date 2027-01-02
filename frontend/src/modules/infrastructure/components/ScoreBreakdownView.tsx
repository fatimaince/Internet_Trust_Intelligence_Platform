import { componentLabel, formatScore } from "../lib/format.ts";
import { plainRuleLabel } from "../lib/explanations.ts";
import type { ScoreBreakdown } from "../types/api.ts";
import { SeverityBadge } from "./Badges.tsx";

export function ScoreBreakdownView({ breakdown }: { breakdown: ScoreBreakdown }) {
  const { risk, confidence } = breakdown;
  return (
    <details className="breakdown friendly-breakdown">
      <summary>How were the scores calculated? (technical details)</summary>

      <h4>Indicators contributing to the risk score</h4>
      {risk.contributions.length === 0 ? (
        <p className="muted">No findings contributed to the risk score. Missing data and normal infrastructure characteristics do not increase the risk score.</p>
      ) : (
        <div className="table-wrap">
          <table>
            <thead><tr><th>Finding</th><th>Severity</th><th>Raw score</th><th>Impact on total score</th><th>Explanation</th></tr></thead>
            <tbody>
              {risk.contributions.map((item) => (
                <tr key={item.code}>
                  <td>{plainRuleLabel(item.code)}</td>
                  <td><SeverityBadge severity={item.severity} /></td>
                  <td>{formatScore(item.points)}</td>
                  <td>{item.counted ? formatScore(item.marginal) : "Not counted again because the evidence was duplicated"}</td>
                  <td>{item.note || "Included according to the scoring rule."}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {risk.notes.map((note) => <p key={note} className="muted">{note}</p>)}

      <h4>Confidence score components</h4>
      <p className="muted">These components affect the coverage and consistency of the data used in the analysis, not the risk score.</p>
      <div className="table-wrap">
        <table>
          <thead><tr><th>Checked item</th><th>Assessment</th><th>Weight</th><th>Score</th><th>Explanation</th></tr></thead>
          <tbody>
            {confidence.components.map((item) => (
              <tr key={item.name}>
                <td>{componentLabel(item.name)}</td>
                <td>{item.value === null ? "Not applicable" : formatScore(item.value)}</td>
                <td>{formatScore(item.effective_weight)}</td>
                <td>{formatScore(item.points)}</td>
                <td>{item.note || "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {confidence.caps_applied.length > 0 && (
        <p className="muted">The confidence score was capped because data is missing. This means the available information is not sufficient for a definitive result.</p>
      )}
    </details>
  );
}
