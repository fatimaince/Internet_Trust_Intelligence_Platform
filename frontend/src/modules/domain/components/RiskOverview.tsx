interface RiskOverviewProps {
  riskScore: number;
  confidenceScore: number;
}

export default function RiskOverview({
  riskScore,
  confidenceScore,
}: RiskOverviewProps) {
  const risk = Math.min(100, Math.max(0, riskScore));
  const confidence = Math.min(
    100,
    Math.max(0, confidenceScore)
  );

  const riskLevel =
    risk >= 75
      ? "High Risk"
      : risk >= 40
        ? "Medium Risk"
        : "Low Risk";

  return (
    <section className="score-overview">
      <article className="risk-visual">
        <h3>Risk Score</h3>

        <div className="risk-ring-wrap">
          <div
            className="risk-circle"
            style={{
              background: `conic-gradient(#06b6d4 ${risk}%, #26364b ${risk}% 100%)`,
            }}
          >
            <div className="risk-circle-inner">
              <strong>{risk}</strong>
              <span>/ 100</span>
            </div>
          </div>
        </div>

        <p>{riskLevel}</p>
      </article>

      <article className="interpretation-panel">
        <h2>Executive Interpretation</h2>
        <p>
          This assessment summarizes the domain's security
          posture based on the available analysis results.
        </p>
      </article>

      <article className="finding-totals">
        <h3>Confidence Score</h3>
        <strong>{confidence}%</strong>
        <span>Assessment confidence</span>
      </article>
    </section>
  );
}
