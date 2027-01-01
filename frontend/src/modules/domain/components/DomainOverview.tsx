
import { formatScore } from "../lib/format";
import type { AnalysisStatus } from "../types/api";

interface DomainOverviewProps {
  domain: string;
  status: AnalysisStatus;
  riskScore?: number | null;
  confidenceScore?: number | null;
}

export default function DomainOverview({
  domain,
  status,
  riskScore,
  confidenceScore,
}: DomainOverviewProps) {
  const statusLabels: Record<AnalysisStatus, string> = {
    pending: "Pending",
    running: "Analyzing",
    completed: "Completed",
    failed: "Failed",
  };

  const validRisk =
    typeof riskScore === "number" &&
    Number.isFinite(riskScore);

  const validConfidence =
    typeof confidenceScore === "number" &&
    Number.isFinite(confidenceScore);

  const riskWidth = validRisk
    ? Math.min(100, Math.max(0, riskScore))
    : 0;

  const confidenceWidth = validConfidence
    ? Math.min(100, Math.max(0, confidenceScore))
    : 0;

  const riskLevel = !validRisk
    ? "Unavailable"
    : riskScore >= 75
      ? "High risk"
      : riskScore >= 40
        ? "Medium risk"
        : "Low risk";

  return (
    <section className="domain-overview">
      <div className="domain-overview-header">
        <div>
          <p className="domain-overview-kicker">
            DOMAIN INTELLIGENCE / SECURITY REPORT
          </p>

          <h1>{domain}</h1>

          <p className="domain-overview-subtitle">
            Domain security and trust assessment
          </p>
        </div>

        <span className={`domain-status status-${status}`}>
          <span className="domain-status-indicator" />
          {statusLabels[status]}
        </span>
      </div>

      <div className="domain-overview-divider" />

      <div className="domain-overview-scores">
        <article className="domain-score-card risk-card">
          <div className="domain-score-card-top">
            <span className="domain-score-label">RISK SCORE</span>
            <span className="domain-score-icon">!</span>
          </div>

          <strong className="domain-score-value">
            {formatScore(riskScore)}
          </strong>

          <span className="domain-score-description">
            {riskLevel}
          </span>

          <div className="domain-score-track">
            <span
              className="domain-score-fill risk-fill"
              style={{ width: `${riskWidth}%` }}
            />
          </div>

          <small>Higher score indicates higher risk</small>
        </article>

        <article className="domain-score-card confidence-card">
          <div className="domain-score-card-top">
            <span className="domain-score-label">
              CONFIDENCE SCORE
            </span>
            <span className="domain-score-icon">✓</span>
          </div>

          <strong className="domain-score-value">
            {formatScore(confidenceScore)}
          </strong>

          <span className="domain-score-description">
            {validConfidence
              ? "Assessment confidence"
              : "Not available"}
          </span>

          <div className="domain-score-track">
            <span
              className="domain-score-fill confidence-fill"
              style={{ width: `${confidenceWidth}%` }}
            />
          </div>

          <small>Based on assessment data quality</small>
        </article>
      </div>
    </section>
  );
}
