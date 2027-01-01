
import CollectedData from "./CollectedData";
import type {
  DomainAnalysisView,
  DomainEvidenceView,
  DomainFindingView,
} from "../types/api";

import { formatDate } from "../lib/format";
import FindingsExplorer from "./FindingsExplorer";

interface AnalysisReportProps {
  analysis: DomainAnalysisView;
  findings: DomainFindingView[];
  evidence: DomainEvidenceView[];
  detailsLoading: boolean;
  detailsError: string;
}

function getRiskLabel(score: number | null | undefined): string {
  if (score == null) return "Not Evaluated";
  if (score >= 75) return "Critical Risk";
  if (score >= 50) return "High Risk";
  if (score >= 25) return "Medium Risk";
  return "Low Risk";
}

function getConfidenceLabel(score: number | null | undefined): string {
  if (score == null) return "Not Evaluated";
  if (score >= 75) return "High Confidence";
  if (score >= 45) return "Medium Confidence";
  return "Low Confidence";
}

function getSeverityLabel(severity: DomainFindingView["severity"]): string {
  const labels: Record<DomainFindingView["severity"], string> = {
    critical: "CRITICAL",
    high: "HIGH",
    medium: "MEDIUM",
    low: "LOW",
    info: "INFO",
  };

  return labels[severity];
}

function EvidenceCard({ item }: { item: DomainEvidenceView }) {
  return (
    <article className="domain-report-record">
      <div className="domain-report-record-topline">
        <strong>{item.source || "Unknown Source"}</strong>
        <span className={`severity-${item.severity}`}>
          {getSeverityLabel(item.severity)}
        </span>
      </div>

      <p>{item.description}</p>

      <small>Observation Date: {formatDate(item.observed_at)}</small>

      {item.entity && (
        <small className="domain-report-entity">
          Related Entity: {item.entity}
        </small>
      )}
    </article>
  );
}

function getExecutiveSummary(
  summary: string | null | undefined,
  findings: DomainFindingView[],
): string {
  if (summary?.trim()) return summary;

  if (findings.length === 0) {
    return "No significant security findings were detected based on the defined analysis rules. This result does not necessarily mean that the domain is completely safe.";
  }

  const mediumOrAbove = findings.filter((item) =>
    ["critical", "high", "medium"].includes(item.severity),
  ).length;

  return `${findings.length} security findings were detected during the analysis. ${mediumOrAbove} of these findings are classified as medium severity or higher. Details and recommended actions are provided below.`;
}

export default function AnalysisReport({
  analysis,
  findings,
  evidence,
  detailsLoading,
  detailsError,
}: AnalysisReportProps) {
  const count = (severity: DomainFindingView["severity"]) =>
    findings.filter((finding) => finding.severity === severity).length;

  const criticalCount = count("critical");
  const highCount = count("high");
  const mediumCount = count("medium");
  const lowInfoCount = count("low") + count("info");
  const informationalCount = count("info");
  const reviewCount = findings.length - informationalCount;

  const riskScore = analysis.risk?.score;
  const confidenceScore = analysis.confidence?.score;

  const scoreWidth = (value: number | null | undefined) =>
    `${Math.max(0, Math.min(100, value ?? 0))}%`;

  const statusText =
    analysis.status === "completed"
      ? "Completed"
      : analysis.status === "running"
        ? "In Progress"
        : analysis.status === "pending"
          ? "Pending"
          : "Failed";

  const statusClass =
    analysis.status === "failed"
      ? "is-failed"
      : analysis.status === "completed"
        ? ""
        : "is-running";

  const riskTotal = findings.length;
  const mediumAngle = riskTotal ? (mediumCount / riskTotal) * 360 : 0;
  const highAngle = riskTotal ? (highCount / riskTotal) * 360 : 0;
  const criticalAngle = riskTotal ? (criticalCount / riskTotal) * 360 : 0;
  const lowAngle = riskTotal ? (lowInfoCount / riskTotal) * 360 : 0;

  const donutStyle = {
    background: riskTotal
      ? `conic-gradient(#f36d83 0deg ${criticalAngle}deg, #f49a65 ${criticalAngle}deg ${criticalAngle + highAngle}deg, #f2c742 ${criticalAngle + highAngle}deg ${criticalAngle + highAngle + mediumAngle}deg, #35d2b6 ${criticalAngle + highAngle + mediumAngle}deg ${criticalAngle + highAngle + mediumAngle + lowAngle}deg)`
      : "conic-gradient(rgba(130,165,190,.2) 0deg 360deg)",
  };

  const summary = getExecutiveSummary(analysis.summary, findings);
  const firstFinding = findings[0];

  return (
    <main className="domain-analysis-page domain-report-modern">
      <header className="domain-report-header">
        <div className="domain-report-identity">
          <div className="domain-report-globe" aria-hidden="true">
            ◎
          </div>

          <div>
            <p className="domain-report-eyebrow">
              DOMAIN INTELLIGENCE / SECURITY REPORT
            </p>
            <h1 className="domain-report-domain">{analysis.domain}</h1>
            <p className="domain-report-subtitle">
              Domain security status and trust assessment
            </p>
          </div>
        </div>

        <div className="domain-report-meta">
          <span className={`domain-report-status-pill ${statusClass}`}>
            {statusText}
          </span>

          <div className="domain-report-meta-item">
            <span className="domain-report-meta-label">Analysis Date</span>
            <strong className="domain-report-meta-value">
              {formatDate(analysis.completed_at || analysis.created_at)}
            </strong>
          </div>

          <div className="domain-report-meta-item">
            <span className="domain-report-meta-label">Analysis ID</span>
            <strong className="domain-report-meta-value">
              {analysis.id}
            </strong>
          </div>
        </div>
      </header>

      <section className="domain-report-score-grid domain-security-score-grid" aria-label="Assessment Scores">
        <article className="domain-report-score-card">
          <div className="domain-report-score-icon" aria-hidden="true">
            ♢
          </div>

          <div className="domain-report-score-content">
            <div className="domain-report-score-top">
              <span className="domain-report-score-label">Risk Score</span>
              <span className="domain-report-score-tag">
                {getRiskLabel(riskScore)}
              </span>
            </div>

            <div className="domain-report-score-value">
              {riskScore == null ? "—" : Math.round(riskScore)}
              <span> / 100</span>
            </div>

            <div className="domain-report-score-track">
              <span style={{ width: scoreWidth(riskScore) }} />
            </div>

            <p className="domain-report-score-note">
              A higher score indicates a higher risk level.
            </p>
          </div>
        </article>

        <article className="domain-report-score-card confidence">
          <div className="domain-report-score-icon" aria-hidden="true">
            ◎
          </div>

          <div className="domain-report-score-content">
            <div className="domain-report-score-top">
              <span className="domain-report-score-label">
                Confidence Score
              </span>
              <span className="domain-report-score-tag">
                {getConfidenceLabel(confidenceScore)}
              </span>
            </div>

            <div className="domain-report-score-value">
              {confidenceScore == null ? "—" : Math.round(confidenceScore)}
              <span> / 100</span>
            </div>

            <div className="domain-report-score-track">
              <span style={{ width: scoreWidth(confidenceScore) }} />
            </div>

            <p className="domain-report-score-note">
              Based on the quality and coverage of the analysis data.
            </p>
          </div>
        </article>
      </section>

      {(analysis.status === "pending" ||
        analysis.status === "running") && (
        <section className="domain-report-status">
          <span className="domain-report-kicker">ASSESSMENT STATUS</span>
          <h2>Analysis in Progress</h2>
          <p>
            Results will be updated automatically once the assessment is
            completed.
          </p>
        </section>
      )}

      {analysis.status === "failed" && (
        <section className="domain-report-status" role="alert">
          <span className="domain-report-kicker">ASSESSMENT FAILED</span>
          <h2>Analysis Could Not Be Completed</h2>
          <p>
            {analysis.error_message ||
              "The analysis service returned an error. Please try again."}
          </p>
        </section>
      )}

      {analysis.status === "completed" && (
        <>
          {(detailsLoading || detailsError) && (
            <div className="domain-report-feedback">
              {detailsLoading && (
                <p aria-live="polite">Loading analysis details...</p>
              )}
              {detailsError && <p role="alert">{detailsError}</p>}
            </div>
          )}

          <section
            className="domain-report-four-grid domain-security-report-grid"
            aria-label="Domain Security Report"
          >
            {/* Executive Summary */}
            <article className="domain-report-panel domain-report-summary-panel">
              <div className="domain-report-panel-heading">
                <span className="domain-report-kicker">
                  EXECUTIVE SUMMARY
                </span>
                <span className="domain-report-index">01</span>
              </div>

              <h2>Overall Security Assessment</h2>
              <p>{summary}</p>

              <div className="domain-report-summary-facts">
                <div>
                  <span className="domain-report-fact-icon">✓</span>
                  <strong>Overall Risk</strong>
                  <b>{getRiskLabel(riskScore)}</b>
                </div>

                <div>
                  <span className="domain-report-fact-icon">▱</span>
                  <strong>Key Findings</strong>
                  <b>{findings.length} Findings</b>
                </div>

                <div>
                  <span className="domain-report-fact-icon">ⓘ</span>
                  <strong>Recommendation</strong>
                  <span>
                    {firstFinding
                      ? "Review the identified findings."
                      : "Continue monitoring the current status."}
                  </span>
                </div>
              </div>

              <div className="domain-report-panel-footer">
                <span className="domain-report-status-dot" />
                Assessment Completed
              </div>
            </article>

            {/* Risk Distribution */}
            <article className="domain-report-panel domain-report-risk-panel">
              <div className="domain-report-panel-heading">
                <span className="domain-report-kicker">
                  RISK DISTRIBUTION
                </span>
                <span className="domain-report-count">
                  TOTAL {findings.length} FINDINGS
                </span>
              </div>

              <div className="domain-report-donut-layout">
                <div
                  className="domain-report-donut"
                  style={donutStyle}
                >
                  <div>
                    <strong>{findings.length}</strong>
                    <span>Findings</span>
                  </div>
                </div>

                <div className="domain-report-risk-list">
                  {[
                    {
                      label: "Critical",
                      value: criticalCount,
                      tone: "critical",
                    },
                    {
                      label: "High",
                      value: highCount,
                      tone: "high",
                    },
                    {
                      label: "Medium",
                      value: mediumCount,
                      tone: "medium",
                    },
                    {
                      label: "Low / Informational",
                      value: lowInfoCount,
                      tone: "low",
                    },
                  ].map((item) => (
                    <div
                      className="domain-report-risk-item"
                      key={item.tone}
                    >
                      <div className="domain-report-risk-label">
                        <span>
                          <i
                            className={`domain-report-risk-dot ${item.tone}`}
                          />
                          {item.label}
                        </span>
                        <strong>{item.value}</strong>
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              <div className="domain-report-risk-insight">
                <span aria-hidden="true">ⓘ</span>
                <p>
                  {findings.length === 0
                    ? "No security findings were detected in the current assessment."
                    : `${findings.length} security findings were detected. ${
                        criticalCount + highCount === 0
                          ? "There are no critical or high-severity findings."
                          : `${criticalCount + highCount} findings are classified as high or critical severity.`
                      }`}
                </p>
              </div>
            </article>

            {/* Collected Intelligence */}
            <article className="domain-report-panel domain-report-evidence-panel">
              <div className="domain-report-panel-heading">
                <span className="domain-report-kicker">
                  COLLECTED INTELLIGENCE
                </span>
                <span className="domain-report-count">
                  {evidence.length} RECORDS
                </span>
              </div>

              <h2>Evidence & Data Sources</h2>

              <p className="domain-report-panel-description">
                Observation records and data sources supporting the assessment.
              </p>

              {evidence.length === 0 ? (
                <div className="domain-report-empty">
                  <span className="domain-report-empty-mark">▤</span>
                  <strong>No Evidence Records Found</strong>
                  <p>
                    Information from sources such as certificate logs,
                    blacklist records, and third-party intelligence data
                    will be displayed here when available.
                  </p>
                </div>
              ) : (
                <div className="domain-report-record-list">
                  {evidence.map((item) => (
                    <EvidenceCard key={item.id} item={item} />
                  ))}
                </div>
              )}
            </article>

            <CollectedData data={analysis.data_quality?.collected} />

            {/* Full-width Investigation Workspace */}
            <FindingsExplorer findings={findings} />
          </section>

          <div
            className="domain-report-micro-summary"
            aria-label="Findings Summary"
          >
            <span>{informationalCount} Informational</span>
            <span>{reviewCount} Requires Review</span>
          </div>
        </>
      )}
    </main>
  );
}
