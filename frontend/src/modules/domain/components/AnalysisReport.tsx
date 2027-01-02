import { useState } from "react";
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

function getEvidenceDescription(description: string): string {
  // Keep the known DNS evidence summary in English when older API records
  // contain the previous Turkish-generated description.
  const dnsMatch = description.match(/DNSSEC Disabled:\s*(.+?) için DNS kaynağından alınan destekleyici veri:\s*A:\s*(\d+) kayıt;\s*AAAA:\s*(\d+) kayıt;\s*NS:\s*(\d+) kayıt;\s*MX:\s*(\d+) kayıt;\s*TXT:\s*(\d+) kayıt/i);
  if (dnsMatch) {
    return `Supporting DNS data for ${dnsMatch[1]}: A: ${dnsMatch[2]} records; AAAA: ${dnsMatch[3]} records; NS: ${dnsMatch[4]} records; MX: ${dnsMatch[5]} records; TXT: ${dnsMatch[6]} records.`;
  }

  // Translate common legacy Turkish evidence descriptions while preserving
  // domain names, IP addresses, record values and counts.
  return description
    .replace(/ için DNS kaynağından alınan destekleyici veri:?/gi, " — supporting data collected from DNS:")
    .replace(/ için RDAP kaynağından alınan destekleyici veri:?/gi, " — supporting data collected from RDAP:")
    .replace(/ için TLS kaynağından alınan destekleyici veri:?/gi, " — supporting data collected from TLS:")
    .replace(/ kayıt bulundu/gi, " records found")
    .replace(/ kayıt;/gi, " records;")
    .replace(/ kayıt\./gi, " records.")
    .replace(/ gözlemlendi/gi, " observed")
    .replace(/ doğrulandı/gi, " verified")
    .replace(/ mevcut değil/gi, " not present")
    .replace(/ devre dışı/gi, " disabled");
}

function EvidenceCard({ item }: { item: DomainEvidenceView }) {
  return (
    <article className="domain-evidence-card">
      <header className="domain-evidence-card-header">
        <strong className="domain-evidence-card-title">Evidence Records</strong>
        <span className={`severity-${item.severity}`}>
          {getSeverityLabel(item.severity)}
        </span>
      </header>
      <div className="domain-evidence-card-body">
        <p className="domain-evidence-description">
          {getEvidenceDescription(item.description)}
        </p>
        <div className="domain-evidence-meta">
          <div className="domain-evidence-meta-row">
            <span>Observation Date</span>
            <strong>{formatDate(item.observed_at)}</strong>
          </div>
          {item.entity && (
            <div className="domain-evidence-meta-row">
              <span>Related Entity</span>
              <strong>{item.entity}</strong>
            </div>
          )}
        </div>
      </div>
    </article>
  );
}

export default function AnalysisReport({
  analysis,
  findings,
  evidence,
  detailsLoading,
  detailsError,
}: AnalysisReportProps) {
  const [technicalOpen, setTechnicalOpen] = useState(false);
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

  return (
    <main className="domain-analysis-page domain-report-modern domain-report-clean">
      <header className="domain-report-header">
        <div className="domain-report-identity">
          <div className="domain-report-globe" aria-hidden="true">◎</div>
          <div>
            <p className="domain-report-eyebrow">DOMAIN INTELLIGENCE / SECURITY REPORT</p>
            <h1 className="domain-report-domain">{analysis.domain}</h1>
            <p className="domain-report-subtitle">Domain security status and trust assessment</p>
          </div>
        </div>
        <div className="domain-report-meta">
          <span className={`domain-report-status-pill ${statusClass}`}>{statusText}</span>
          <div className="domain-report-meta-item">
            <span className="domain-report-meta-label">Analysis Date</span>
            <strong className="domain-report-meta-value">
              {formatDate(analysis.completed_at || analysis.created_at)}
            </strong>
          </div>
        </div>
      </header>

      <section className="domain-report-score-grid domain-security-score-grid" aria-label="Assessment scores">
        <article className="domain-report-score-card">
          <div className="domain-report-score-icon" aria-hidden="true">♢</div>
          <div className="domain-report-score-content">
            <div className="domain-report-score-top">
              <span className="domain-report-score-label">Risk Score</span>
              <span className="domain-report-score-tag">{getRiskLabel(riskScore)}</span>
            </div>
            <div className="domain-report-score-value">
              {riskScore == null ? "—" : Math.round(riskScore)}<span> / 100</span>
            </div>
            <div className="domain-report-score-track">
              <span style={{ width: scoreWidth(riskScore) }} />
            </div>
            <p className="domain-report-score-note">A higher score indicates a higher risk level.</p>
          </div>
        </article>

        <article className="domain-report-score-card confidence">
          <div className="domain-report-score-icon" aria-hidden="true">◎</div>
          <div className="domain-report-score-content">
            <div className="domain-report-score-top">
              <span className="domain-report-score-label">Confidence Score</span>
              <span className="domain-report-score-tag">{getConfidenceLabel(confidenceScore)}</span>
            </div>
            <div className="domain-report-score-value">
              {confidenceScore == null ? "—" : Math.round(confidenceScore)}<span> / 100</span>
            </div>
            <div className="domain-report-score-track">
              <span style={{ width: scoreWidth(confidenceScore) }} />
            </div>
            <p className="domain-report-score-note">Based on the quality and coverage of the analysis data.</p>
          </div>
        </article>
      </section>

      {(analysis.status === "pending" || analysis.status === "running") && (
        <section className="domain-report-status">
          <span className="domain-report-kicker">ASSESSMENT STATUS</span>
          <h2>Analysis in Progress</h2>
          <p>Results will be updated automatically once the assessment is completed.</p>
        </section>
      )}

      {analysis.status === "failed" && (
        <section className="domain-report-status" role="alert">
          <span className="domain-report-kicker">ASSESSMENT FAILED</span>
          <h2>Analysis Could Not Be Completed</h2>
          <p>{analysis.error_message || "The analysis service returned an error. Please try again."}</p>
        </section>
      )}

      {analysis.status === "completed" && (
        <>
          {(detailsLoading || detailsError) && (
            <div className="domain-report-feedback">
              {detailsLoading && <p aria-live="polite">Loading analysis details...</p>}
              {detailsError && <p role="alert">{detailsError}</p>}
            </div>
          )}

          <FindingsExplorer findings={findings} />

          <section className="domain-technical-section">
            <button
              type="button"
              className="domain-technical-toggle"
              aria-expanded={technicalOpen}
              onClick={() => setTechnicalOpen((open) => !open)}
            >
              <span>
                <span className="domain-report-kicker">SUPPORTING INFORMATION</span>
                <strong>Technical Details</strong>
                <small>DNS, registration, TLS and evidence data</small>
              </span>
              <span className="domain-technical-chevron" aria-hidden="true">
                {technicalOpen ? "−" : "+"}
              </span>
            </button>

            {technicalOpen && (
              <div className="domain-technical-content">
                <CollectedData data={analysis.data_quality?.collected} />
                <section className="domain-technical-evidence">
                  {evidence.length === 0 ? (
                    <p className="domain-technical-empty">No evidence records were returned for this analysis.</p>
                  ) : (
                    <div className="domain-report-record-list">
                      {evidence.map((item) => <EvidenceCard key={item.id} item={item} />)}
                    </div>
                  )}
                </section>
              </div>
            )}
          </section>
        </>
      )}
    </main>
  );
}
