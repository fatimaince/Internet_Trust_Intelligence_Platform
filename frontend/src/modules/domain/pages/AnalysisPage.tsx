
import { useEffect, useState } from "react";
import type {
  DomainEvidenceView,
  DomainFindingView,
} from "../types/api";

import DomainOverview from "../components/DomainOverview";
import DnsRecords from "../components/DnsRecords";
import { formatDate } from "../lib/format";
import { getErrorMessage } from "../lib/errors";
import { useAnalysisPolling } from "../hooks/useAnalysisPolling";
import { domainApi } from "../services/api";

interface AnalysisPageProps {
  id: string;
}

export default function AnalysisPage({ id }: AnalysisPageProps) {
  const {
    analysis,
    loading,
    error: analysisError,
  } = useAnalysisPolling(id);

  const [findings, setFindings] = useState<DomainFindingView[]>([]);
  const [evidence, setEvidence] = useState<DomainEvidenceView[]>([]);
  const [detailsLoading, setDetailsLoading] = useState(false);
  const [detailsError, setDetailsError] = useState("");

  useEffect(() => {
    if (analysis?.status !== "completed") return;

    let active = true;

    async function loadDetails() {
      setDetailsLoading(true);
      setDetailsError("");

      try {
        const [findingsResult, evidenceResult] = await Promise.all([
          domainApi.getFindings(id),
          domainApi.getEvidence(id),
        ]);

        if (!active) return;

        setFindings(findingsResult);
        setEvidence(evidenceResult.items ?? []);
      } catch (err) {
        if (active) setDetailsError(getErrorMessage(err));
      } finally {
        if (active) setDetailsLoading(false);
      }
    }

    void loadDetails();

    return () => {
      active = false;
    };
  }, [id, analysis?.status]);

  if (loading) {
    return (
      <main className="domain-result-state">
        Loading domain analysis...
      </main>
    );
  }

  if (analysisError) {
    return (
      <main className="domain-result-state">
        <h2>Analysis could not be loaded</h2>
        <p>{analysisError}</p>
      </main>
    );
  }

  if (!analysis) {
    return (
      <main className="domain-result-state">
        Analysis not found.
      </main>
    );
  }

  return (
    <main className="domain-analysis-page">
      <DomainOverview
        domain={analysis.domain}
        status={analysis.status}
        riskScore={analysis.risk?.score}
        confidenceScore={analysis.confidence?.score}
      />

      {(analysis.status === "pending" ||
        analysis.status === "running") && (
        <p className="domain-result-state">
          Analysis in progress. Results will update automatically.
        </p>
      )}

      {analysis.status === "failed" && (
        <p className="domain-error">
          {analysis.error_message || "Domain analysis failed."}
        </p>
      )}

      {analysis.status === "completed" && (
        <>
          {detailsLoading && (
            <p className="domain-result-state">
              Loading analysis details...
            </p>
          )}

          {detailsError && (
            <p className="domain-error">{detailsError}</p>
          )}

          <section className="domain-section">
            <h2>Findings</h2>

            {findings.length === 0 ? (
              <p>No findings available yet.</p>
            ) : (
              findings.map((finding) => (
                <article className="domain-finding" key={finding.id}>
                  <div>
                    <span className={`severity-${finding.severity}`}>
                      {finding.severity.toUpperCase()}
                    </span>
                    <h3>{finding.title}</h3>
                    <p>{finding.rationale}</p>
                  </div>
                  <small>{finding.code}</small>
                </article>
              ))
            )}
          </section>

          <DnsRecords records={[]} />

          <section className="domain-section">
            <h2>Evidence</h2>

            {evidence.length === 0 ? (
              <p>No evidence data available yet.</p>
            ) : (
              evidence.map((item) => (
                <article className="domain-evidence" key={item.id}>
                  <strong>{item.source || "Unknown source"}</strong>
                  <p>{item.description}</p>
                  <small>{formatDate(item.observed_at)}</small>
                </article>
              ))
            )}
          </section>
        </>
      )}
    </main>
  );
}
