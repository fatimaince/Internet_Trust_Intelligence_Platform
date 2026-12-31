import { useEffect, useState } from "react";
import { domainApi } from "../services/api";
import type {
  DomainAnalysisView,
  DomainEvidenceView,
  DomainFindingView,
} from "../types/api";
import DomainOverview from "../components/DomainOverview";
import DnsRecords from "../components/DnsRecords";
import { formatDate } from "../lib/format";
import { getErrorMessage } from "../lib/errors";

interface AnalysisPageProps {
  id: string;
}

export default function AnalysisPage({ id }: AnalysisPageProps) {
  const [analysis, setAnalysis] = useState<DomainAnalysisView | null>(null);
  const [findings, setFindings] = useState<DomainFindingView[]>([]);
  const [evidence, setEvidence] = useState<DomainEvidenceView[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    let active = true;

    async function loadAnalysis() {
      try {
        setLoading(true);
        setError("");

        const [analysisResult, findingsResult, evidenceResult] =
          await Promise.all([
            domainApi.getAnalysis(id),
            domainApi.getFindings(id),
            domainApi.getEvidence(id),
          ]);

        if (!active) return;

        setAnalysis(analysisResult);
        setFindings(findingsResult);
        setEvidence(evidenceResult.items ?? []);
      } catch (err) {
        if (active) setError(getErrorMessage(err));
      } finally {
        if (active) setLoading(false);
      }
    }

    void loadAnalysis();

    return () => {
      active = false;
    };
  }, [id]);

  if (loading) {
    return <main className="domain-result-state">Domain analizi yükleniyor...</main>;
  }

  if (error) {
    return (
      <main className="domain-result-state">
        <h2>Analiz yüklenemedi</h2>
        <p>{error}</p>
      </main>
    );
  }

  if (!analysis) {
    return <main className="domain-result-state">Analiz bulunamadı.</main>;
  }

  return (
    <main className="domain-analysis-page">
      <DomainOverview
        domain={analysis.domain}
        status={analysis.status}
        riskScore={analysis.risk?.score}
        confidenceScore={analysis.confidence?.score}
      />

      <section className="domain-section">
        <h2>Findings</h2>

        {findings.length === 0 ? (
          <p>Henüz bulgu bulunmuyor.</p>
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
          <p>Henüz kanıt verisi bulunmuyor.</p>
        ) : (
          evidence.map((item) => (
            <article className="domain-evidence" key={item.id}>
              <strong>{item.source}</strong>
              <p>{item.description}</p>
              <small>{formatDate(item.observed_at)}</small>
            </article>
          ))
        )}
      </section>
    </main>
  );
}
