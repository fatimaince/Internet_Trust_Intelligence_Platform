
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
    pending: "Bekliyor",
    running: "Analiz ediliyor",
    completed: "Tamamlandı",
    failed: "Başarısız",
  };

  return (
    <section className="domain-overview">
      <div>
        <p className="domain-eyebrow">DOMAIN ANALYSIS</p>
        <h1>{domain}</h1>
        <span className={`domain-status status-${status}`}>
          {statusLabels[status]}
        </span>
      </div>

      <div className="domain-overview-scores">
        <article>
          <span>Risk skoru</span>
          <strong>{formatScore(riskScore)}</strong>
        </article>

        <article>
          <span>Güven skoru</span>
          <strong>{formatScore(confidenceScore)}</strong>
        </article>
      </div>
    </section>
  );
}
