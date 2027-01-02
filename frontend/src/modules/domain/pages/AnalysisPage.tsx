import { useEffect, useState } from "react";
import type {
  DomainEvidenceView,
  DomainFindingView,
} from "../types/api";

import AnalysisReport from "../components/AnalysisReport";
import { getErrorMessage } from "../lib/errors";
import { useAnalysisPolling } from "../hooks/useAnalysisPolling";
import { domainApi } from "../services/api";

interface AnalysisPageProps {
  id: string;
}

function AnalysisLoadingState() {
  return (
    <section className="domain-analysis-loading" aria-live="polite" aria-busy="true">
      <div className="domain-loading-content">
        <div className="domain-loading-emblem" aria-hidden="true">
          <span className="domain-loading-orbit" />
          <span className="domain-loading-core">D</span>
        </div>

        <p className="domain-loading-kicker">DOMAIN INTELLIGENCE</p>
        <h2 className="domain-loading-title">Analyzing Domain</h2>
        <p className="domain-loading-description">
          Collecting domain intelligence and evaluating available security signals.
          This may take a few moments.
        </p>

        <div className="domain-loading-track" aria-hidden="true" />
        <p className="domain-loading-footnote">
          Analysis is running. Please keep this page open.
        </p>

        <div className="domain-loading-signals" aria-hidden="true">
          <span className="domain-loading-signal">DNS RECORDS</span>
          <span className="domain-loading-signal">REGISTRATION</span>
          <span className="domain-loading-signal">TLS SECURITY</span>
          <span className="domain-loading-signal">CERTIFICATES</span>
        </div>
      </div>
    </section>
  );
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
      } catch (error) {
        if (active) setDetailsError(getErrorMessage(error));
      } finally {
        if (active) setDetailsLoading(false);
      }
    }

    void loadDetails();

    return () => {
      active = false;
    };
  }, [id, analysis?.status]);

  if (loading) return <AnalysisLoadingState />;

  if (analysisError) {
    return (
      <section className="domain-result-state">
        <h2>Analysis could not be loaded</h2>
        <p>{analysisError}</p>
      </section>
    );
  }

  if (!analysis) {
    return (
      <section className="domain-result-state">
        Analysis not found.
      </section>
    );
  }

  return (
    <AnalysisReport
      analysis={analysis}
      findings={findings}
      evidence={evidence}
      detailsLoading={detailsLoading}
      detailsError={detailsError}
    />
  );
}
