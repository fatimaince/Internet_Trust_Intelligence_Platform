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

  if (loading) {
    return (
      <section className="domain-result-state" aria-live="polite">
        Loading domain analysis...
      </section>
    );
  }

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
