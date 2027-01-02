
import { useEffect, useState } from "react";
import { domainApi } from "../services/api";
import { getErrorMessage } from "../lib/errors";
import type { DomainAnalysisView } from "../types/api";

interface UseAnalysisPollingResult {
  analysis: DomainAnalysisView | null;
  loading: boolean;
  error: string | null;
}

export function useAnalysisPolling(
  analysisId: string,
): UseAnalysisPollingResult {
  const [analysis, setAnalysis] = useState<DomainAnalysisView | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    let timer: ReturnType<typeof setTimeout>;

    async function fetchAnalysis() {
      try {
        const result = await domainApi.getAnalysis(analysisId);

        if (!active) return;

        setAnalysis(result);
        setError(null);

        if (result.status === "pending" || result.status === "running") {
          timer = setTimeout(fetchAnalysis, 2000);
        } else {
          setLoading(false);
        }
      } catch (err) {
        if (!active) return;

        setError(
          getErrorMessage(err),
        );
        setLoading(false);
      }
    }

    if (analysisId) {
      fetchAnalysis();
    } else {
      setLoading(false);
      setError("Analysis ID is missing.");
    }

    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [analysisId]);

  return { analysis, loading, error };
}
