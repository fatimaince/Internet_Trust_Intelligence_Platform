
import { useState } from "react";
import { domainApi } from "../services/api";
import type { DomainAnalyzeAccepted } from "../types/api";

interface UseDomainAnalysisResult {
  startAnalysis: (domain: string) => Promise<DomainAnalyzeAccepted>;
  loading: boolean;
  error: string | null;
}

export function useDomainAnalysis(): UseDomainAnalysisResult {
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function startAnalysis(domain: string) {
    setLoading(true);
    setError(null);

    try {
      return await domainApi.analyze(domain);
    } catch (err) {
      const message =
        err instanceof Error
          ? err.message
          : "Domain analizi başlatılamadı.";

      setError(message);
      throw err;
    } finally {
      setLoading(false);
    }
  }

  return { startAnalysis, loading, error };
}
