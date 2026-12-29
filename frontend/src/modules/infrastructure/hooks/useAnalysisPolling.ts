import { useEffect, useState } from "react";
import { pollAnalysis } from "../lib/poll.ts";
import { api } from "../services/api.ts";
import type { AnalysisView } from "../types/api.ts";

export interface PollingState {
  analysis: AnalysisView | null;
  error: unknown;
  done: boolean;
}

export function useAnalysisPolling(id: string): PollingState {
  const [state, setState] = useState<PollingState>({ analysis: null, error: null, done: false });

  useEffect(() => {
    const ctrl = new AbortController();
    setState({ analysis: null, error: null, done: false });
    pollAnalysis(() => api.getAnalysis(id, { signal: ctrl.signal }), {
      signal: ctrl.signal,
      onUpdate: (analysis) => { if (!ctrl.signal.aborted) setState((s) => ({ ...s, analysis })); },
    })
      .then((analysis) => { if (!ctrl.signal.aborted) setState({ analysis, error: null, done: true }); })
      .catch((error: unknown) => {
        if (ctrl.signal.aborted || (error as { name?: string } | null)?.name === "AbortError") return;
        setState((s) => ({ ...s, error }));
      });
    return () => ctrl.abort();
  }, [id]);

  return state;
}
