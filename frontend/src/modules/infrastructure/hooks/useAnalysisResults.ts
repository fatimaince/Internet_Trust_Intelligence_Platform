import { useEffect, useState } from "react";
import { api } from "../services/api.ts";
import type { AnalysisView, EvidenceResponse, FindingView, NetworkIp } from "../types/api.ts";
import type { ModuleResult } from "../types/integration.ts";

export interface Results {
  detail: AnalysisView | null; // including the score breakdown (include=breakdown)
  findings: FindingView[] | null;
  evidence: EvidenceResponse | null;
  network: NetworkIp[] | null;
  moduleResult: ModuleResult | null;
  errors: unknown[];
  loading: boolean;
}

const EMPTY: Results = { detail: null, findings: null, evidence: null, network: null, moduleResult: null, errors: [], loading: false };

/** Once the analysis finishes (when enabled), fetch all result subresources in parallel; show successful responses even if one request fails. */
export function useAnalysisResults(id: string, enabled: boolean): Results {
  const [state, setState] = useState<Results>(EMPTY);

  useEffect(() => {
    if (!enabled) { setState(EMPTY); return; }
    const ctrl = new AbortController();
    const signal = ctrl.signal;
    setState({ ...EMPTY, loading: true });
    Promise.allSettled([
      api.getAnalysis(id, { include: ["breakdown"], signal }),
      api.getFindings(id, { signal }),
      api.getEvidence(id, { signal }),
      api.getNetwork(id, { signal }),
      api.getModuleResult(id, { signal }),
    ]).then(([detail, findings, evidence, network, moduleResult]) => {
      if (signal.aborted) return;
      const errors = [detail, findings, evidence, network, moduleResult].flatMap((r) => (r.status === "rejected" ? [r.reason as unknown] : []));
      setState({
        detail: detail.status === "fulfilled" ? detail.value : null,
        findings: findings.status === "fulfilled" ? findings.value : null,
        evidence: evidence.status === "fulfilled" ? evidence.value : null,
        network: network.status === "fulfilled" ? network.value : null,
        moduleResult: moduleResult.status === "fulfilled" ? moduleResult.value : null,
        errors, loading: false,
      });
    });
    return () => ctrl.abort();
  }, [id, enabled]);

  return state;
}
