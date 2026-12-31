import type {
  DomainAnalysisView,
  DomainAnalyzeAccepted,
  DomainEvidenceResponse,
  DomainFindingView,
} from "../types/api";

const API_BASE = "/api/domain";

async function request<T>(
  path: string,
  options: RequestInit = {},
): Promise<T> {
  const response = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      ...options.headers,
    },
  });

  if (!response.ok) {
    const message = await response.text();
    throw new Error(message || `API error: ${response.status}`);
  }

  return response.json() as Promise<T>;
}

export const domainApi = {
  analyze(domain: string) {
    return request<DomainAnalyzeAccepted>("/analyze", {
      method: "POST",
      body: JSON.stringify({ domain }),
    });
  },

  getAnalysis(id: string) {
    return request<DomainAnalysisView>(`/analyses/${id}`);
  },

  getFindings(id: string) {
    return request<DomainFindingView[]>(`/analyses/${id}/findings`);
  },

  getEvidence(id: string) {
    return request<DomainEvidenceResponse>(`/analyses/${id}/evidence`);
  },
};
