export interface HealthResponse {
  status: string;
  env?: string;
  supabase_configured: boolean;
}

export interface AnalysisAccepted {
  analysis_id: string;
  domain: string;
  status: string;
  reused: boolean;
  links: Record<string, string>;
}

export interface AnalysisView {
  id: string;
  domain: string;
  status: string;
  created_at?: string | null;
  started_at?: string | null;
  completed_at?: string | null;
  error_message?: string | null;
  risk: { score: number | null; level?: string | null; assessment_status?: string | null };
  confidence: { score: number | null; level?: string | null };
  score_model_version?: string | null;
  summary?: string | null;
  data_quality?: Record<string, unknown> | null;
  links: Record<string, string>;
  score_breakdown?: Record<string, unknown> | null;
  features?: Record<string, unknown> | null;
}

export interface Finding {
  id: string;
  code: string;
  title: string;
  category?: string | null;
  severity: string;
  is_anomaly: boolean;
  rationale: string;
  entity?: string | null;
  affected: unknown[];
  basis: Record<string, unknown>[];
  details: Record<string, unknown>;
  rule_version?: string | null;
  created_at?: string | null;
}

export interface EvidenceItem {
  id: string;
  finding_id?: string | null;
  finding_code?: string | null;
  source?: string | null;
  entity: string;
  observed_at: string;
  collected_at?: string | null;
  description: string;
  severity: string;
  raw?: Record<string, unknown> | null;
}

export interface EvidenceResponse {
  items: EvidenceItem[];
  source_summary: { source_code: string; evidence_count: number; entity_count: number; first_observed_at?: string | null; last_observed_at?: string | null }[];
}

export interface NetworkIp {
  ip: string;
  version: number;
  record_type: string;
  ttl?: number | null;
  address_category?: string | null;
  flags: string[];
  collected_at?: string | null;
  asn?: {
    lookup_status: string;
    asn?: number | null;
    origin_asns: number[];
    asn_class?: string | null;
    as_name?: string | null;
    org_name?: string | null;
    bgp_prefix?: string | null;
    registry?: string | null;
    registry_country_code?: string | null;
    allocated_on?: string | null;
    missing_fields: string[];
    flags: string[];
    error_message?: string | null;
  } | null;
}

export const request = async <T>(path: string, init: RequestInit = {}): Promise<T> => {
  const response = await fetch(path, {
    ...init,
    headers: { ...(init.body ? { "Content-Type": "application/json" } : {}), ...init.headers },
  });
  const payload = await response.json().catch(() => null);
  if (!response.ok) {
    const message = payload?.error?.message || payload?.detail || `İstek başarısız (${response.status})`;
    throw Object.assign(new Error(message), { status: response.status });
  }
  return payload as T;
};

export const getHealth = () => request<HealthResponse>("/health");
export const getDatabaseHealth = () => request<{ ok: boolean; tables?: Record<string, unknown> }>("/health/db");
export const startAnalysis = (domain: string) => request<AnalysisAccepted>("/api/infrastructure/analyze", {
  method: "POST", body: JSON.stringify({ domain }),
});
export const getAnalysis = (id: string) => request<AnalysisView>(`/api/infrastructure/analyses/${encodeURIComponent(id)}?include=breakdown,features`);
export const getAnalyses = (limit = 10) => request<AnalysisView[]>(`/api/infrastructure/analyses?limit=${limit}`);
export const getFindings = (id: string) => request<Finding[]>(`/api/infrastructure/analyses/${encodeURIComponent(id)}/findings`);
export const getEvidence = (id: string) => request<EvidenceResponse>(`/api/infrastructure/analyses/${encodeURIComponent(id)}/evidence`);
export const getNetwork = (id: string) => request<NetworkIp[]>(`/api/infrastructure/analyses/${encodeURIComponent(id)}/network`);

export const startAssessment = (target: string) => request<import("../types/integration").AssessmentDetail>("/api/assessments", { method: "POST", body: JSON.stringify({ target }) });
export const getAssessmentHistory = (limit = 10) =>
  request<import("../types/integration").AssessmentSummary[]>(
    `/api/assessments?limit=${limit}`
  );

export const getAssessmentDetail = (id: string) =>
  request<import("../types/integration").AssessmentDetail>(
    `/api/assessments/${encodeURIComponent(id)}`
  );