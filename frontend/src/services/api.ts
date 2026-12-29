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

const request = async <T>(path: string, init: RequestInit = {}): Promise<T> => {
  const response = await fetch(path, {
    ...init,
    headers: { ...(init.body ? { "Content-Type": "application/json" } : {}), ...init.headers },
  });
  const payload = await response.json().catch(() => null);
  if (!response.ok) {
    const message = payload?.error?.message || payload?.detail || `İstek başarısız (${response.status})`;
    throw new Error(message);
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

export interface BehaviorFinding {
  code: string;
  title: string;
  category: "data_quality" | "characteristic" | "indicator" | "anomaly";
  severity: "info" | "low" | "medium" | "high" | "critical";
  rationale: string;
  entity: string;
  affected: string[];
  basis: Record<string, unknown>[];
  details: Record<string, unknown>;
  is_anomaly: boolean;
}

export interface BehaviorAnalyzeResponse {
  module: "behavior";
  analysis_id?: string | null;
  persistence_status?: "not_attempted" | "saved" | "failed" | "conflict";
  risk_score?: number | null;
  risk_contributions?: Record<string, number>;
  collection_id: string;
  assessment_id: string;
  target: string;
  collection_status: "success" | "partial" | "failed";
  collected_at: string;
  collection_error?: string | null;
  normalized_data: {
    status_code: number | null;
    response_time_seconds: number | null;
    https_enabled: boolean | null;
    redirect_count: number;
    redirect_chain: { from: string; status_code: number; to: string }[];
    content_type: { media_type: string; canonical: string; parameters: Record<string, string> } | null;
    page_title: string | null;
    security_headers: { hsts_header: string | null; hsts_max_age: string | null; csp_header: string | null };
  };
  features: Record<string, unknown>;
  analysis: {
    target: string;
    observed_at: string;
    analyzed_at: string;
    rules_version: string;
    rules_evaluated: string[];
    findings: BehaviorFinding[];
  };
}

export const analyzeBehavior = (target: string, assessmentId?: string) => request<BehaviorAnalyzeResponse>(
  "/api/behavior/analyze",
  {
    method: "POST",
    body: JSON.stringify({ target, ...(assessmentId ? { assessment_id: assessmentId } : {}) }),
  },
);
