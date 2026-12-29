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
