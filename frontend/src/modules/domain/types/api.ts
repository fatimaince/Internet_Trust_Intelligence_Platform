export type Severity = "info" | "low" | "medium" | "high" | "critical";

export type AnalysisStatus =
  | "pending"
  | "running"
  | "completed"
  | "failed";

export interface RiskView {
  score: number | null;
  level?: "low" | "medium" | "high" | "critical" | null;
  assessment_status?: string | null;
}

export interface ConfidenceView {
  score: number | null;
  level?: "low" | "medium" | "high" | null;
}

export interface DomainAnalysisView {
  id: string;
  domain: string;
  status: AnalysisStatus;
  created_at: string | null;
  started_at?: string | null;
  completed_at?: string | null;
  error_message?: string | null;
  risk?: RiskView | null;
  confidence?: ConfidenceView | null;
  score_model_version?: string | null;
  summary?: string | null;
  data_quality?: Record<string, unknown> | null;
  links?: Record<string, string>;
  score_breakdown?: Record<string, unknown> | null;
}

export interface DomainAnalyzeAccepted {
  analysis_id: string;
  domain: string;
  status: "pending" | "running";
  reused: boolean;
  links: Record<string, string>;
}

export interface DomainFindingView {
  id: string;
  code: string;
  title: string;
  severity: Severity;
  rationale: string;
  is_anomaly: boolean;
  entity?: string | null;
  details?: Record<string, unknown>;
  created_at?: string | null;
}

export interface DomainEvidenceView {
  id: string;
  finding_id?: string | null;
  finding_code?: string | null;
  source: string | null;
  entity: string;
  observed_at: string;
  collected_at: string | null;
  description: string;
  severity: Severity;
  raw?: Record<string, unknown> | null;
}

export interface DomainEvidenceSourceSummary {
  source_code: string;
  evidence_count: number;
  entity_count: number;
  first_observed_at: string | null;
  last_observed_at: string | null;
}

export interface DomainEvidenceResponse {
  items: DomainEvidenceView[];
  source_summary: DomainEvidenceSourceSummary[];
}
