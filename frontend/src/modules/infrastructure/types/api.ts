// Types aligned with the backend response schemas in docs/api.md.
export type Severity = "info" | "low" | "medium" | "high" | "critical";
export type Category = "data_quality" | "characteristic" | "indicator" | "anomaly";
export type AnalysisStatus = "pending" | "running" | "completed" | "failed";
export type AssessmentStatus = "assessed" | "partial" | "not_assessable";
export type EvidenceSource = "dns" | "team_cymru_dns" | "analysis_history";

export interface RiskView {
  score: number | null; // null = not assessable or not ready (NOT "safe")
  level: string | null;
  assessment_status: AssessmentStatus | null;
}
export interface ConfidenceView {
  score: number | null;
  level: string | null;
}

export interface RiskContribution {
  code: string;
  severity: Severity;
  category: Category;
  points: number;
  counted: boolean;
  marginal: number;
  group: string | null;
  note: string;
}
export interface ConfidenceComponent {
  name: string;
  weight: number;
  effective_weight: number;
  value: number | null;
  points: number;
  note: string;
}
export interface ScoreBreakdown {
  risk: { contributions: RiskContribution[]; notes: string[] };
  confidence: { components: ConfidenceComponent[]; caps_applied: string[]; uncapped_score: number };
  summary?: string;
}

export interface AnalysisView {
  id: string;
  domain: string;
  status: AnalysisStatus;
  created_at?: string | null;
  started_at?: string | null;
  completed_at?: string | null;
  error_message?: string | null;
  risk: RiskView;
  confidence: ConfidenceView;
  score_model_version?: string | null;
  summary?: string | null;
  data_quality?: Record<string, number> | null;
  links: Record<string, string>;
  score_breakdown?: ScoreBreakdown | null;
  features?: Record<string, unknown> | null;
}

export interface AnalyzeAccepted {
  analysis_id: string;
  domain: string;
  status: string;
  reused: boolean;
  links: Record<string, string>;
}

export interface FindingView {
  id: string;
  code: string;
  title: string;
  category: Category | null;
  severity: Severity;
  is_anomaly: boolean;
  rationale: string;
  entity: string | null;
  affected: unknown[];
  basis: { feature: string; value: unknown }[];
  details: Record<string, unknown>;
  rule_version?: string | null;
  created_at?: string | null;
}

export interface EvidenceView {
  id: string;
  finding_id: string | null;
  finding_code: string | null;
  source: EvidenceSource | null;
  entity: string;
  observed_at: string;
  collected_at?: string | null;
  description: string;
  severity: Severity;
  raw: Record<string, unknown> | null;
}
export interface SourceUsage {
  source_code: string;
  evidence_count: number;
  entity_count: number;
  first_observed_at: string | null;
  last_observed_at: string | null;
}
export interface EvidenceResponse {
  items: EvidenceView[];
  source_summary: SourceUsage[];
}

export interface NetworkAsn {
  lookup_status: "ok" | "not_found" | "error";
  asn: number | null;
  origin_asns: number[];
  asn_class: string | null;
  as_name: string | null;
  org_name: string | null;
  bgp_prefix: string | null;
  registry: string | null;
  registry_country_code: string | null; // registry location; NOT the physical location of the IP
  allocated_on: string | null;
  missing_fields: string[];
  flags: string[];
  error_message: string | null;
  collected_at: string | null;
}
export interface NetworkIp {
  ip: string;
  version: 4 | 6;
  record_type: string;
  ttl: number | null;
  address_category: string | null;
  flags: string[];
  collected_at: string | null;
  asn: NetworkAsn | null;
}

export interface ApiErrorBody {
  error: { code: string; message: string; details?: unknown };
}
