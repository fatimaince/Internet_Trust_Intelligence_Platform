import type { ModuleResult } from "../../../types/integration";

export type PersistenceStatus = "not_attempted" | "saved" | "failed" | "conflict";

export interface ReputationResponse {
  analysis_id: string;
  assessment_id: string;
  collection_id: string;
  collected_at: string;
  rules_version: string;
  score_model_version: string;
  sources: string[];
  collection_status: "success" | "partial" | "failed";
  persistence_status: PersistenceStatus;
  error_code: "collection_partial" | "collection_failed" | null;
  module_result: ModuleResult & { module: "reputation" };
}

export interface ReputationBaselineComparison {
  status: "not_requested" | "no_baseline" | "comparable" | "insufficient_data" | "version_mismatch";
  previous_analysis_id: string | null;
  previous_analyzed_at: string | null;
  previous_risk_score: number | null;
  risk_score_delta: number | null;
  previous_confidence_score: number | null;
  confidence_score_delta: number | null;
}

export interface ReputationHistorySummary {
  analysis_id: string;
  assessment_id: string;
  collection_id: string;
  target_type: "domain" | "url" | "ip";
  display_target: string;
  collection_status: "success" | "partial" | "failed";
  rules_version: string;
  score_model_version: string;
  risk_score: number | null;
  confidence_score: number;
  collected_at: string;
  analyzed_at: string;
  baseline_comparison: ReputationBaselineComparison;
}
