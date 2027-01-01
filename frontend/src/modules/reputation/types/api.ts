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
