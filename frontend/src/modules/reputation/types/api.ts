import type { ModuleResult } from "../../../types/integration";

export interface ReputationResponse {
  assessment_id: string;
  collection_id: string;
  collected_at: string;
  score_model_version: string;
  collection_status: "success" | "partial" | "failed";
  persistence_status: "not_attempted";
  error_code: "collection_partial" | "collection_failed" | null;
  module_result: ModuleResult & { module: "reputation" };
}
