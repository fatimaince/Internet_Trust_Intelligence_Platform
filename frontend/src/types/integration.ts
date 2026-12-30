// Reuse the existing module contract without moving its current consumers.
export type { EvidenceItem, Finding, ModuleResult, Severity } from "../modules/infrastructure/types/integration";
import type { ModuleResult } from "../modules/infrastructure/types/integration";

type UUID = string;
type Timestamp = string;
type ErrorCode =
  | "invalid_target" | "collection_failed" | "collection_partial" | "analysis_failed"
  | "timeout" | "unsupported_target" | "unavailable" | "storage_failed" | "storage_conflict";

export interface AssessmentCreateRequest {
  target: string;
  idempotency_key?: UUID | null;
}

export type AssessmentStatus = "pending" | "running" | "completed" | "partial" | "failed";
export type RunStatus = AssessmentStatus | "timed_out" | "skipped";

interface Timed {
  started_at: Timestamp | null;
  completed_at: Timestamp | null;
}

export interface AssessmentModuleRun extends Timed, Pick<ModuleResult, "module" | "risk_score" | "confidence_score"> {
  assessment_id: UUID;
  module_run_id: UUID;
  analysis_id: UUID | null;
  collection_ids: UUID[];
  execution_status: RunStatus;
  collection_status: "success" | "partial" | "failed" | null;
  persistence_status: "not_attempted" | "saved" | "failed" | "conflict";
  data_quality: "unknown" | "sufficient" | "partial" | "insufficient";
  score_model_version: string | null;
  finding_ids: UUID[];
  evidence_ids: UUID[];
  error_code: ErrorCode | null;
}

export interface TrustSummary {
  status: "not_calculated" | "not_assessable" | "calculated";
  risk_score: number | null;
  trust_score: number | null;
  confidence_score: number | null;
  score_model_version: string | null;
}

export interface AssessmentSummary extends Timed {
  assessment_id: UUID;
  target_type: "domain" | "url";
  display_target: string;
  status: AssessmentStatus;
  trust: TrustSummary;
  error_code: ErrorCode | null;
}

export interface AssessmentDetail extends AssessmentSummary {
  modules: AssessmentModuleRun[];
}
