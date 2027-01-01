import { request } from "../../../services/api";
import type { AssessmentDetail, AssessmentSummary } from "../../../types/integration";

export function createAssessment(
  target: string,
  idempotencyKey: string,
  signal?: AbortSignal,
) {
  return request<AssessmentDetail>("/api/assessments", {
    method: "POST",
    signal,
    body: JSON.stringify({ target, idempotency_key: idempotencyKey }),
  });
}

export function listAssessmentHistory(limit = 20) {
  const bounded = Math.min(100, Math.max(1, Math.trunc(limit)));
  return request<AssessmentSummary[]>(`/api/assessments?limit=${bounded}`);
}

export function getAssessmentDetail(assessmentId: string) {
  return request<AssessmentDetail>(`/api/assessments/${encodeURIComponent(assessmentId)}`);
}
