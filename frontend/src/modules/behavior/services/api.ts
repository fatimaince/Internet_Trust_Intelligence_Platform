import { request } from "../../../services/api";
import type { BehaviorAnalyzeResponse } from "../types/api";

export const analyzeBehavior = (target: string, assessmentId?: string) => request<BehaviorAnalyzeResponse>(
  "/api/behavior/analyze",
  {
    method: "POST",
    body: JSON.stringify({ target, ...(assessmentId ? { assessment_id: assessmentId } : {}) }),
  },
);
