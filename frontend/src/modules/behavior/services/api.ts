import { request } from "../../../services/api";
import type { BehaviorAnalyzeResponse, BehaviorLookup, SavedBehaviorResponse } from "../types/api";

export const analyzeBehavior = (target: string, assessmentId?: string) => request<BehaviorAnalyzeResponse>(
  "/api/behavior/analyze",
  {
    method: "POST",
    body: JSON.stringify({ target, ...(assessmentId ? { assessment_id: assessmentId } : {}) }),
  },
);

export const getSavedBehavior = (key: BehaviorLookup, id: string) =>
  request<SavedBehaviorResponse>(`/api/behavior/analyses?${new URLSearchParams({ [key]: id })}`, {
    cache: "no-store",
  });
