import { request } from "../../../services/api";
import type { ReputationHistorySummary, ReputationResponse } from "../types/api";

function validScore(value: unknown) {
  return value === null || (typeof value === "number" && Number.isFinite(value) && value >= 0 && value <= 100);
}

const persistenceStates = new Set(["not_attempted", "saved", "failed", "conflict"]);
function validIdentity(value: unknown) {
  return typeof value === "string" && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value);
}

export async function analyzeReputation(target: string, signal: AbortSignal, assessmentId?: string) {
  const data = await request<ReputationResponse>("/api/reputation/analyze", {
    method: "POST", signal,
    body: JSON.stringify({ target, ...(assessmentId ? { assessment_id: assessmentId } : {}) }),
  });
  const result = data?.module_result;
  if (result?.module !== "reputation" || typeof result.entity !== "string" ||
      !validIdentity(data.analysis_id) || !validIdentity(data.assessment_id) || !validIdentity(data.collection_id) ||
      typeof data.collected_at !== "string" || !Number.isFinite(Date.parse(data.collected_at)) ||
      typeof data.rules_version !== "string" || !data.rules_version.trim() ||
      typeof data.score_model_version !== "string" || !data.score_model_version.trim() ||
      !Array.isArray(data.sources) || !data.sources.every(s => typeof s === "string" && /^[a-z0-9_]{1,64}$/.test(s)) ||
      new Set(data.sources).size !== data.sources.length || !persistenceStates.has(data.persistence_status) ||
      !["success", "partial", "failed"].includes(data.collection_status) ||
      !validScore(result.risk_score) || !validScore(result.confidence_score) ||
      (data.collection_status === "failed" && (result.risk_score !== null || result.confidence_score !== 0)) ||
      !Array.isArray(result.findings) || !result.findings.every(f =>
        typeof f?.title === "string" && typeof f.rationale === "string" &&
        typeof f.code === "string" && Array.isArray(f.evidence) &&
        f.evidence.every(e => typeof e?.description === "string" && typeof e.source === "string")
      )) throw new Error("Invalid reputation response");
  return data;
}

// Preserve path and query case. The service remains authoritative for target policy.
export function prepareTarget(input: string) {
  const target = input.trim().split("#", 1)[0];
  if (!target || /[\s\\]/.test(target) || target.length > 2048) return null;
  if (!target.includes("://")) return /[/?@]/.test(target) ? null : target;
  try {
    const url = new URL(target);
    if (!/^https?:\/\//i.test(target) || target.split("/")[2].includes("@") || !url.hostname || url.username || url.password) return null;
    let query = url.search.slice(1);
    for (let i = 0; i < 4; i++) {
      for (const part of query.split(/[&;]/)) {
        const key = part.split("=", 1)[0].toLowerCase().replace(/[^a-z0-9]/g, "");
        if (/token|secret|password|passwd|session|signature|apikey|accesskey|privatekey|credential|authorization|cookie|bearer|csrf|jwt|^(key|pwd|pass|auth|sig|sid|code|oauth|authkey|authcode|clientkey|xamzcredential)$/.test(key)) return null;
      }
      const decoded = decodeURIComponent(query);
      if (decoded === query) return target;
      query = decoded;
    }
  } catch { return null; }
  return null;
}

export function getReputationHistory(
  target: string,
  limit = 1,
  signal?: AbortSignal,
) {
  const params = new URLSearchParams({
    target,
    limit: String(Math.min(100, Math.max(1, Math.trunc(limit)))),
  });
  return request<ReputationHistorySummary[]>(
    `/api/reputation/history?${params.toString()}`,
    { signal },
  );
}
