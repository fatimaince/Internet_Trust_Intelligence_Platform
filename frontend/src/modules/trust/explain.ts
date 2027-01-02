import type { AssessmentDetail, AssessmentModuleRun, TrustSummary } from "../../types/integration";

export type ModuleName = AssessmentModuleRun["module"];
export interface Contribution { module: ModuleName; risk: number; points: number }
export interface Blocker { module: ModuleName; reason: string }
export interface TrustExplanationData {
  /** null: contributions could not be verified or no unified score is available. */
  contributions: Contribution[] | null;
  /** Modules that block or make the unified score provisional. */
  blockers: Blocker[];
  provisional: boolean;
  /** The average that a serious Reputation risk replaced; otherwise null. */
  floorAverage: number | null;
}

const MODULES: ModuleName[] = ["domain", "infrastructure", "behavior", "reputation"];

// Mirrors backend/app/services/trust_engine.py. Unknown versions are not inferred.
const EQUAL: Record<ModuleName, number> = { domain: 0.25, infrastructure: 0.25, behavior: 0.25, reputation: 0.25 };
const PROVISIONAL = new Set(["1.1.0-provisional", "1.2.0-provisional"]);
const FLOOR = new Set(["1.2.0", "1.2.0-provisional"]);
const REPUTATION_FLOOR = 60;
const WEIGHTS = new Map(["1.0.0", "1.1.0", "1.2.0", ...PROVISIONAL].map(version => [version, EQUAL]));

export const isProvisional = (trust: TrustSummary) =>
  trust.status === "calculated" && PROVISIONAL.has(trust.score_model_version ?? "");

const round = (value: number) => Math.round(value * 100) / 100;

type Shares = Pick<TrustExplanationData, "contributions" | "floorAverage">;

function shares({ trust, modules }: AssessmentDetail): Shares {
  const unknown: Shares = { contributions: null, floorAverage: null };
  const weights = WEIGHTS.get(trust.score_model_version ?? "");
  if (trust.status !== "calculated" || trust.risk_score === null || !weights) return unknown;
  const used: { module: ModuleName; risk: number }[] = [];
  for (const module of MODULES) {
    const runs = modules.filter(item => item.module === module);
    if (runs.length !== 1) return unknown;
    const risk = runs[0].risk_score;
    if (risk !== null) used.push({ module, risk });
    else if (!isProvisional(trust)) return unknown;
  }
  // For provisional scores, weights are distributed only across modules with a risk value.
  const totalWeight = used.reduce((sum, row) => sum + weights[row.module], 0);
  if (!totalWeight) return unknown;
  const rows = used.map(row => ({ ...row, points: round(row.risk * weights[row.module] / totalWeight) }));
  // Hide contributions rather than showing an incorrect explanation if totals do not match.
  const total = used.reduce((sum, row) => sum + row.risk * weights[row.module], 0) / totalWeight;
  if (Math.abs(total - trust.risk_score) <= 0.01) {
    return { contributions: rows.sort((a, b) => b.points - a.points), floorAverage: null };
  }
  const reputation = used.find(row => row.module === "reputation")?.risk ?? 0;
  const floored = FLOOR.has(trust.score_model_version ?? "") && reputation >= REPUTATION_FLOOR
    && reputation > total && Math.abs(reputation - trust.risk_score) <= 0.01;
  return floored ? { contributions: null, floorAverage: round(total) } : unknown;
}

function blockReason(run: AssessmentModuleRun): string | null {
  const status = run.execution_status;
  if (status === "pending" || status === "running") return "Analysis has not completed yet.";
  if (status === "timed_out" || run.error_code === "timeout") return "Analysis did not complete in time.";
  if (status === "skipped") return "The module could not be run right now.";
  if (run.error_code === "invalid_target" || run.error_code === "unsupported_target") {
    return "This target is not supported by the module.";
  }
  if (run.collection_status === "failed") return "Required data could not be collected.";
  if (status === "failed") return "An error occurred during analysis.";
  if (status === "partial" || run.collection_status === "partial" || run.data_quality === "partial") {
    return "Some of the data could not be collected.";
  }
  if (run.risk_score === null) return "There is not enough evidence to calculate a risk score.";
  if (run.collection_status !== "success" || run.data_quality !== "sufficient") {
    return "Data sufficiency could not be verified.";
  }
  return null;
}

export function explainTrust(detail: AssessmentDetail): TrustExplanationData {
  const provisional = isProvisional(detail.trust);
  if (detail.trust.status === "calculated" && !provisional) {
    return { ...shares(detail), blockers: [], provisional };
  }
  const blockers: Blocker[] = [];
  for (const module of MODULES) {
    const run = detail.modules.find(item => item.module === module);
    const reason = run ? blockReason(run) : "No result was recorded for this module in this assessment.";
    if (reason) blockers.push({ module, reason });
  }
  return { ...shares(detail), blockers, provisional };
}
