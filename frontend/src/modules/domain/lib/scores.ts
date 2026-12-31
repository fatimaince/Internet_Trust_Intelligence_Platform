export type TrustLevel = "high" | "moderate" | "low" | "unknown";

export function getTrustLevel(score: number | null): TrustLevel {
  if (score === null || !Number.isFinite(score)) return "unknown";

  if (score >= 75) return "high";
  if (score >= 40) return "moderate";

  return "low";
}

export function normalizeScore(score: number | null): number | null {
  if (score === null || !Number.isFinite(score)) return null;

  return Math.min(100, Math.max(0, Math.round(score)));
}
