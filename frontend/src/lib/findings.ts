import type { Category, FindingView, Severity } from "../types/api.ts";
import { severityRank } from "./format.ts";

export interface FindingFilter {
  severity?: Severity | "";
  category?: Category | "";
  anomaliesOnly?: boolean;
  text?: string;
}

export function sortFindings(findings: FindingView[]): FindingView[] {
  return [...findings].sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || a.code.localeCompare(b.code));
}

export function filterFindings(findings: FindingView[], f: FindingFilter): FindingView[] {
  const q = (f.text ?? "").trim().toLocaleLowerCase("tr-TR");
  return sortFindings(findings).filter((x) =>
    (!f.severity || x.severity === f.severity) &&
    (!f.category || x.category === f.category) &&
    (!f.anomaliesOnly || x.is_anomaly) &&
    (!q || `${x.title} ${x.code} ${x.rationale}`.toLocaleLowerCase("tr-TR").includes(q)));
}

export function countBySeverity(findings: FindingView[]): Record<Severity, number> {
  const out: Record<Severity, number> = { info: 0, low: 0, medium: 0, high: 0, critical: 0 };
  for (const f of findings) out[f.severity] += 1;
  return out;
}

export function describeValue(v: unknown): string {
  if (v === null || v === undefined) return "—";
  if (typeof v === "string") return v;
  if (typeof v === "number" || typeof v === "boolean") return String(v);
  return JSON.stringify(v);
}
