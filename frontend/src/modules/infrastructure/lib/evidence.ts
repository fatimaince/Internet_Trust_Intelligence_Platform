import type { EvidenceView } from "../types/api.ts";
import { severityRank } from "./format.ts";

export interface EvidenceGroup {
  findingId: string | null;
  findingCode: string;
  topSeverity: string;
  items: EvidenceView[];
}

export function groupEvidence(items: EvidenceView[]): EvidenceGroup[] {
  const map = new Map<string, EvidenceGroup>();
  for (const e of items) {
    const key = e.finding_id ?? e.finding_code ?? "?";
    const g = map.get(key) ?? { findingId: e.finding_id, findingCode: e.finding_code ?? "—", topSeverity: e.severity, items: [] };
    g.items.push(e);
    if (severityRank(e.severity) > severityRank(g.topSeverity)) g.topSeverity = e.severity;
    map.set(key, g);
  }
  return [...map.values()].sort(
    (a, b) => severityRank(b.topSeverity) - severityRank(a.topSeverity) || a.findingCode.localeCompare(b.findingCode));
}

export function formatRaw(raw: Record<string, unknown> | null | undefined, max = 4000): string {
  if (!raw) return "";
  const text = JSON.stringify(raw, null, 2);
  return text.length > max ? `${text.slice(0, max)}\n… (truncated)` : text;
}
