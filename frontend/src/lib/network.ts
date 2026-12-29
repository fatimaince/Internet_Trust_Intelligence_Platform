import type { NetworkIp } from "../types/api.ts";

export interface NetworkSummary {
  total: number; v4: number; v6: number; withAsn: number; notFound: number; errors: number; uniqueAsns: number[];
}

export function summarizeNetwork(rows: NetworkIp[]): NetworkSummary {
  const asns = new Set<number>();
  const s: NetworkSummary = { total: rows.length, v4: 0, v6: 0, withAsn: 0, notFound: 0, errors: 0, uniqueAsns: [] };
  for (const r of rows) {
    if (r.version === 4) s.v4 += 1; else s.v6 += 1;
    const st = r.asn?.lookup_status;
    if (st === "ok") { s.withAsn += 1; (r.asn?.origin_asns ?? []).forEach((n) => asns.add(n)); }
    else if (st === "not_found") s.notFound += 1;
    else if (st === "error") s.errors += 1;
  }
  s.uniqueAsns = [...asns].sort((a, b) => a - b);
  return s;
}
