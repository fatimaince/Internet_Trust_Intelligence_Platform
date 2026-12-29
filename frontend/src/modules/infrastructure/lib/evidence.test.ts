import type { EvidenceView } from "../types/api.ts";
import { formatRaw, groupEvidence } from "./evidence.ts";

const e = (id: string, fid: string, code: string, severity: EvidenceView["severity"]): EvidenceView => ({
  id, finding_id: fid, finding_code: code, source: "dns", entity: "1.1.1.1", observed_at: "2026-12-12T10:00:00+00:00",
  description: "d", severity, raw: { a: 1 },
});

describe("evidence", () => {
  it("bulguya göre gruplar ve en yüksek severity'ye göre sıralar", () => {
    const g = groupEvidence([e("1", "f1", "NO_IPV6", "info"), e("2", "f2", "NON_GLOBAL", "low"), e("3", "f1", "NO_IPV6", "info"), e("4", "f2", "NON_GLOBAL", "info")]);
    expect(g.map((x) => x.findingCode)).toEqual(["NON_GLOBAL", "NO_IPV6"]);
    expect(g[0]?.items).toHaveLength(2);
    expect(g[0]?.topSeverity).toBe("low");
    expect(groupEvidence([])).toEqual([]);
  });
  it("ham veriyi biçimlendirir ve kırpar", () => {
    expect(formatRaw(null)).toBe("");
    expect(formatRaw({ a: 1 })).toBe('{\n  "a": 1\n}');
    expect(formatRaw({ x: "y".repeat(100) }, 20)).toMatch(/kırpıldı/);
  });
});
