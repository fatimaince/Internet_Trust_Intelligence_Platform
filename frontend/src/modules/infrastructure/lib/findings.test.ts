import type { FindingView } from "../types/api.ts";
import { countBySeverity, describeValue, filterFindings, sortFindings } from "./findings.ts";

const f = (code: string, severity: FindingView["severity"], category: FindingView["category"], extra: Partial<FindingView> = {}): FindingView => ({
  id: code, code, title: `Başlık ${code}`, category, severity, is_anomaly: category === "anomaly", rationale: `Gerekçe ${code}`,
  entity: "example.com", affected: [], basis: [], details: {}, ...extra,
});
const data = [f("B_INFO", "info", "characteristic"), f("A_LOW", "low", "indicator"), f("C_ANOM", "low", "anomaly"), f("D_INFO", "info", "data_quality", { title: "İstanbul çıkışı" })];

describe("findings", () => {
  it("severity azalan, sonra koda göre sıralar; girdiyi değiştirmez", () => {
    const copy = [...data];
    expect(sortFindings(data).map((x) => x.code)).toEqual(["A_LOW", "C_ANOM", "B_INFO", "D_INFO"]);
    expect(data).toEqual(copy);
  });
  it("filtreler", () => {
    expect(filterFindings(data, { severity: "low" }).map((x) => x.code)).toEqual(["A_LOW", "C_ANOM"]);
    expect(filterFindings(data, { category: "indicator" }).map((x) => x.code)).toEqual(["A_LOW"]);
    expect(filterFindings(data, { anomaliesOnly: true }).map((x) => x.code)).toEqual(["C_ANOM"]);
    expect(filterFindings(data, { severity: "", category: "" })).toHaveLength(4);
  });
  it("metin araması Türkçe büyük/küçük harf duyarsızdır", () => {
    expect(filterFindings(data, { text: "ISTANBUL" })).toHaveLength(0);
    expect(filterFindings(data, { text: "istanbul" }).map((x) => x.code)).toEqual(["D_INFO"]);
    expect(filterFindings(data, { text: "İSTANBUL" }).map((x) => x.code)).toEqual(["D_INFO"]);
    expect(filterFindings(data, { text: "gerekçe a_low" }).map((x) => x.code)).toEqual(["A_LOW"]);
  });
  it("sayımlar ve değer biçimi", () => {
    expect(countBySeverity(data)).toEqual({ info: 2, low: 2, medium: 0, high: 0, critical: 0 });
    expect(describeValue(null)).toBe("—");
    expect(describeValue(3)).toBe("3");
    expect(describeValue({ a: 1 })).toBe('{"a":1}');
    expect(describeValue("x")).toBe("x");
  });
});
