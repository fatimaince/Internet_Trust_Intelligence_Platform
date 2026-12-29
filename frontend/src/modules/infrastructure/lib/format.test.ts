import { assessmentLabel, categoryLabel, formatDateTime, formatScore, formatTtl, levelLabel, severityLabel, severityRank, sourceLabel, statusLabel } from "./format.ts";

describe("format", () => {
  it("skoru Türkçe biçimlendirir, null için tire verir (0 değil)", () => {
    expect(formatScore(7.5)).toBe("7,5");
    expect(formatScore(16.75)).toBe("16,75");   // backend iki ondalık hane üretir; kart ve döküm tutarlı kalır
    expect(formatScore(10)).toBe("10");
    expect(formatScore(0)).toBe("0");
    expect(formatScore(null)).toBe("—");
    expect(formatScore(undefined)).toBe("—");
    expect(formatScore(Number.NaN)).toBe("—");
  });
  it("etiketler Türkçe; bilinmeyen değer olduğu gibi, boş değer tire", () => {
    expect(severityLabel("critical")).toBe("Kritik");
    expect(categoryLabel("anomaly")).toBe("Zaman içindeki değişim");
    expect(statusLabel("running")).toBe("Çalışıyor");
    expect(assessmentLabel("not_assessable")).toBe("Değerlendirilemedi");
    expect(levelLabel("not_assessed")).toBe("Değerlendirilemedi");
    expect(sourceLabel("team_cymru_dns")).toBe("Team Cymru (IP→ASN)");
    expect(severityLabel("yeni")).toBe("yeni");
    expect(severityLabel(null)).toBe("—");
  });
  it("severity sıralaması", () => {
    expect(severityRank("critical")).toBeGreaterThan(severityRank("low"));
    expect(severityRank("info")).toBe(0);
    expect(severityRank("bilinmiyor")).toBe(-1);
  });
  it("tarih ve TTL", () => {
    const s = formatDateTime("2026-12-12T10:00:00+00:00", "UTC");
    expect(s).toMatch(/2026/);
    expect(s).toMatch(/10:00/);
    expect(formatDateTime(null)).toBe("—");
    expect(formatDateTime("bozuk")).toBe("bozuk");
    expect(formatTtl(300)).toBe("300 sn");
    expect(formatTtl(null)).toBe("—");
  });
});
