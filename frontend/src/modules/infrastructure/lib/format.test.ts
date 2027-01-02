import { assessmentLabel, categoryLabel, formatDateTime, formatScore, formatTtl, levelLabel, severityLabel, severityRank, sourceLabel, statusLabel } from "./format.ts";

describe("format", () => {
  it("formats scores in English and uses a dash for null (not zero)", () => {
    expect(formatScore(7.5)).toBe("7.5");
    expect(formatScore(16.75)).toBe("16.75");   // The backend returns two decimal places; cards and breakdowns stay consistent.
    expect(formatScore(10)).toBe("10");
    expect(formatScore(0)).toBe("0");
    expect(formatScore(null)).toBe("—");
    expect(formatScore(undefined)).toBe("—");
    expect(formatScore(Number.NaN)).toBe("—");
  });
  it("uses English labels while preserving unknown values and dashes for empty values", () => {
    expect(severityLabel("critical")).toBe("Critical");
    expect(categoryLabel("anomaly")).toBe("Change over time");
    expect(statusLabel("running")).toBe("Running");
    expect(assessmentLabel("not_assessable")).toBe("Not assessable");
    expect(levelLabel("not_assessed")).toBe("Not assessable");
    expect(sourceLabel("team_cymru_dns")).toBe("Team Cymru (IP→ASN)");
    expect(severityLabel("unknown-severity")).toBe("unknown-severity");
    expect(severityLabel(null)).toBe("—");
  });
  it("orders severity levels", () => {
    expect(severityRank("critical")).toBeGreaterThan(severityRank("low"));
    expect(severityRank("info")).toBe(0);
    expect(severityRank("unknown-severity")).toBe(-1);
  });
  it("formats dates and TTL values", () => {
    const s = formatDateTime("2026-12-12T10:00:00+00:00", "UTC");
    expect(s).toMatch(/2026/);
    expect(s).toMatch(/10:00/);
    expect(formatDateTime(null)).toBe("—");
    expect(formatDateTime("bozuk")).toBe("bozuk");
    expect(formatTtl(300)).toBe("300 sec");
    expect(formatTtl(null)).toBe("—");
  });
});
