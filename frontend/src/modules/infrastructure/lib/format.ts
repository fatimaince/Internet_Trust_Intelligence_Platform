import type { Severity } from "../types/api.ts";

export const SEVERITY_ORDER: Severity[] = ["info", "low", "medium", "high", "critical"];

export function severityRank(s: string | null | undefined): number {
  return SEVERITY_ORDER.indexOf(s as Severity);
}

const SEVERITY_LABELS: Record<string, string> = {
  info: "Info", low: "Low", medium: "Medium", high: "High", critical: "Critical",
};
const CATEGORY_LABELS: Record<string, string> = {
  data_quality: "Data collection information", characteristic: "Infrastructure characteristic", indicator: "Indicator to verify", anomaly: "Change over time",
};
const STATUS_LABELS: Record<string, string> = {
  pending: "Queued", running: "Running", completed: "Completed", failed: "Failed",
};
const ASSESSMENT_LABELS: Record<string, string> = {
  assessed: "Assessed", partial: "Partially assessed", not_assessable: "Not assessable",
};
const LEVEL_LABELS: Record<string, string> = {
  low: "Low", medium: "Medium", high: "High", critical: "Critical", not_assessed: "Not assessable",
};
const SOURCE_LABELS: Record<string, string> = {
  dns: "DNS", team_cymru_dns: "Team Cymru (IP→ASN)", analysis_history: "Previous scans",
};
const LOOKUP_LABELS: Record<string, string> = {
  ok: "Found", not_found: "No record / not queried", error: "Lookup error",
};

const label = (map: Record<string, string>, key: string | null | undefined): string =>
  key ? (map[key] ?? key) : "—";

export const severityLabel = (s: string | null | undefined) => label(SEVERITY_LABELS, s);
export const categoryLabel = (s: string | null | undefined) => label(CATEGORY_LABELS, s);
export const statusLabel = (s: string | null | undefined) => label(STATUS_LABELS, s);
export const assessmentLabel = (s: string | null | undefined) => label(ASSESSMENT_LABELS, s);
export const levelLabel = (s: string | null | undefined) => label(LEVEL_LABELS, s);
export const sourceLabel = (s: string | null | undefined) => label(SOURCE_LABELS, s);
export const lookupLabel = (s: string | null | undefined) => label(LOOKUP_LABELS, s);

export function formatScore(score: number | null | undefined): string {
  if (score === null || score === undefined || Number.isNaN(score)) return "—";
  return new Intl.NumberFormat("en-US", { maximumFractionDigits: 2 }).format(score);
}

export function formatDateTime(iso: string | null | undefined, timeZone?: string): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return new Intl.DateTimeFormat("en-US", {
    day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit", timeZone,
  }).format(d);
}

export function formatTtl(ttl: number | null | undefined): string {
  if (ttl === null || ttl === undefined) return "—";
  return `${ttl} sec`;
}

const COMPONENT_LABELS: Record<string, string> = {
  dns_resolution: "Domain resolution to IP address", asn_coverage: "Availability of network provider information", metadata_completeness: "Completeness of descriptive network registry information",
  data_integrity: "Consistency of collected records", temporal_context: "Comparison with previous scans", collection_completeness: "How much of the requested data could be retrieved",
};
export const componentLabel = (s: string | null | undefined) => label(COMPONENT_LABELS, s);

const QUALITY_LABELS: Record<string, string> = {
  ips_received: "IP addresses received", ips_valid: "Valid IP addresses", ips_invalid: "Invalid IP addresses (discarded)", duplicates_removed: "Duplicates (removed)",
  ips_non_global: "Non-global IP addresses", asn_ok: "ASN found", asn_not_found: "ASN not found / not queried", asn_error: "ASN lookup error",
  asn_with_missing_fields: "ASN record with missing fields", unique_asns: "Unique ASNs", unique_prefixes: "Unique prefixes",
  cleaning_issues: "Data cleaning issues",
};
export const qualityLabel = (s: string) => label(QUALITY_LABELS, s);
export const QUALITY_KEYS = Object.keys(QUALITY_LABELS);
