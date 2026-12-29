import type { Severity } from "../types/api.ts";

export const SEVERITY_ORDER: Severity[] = ["info", "low", "medium", "high", "critical"];

export function severityRank(s: string | null | undefined): number {
  return SEVERITY_ORDER.indexOf(s as Severity);
}

const SEVERITY_LABELS: Record<string, string> = {
  info: "Bilgi", low: "Düşük", medium: "Orta", high: "Yüksek", critical: "Kritik",
};
const CATEGORY_LABELS: Record<string, string> = {
  data_quality: "Veri toplama bilgisi", characteristic: "Altyapı özelliği", indicator: "Doğrulanması gereken işaret", anomaly: "Zaman içindeki değişim",
};
const STATUS_LABELS: Record<string, string> = {
  pending: "Sırada", running: "Çalışıyor", completed: "Tamamlandı", failed: "Başarısız",
};
const ASSESSMENT_LABELS: Record<string, string> = {
  assessed: "Değerlendirildi", partial: "Kısmi değerlendirme", not_assessable: "Değerlendirilemedi",
};
const LEVEL_LABELS: Record<string, string> = {
  low: "Düşük", medium: "Orta", high: "Yüksek", critical: "Kritik", not_assessed: "Değerlendirilemedi",
};
const SOURCE_LABELS: Record<string, string> = {
  dns: "DNS", team_cymru_dns: "Team Cymru (IP→ASN)", analysis_history: "Önceki analizler",
};
const LOOKUP_LABELS: Record<string, string> = {
  ok: "Bulundu", not_found: "Kayıt yok / sorgulanmadı", error: "Sorgu hatası",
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
  return new Intl.NumberFormat("tr-TR", { maximumFractionDigits: 2 }).format(score);
}

export function formatDateTime(iso: string | null | undefined, timeZone?: string): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return new Intl.DateTimeFormat("tr-TR", {
    day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit", timeZone,
  }).format(d);
}

export function formatTtl(ttl: number | null | undefined): string {
  if (ttl === null || ttl === undefined) return "—";
  return `${ttl} sn`;
}

const COMPONENT_LABELS: Record<string, string> = {
  dns_resolution: "Alan adının IP adresine çözümlenmesi", asn_coverage: "Ağ sağlayıcısı bilgilerinin bulunması", metadata_completeness: "Ağ kayıtlarındaki açıklayıcı bilgilerin tamlığı",
  data_integrity: "Toplanan kayıtların tutarlılığı", temporal_context: "Önceki analizle karşılaştırma", collection_completeness: "İstenen verilerin ne kadarının alınabildiği",
};
export const componentLabel = (s: string | null | undefined) => label(COMPONENT_LABELS, s);

const QUALITY_LABELS: Record<string, string> = {
  ips_received: "Alınan IP", ips_valid: "Geçerli IP", ips_invalid: "Geçersiz IP (atıldı)", duplicates_removed: "Yinelenen (kaldırıldı)",
  ips_non_global: "Global olmayan IP", asn_ok: "ASN bulunan", asn_not_found: "ASN bulunamayan/sorgulanmayan", asn_error: "ASN sorgu hatası",
  asn_with_missing_fields: "Eksik alanlı ASN kaydı", unique_asns: "Benzersiz ASN", unique_prefixes: "Benzersiz prefix",
  cleaning_issues: "Temizleme sorunları",
};
export const qualityLabel = (s: string) => label(QUALITY_LABELS, s);
export const QUALITY_KEYS = Object.keys(QUALITY_LABELS);
