import type { BehaviorAnalyzeResponse } from "../types/api";

export const formatDate = (value?: string | null) =>
  value ? new Date(value).toLocaleString("tr-TR") : "—";

export function hstsDuration(data: BehaviorAnalyzeResponse["normalized_data"]) {
  if (data.status_code == null || data.https_enabled == null) return "Veri yok";
  if (!data.https_enabled) return "HTTP’de uygulanmaz";
  const age = data.security_headers.hsts_max_age;
  if (age == null) return data.security_headers.hsts_header ? "Geçerli süre yok" : "Başlık yok";
  const seconds = Number(age);
  if (!Number.isSafeInteger(seconds)) return age + " sn";
  if (seconds === 0) return "0 sn (devre dışı)";
  const days = seconds / 86400;
  const suffix = Number.isInteger(days) ? ` · ${days.toLocaleString("tr-TR")} gün` : "";
  return seconds.toLocaleString("tr-TR") + " sn" + suffix;
}

export function safeAddress(value: string) {
  return value.split(/[?#]/)[0].replace(/^(https?:\/\/)?[^/]*@/i, "$1");
}
