import type { BehaviorAnalyzeResponse } from "../types/api";

export const formatDate = (value?: string | null) =>
  value ? new Date(value).toLocaleString("en-US") : "—";

export function hstsDuration(data: BehaviorAnalyzeResponse["normalized_data"]) {
  if (data.status_code == null || data.https_enabled == null) return "No data";
  if (!data.https_enabled) return "Not applicable over HTTP";
  const age = data.security_headers.hsts_max_age;
  if (age == null) return data.security_headers.hsts_header ? "No valid duration" : "Header not present";
  const seconds = Number(age);
  if (!Number.isSafeInteger(seconds)) return age + " sec";
  if (seconds === 0) return "0 sec (disabled)";
  const days = seconds / 86400;
  const suffix = Number.isInteger(days) ? ` · ${days.toLocaleString("en-US")} days` : "";
  return seconds.toLocaleString("en-US") + " sec" + suffix;
}

export function safeAddress(value: string) {
  return value.split(/[?#]/)[0].replace(/^(https?:\/\/)?[^/]*@/i, "$1");
}
