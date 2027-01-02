import type { BehaviorReport } from "../types/api";
import { hstsDuration } from "../lib/format";

function presence(value: boolean | null) {
  return value == null ? "—" : value ? "Mevcut" : "Yok";
}

export function HttpMetrics({ result }: { result: BehaviorReport }) {
  const data = result.normalized_data;
  const checks = result.confidence_checks;
  return (
    <div className="behavior-metrics-grid">
      <Metric label="HTTP STATUS" value={data.status_code == null ? "—" : String(data.status_code)} detail="Latest HTTP response" />
      <Metric label="RESPONSE TIME" value={data.response_time_seconds == null ? "—" : `${(data.response_time_seconds * 1000).toLocaleString("en-US", { maximumFractionDigits: 2 })} ms`} detail="Total measured time" />
      <Metric label="HTTPS" value={data.https_enabled == null ? "Unknown" : data.https_enabled ? "Enabled" : "Enabled değil"} detail="Encryption status of the latest connection" />
      <Metric label="REDIRECTS" value={(!data.redirect_count && (data.status_code == null || checks?.redirects === false)) ? "—" : String(data.redirect_count)} detail="Observed redirects" />
      <Metric label="HSTS" value={checks?.hsts === false ? "No data" : result.snapshot ? presence(result.has_hsts) : hstsDuration(result.normalized_data)}
        detail={result.snapshot ? "Enabled HSTS politikası" : "Duration for which the browser is instructed to use HTTPS"} />
      <Metric label="CSP (HTTP)" value={checks?.csp === false ? "—" : result.snapshot ? presence(result.has_csp) : data.status_code == null ? "—" : presence(Boolean(result.normalized_data.security_headers.csp_header))} detail="Only the response header is checked. HTML meta tags are out of scope." />
    </div>
  );
}

function Metric({ label, value, detail }: { label: string; value: string; detail: string }) {
  return <div className="behavior-metric"><small>{label}</small><strong>{value}</strong><span>{detail}</span></div>;
}
