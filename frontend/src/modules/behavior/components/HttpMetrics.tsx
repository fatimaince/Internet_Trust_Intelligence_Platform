import type { BehaviorAnalyzeResponse } from "../types/api";
import { hstsDuration } from "../lib/format";

export function HttpMetrics({ result }: { result: BehaviorAnalyzeResponse }) {
  const data = result.normalized_data;
  return (
    <div className="behavior-metrics-grid">
      <Metric label="HTTP DURUMU" value={data.status_code == null ? "—" : String(data.status_code)} detail="Son HTTP yanıtı" />
      <Metric label="YANIT SÜRESİ" value={data.response_time_seconds == null ? "—" : `${(data.response_time_seconds * 1000).toLocaleString("tr-TR", { maximumFractionDigits: 2 })} ms`} detail="Ölçülen toplam süre" />
      <Metric label="HTTPS" value={data.https_enabled == null ? "Bilinmiyor" : data.https_enabled ? "Etkin" : "Etkin değil"} detail="Son bağlantının şifreleme durumu" />
      <Metric label="YÖNLENDİRME" value={data.status_code == null && !data.redirect_chain.length ? "—" : String(data.redirect_count)} detail="Gözlenen yönlendirme" />
      <Metric label="HSTS" value={hstsDuration(data)} detail="Tarayıcının HTTPS kullanacağı süre" />
      <Metric label="CSP" value={data.status_code == null ? "—" : data.security_headers.csp_header ? "Mevcut" : "Yok"} detail="Sayfanın yükleyebileceği kaynakları sınırlar" />
    </div>
  );
}

function Metric({ label, value, detail }: { label: string; value: string; detail: string }) {
  return <div className="behavior-metric"><small>{label}</small><strong>{value}</strong><span>{detail}</span></div>;
}
