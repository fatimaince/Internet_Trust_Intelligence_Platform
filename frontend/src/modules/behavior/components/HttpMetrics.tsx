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
      <Metric label="HTTP DURUMU" value={data.status_code == null ? "—" : String(data.status_code)} detail="Son HTTP yanıtı" />
      <Metric label="YANIT SÜRESİ" value={data.response_time_seconds == null ? "—" : `${(data.response_time_seconds * 1000).toLocaleString("tr-TR", { maximumFractionDigits: 2 })} ms`} detail="Ölçülen toplam süre" />
      <Metric label="HTTPS" value={data.https_enabled == null ? "Bilinmiyor" : data.https_enabled ? "Etkin" : "Etkin değil"} detail="Son bağlantının şifreleme durumu" />
      <Metric label="YÖNLENDİRME" value={(!data.redirect_count && (data.status_code == null || checks?.redirects === false)) ? "—" : String(data.redirect_count)} detail="Gözlenen yönlendirme" />
      <Metric label="HSTS" value={checks?.hsts === false ? "Veri yok" : result.snapshot ? presence(result.has_hsts) : hstsDuration(result.normalized_data)}
        detail={result.snapshot ? "Etkin HSTS politikası" : "Tarayıcının HTTPS kullanacağı süre"} />
      <Metric label="CSP (HTTP)" value={checks?.csp === false ? "—" : result.snapshot ? presence(result.has_csp) : data.status_code == null ? "—" : presence(Boolean(result.normalized_data.security_headers.csp_header))} detail="Yalnızca yanıt başlığı kontrol edilir. HTML meta etiketi kapsam dışıdır." />
    </div>
  );
}

function Metric({ label, value, detail }: { label: string; value: string; detail: string }) {
  return <div className="behavior-metric"><small>{label}</small><strong>{value}</strong><span>{detail}</span></div>;
}
