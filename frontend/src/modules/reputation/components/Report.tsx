import { findingText } from "./findingText";
import { useState } from "react";
import type { EvidenceItem, Severity } from "../../../types/integration";
import type { ReputationBaselineComparison, ReputationResponse } from "../types/api";

const severity: Record<Severity, string> = {
  info: "Bilgi", low: "Düşük", medium: "Orta", high: "Yüksek", critical: "Kritik",
};
const labels = { success: "Toplama tamamlandı", partial: "Kısmi toplama", failed: "Toplama başarısız" };
const sources = new Map([
  ["virustotal", "VirusTotal"], ["urlhaus", "URLhaus"], ["abuseipdb", "AbuseIPDB"],
  ["openphish", "OpenPhish"], ["alienvault_otx", "AlienVault OTX"],
  ["reputation_history", "Geçmiş karşılaştırması"], ["reputation_collection", "Veri toplama"],
]);
const verdicts = new Map([["malicious", "Zararlı"], ["suspicious", "Şüpheli"], ["harmless", "Zararsız"], ["unknown", "Bilinmiyor"]]);
const categories = new Map([["phishing", "Oltalama"], ["malware", "Zararlı yazılım"], ["blacklist", "Kara liste"]]);
const number = new Intl.NumberFormat("tr-TR", { maximumFractionDigits: 2 });
function date(value: string) {
  const when = new Date(value);
  return Number.isFinite(when.getTime()) ? when.toLocaleString("tr-TR", { timeZone: "UTC" }) + " UTC" : "—";
}
function display(value: string) {
  return value.replace(/(https?:\/\/)[^/\s]*@/gi, "$1").replace(/[?#][^\s]*/g, "…");
}

function Evidence({ item }: { item: EvidenceItem }) {
  const raw = item.raw;
  const verdict = typeof raw?.verdict === "string" && verdicts.get(raw.verdict);
  const category = typeof raw?.indicator_category === "string" && categories.get(raw.indicator_category);
  const omitted = raw?.omitted_count;
  return (
    <li>
      <div className="rep-row">
        <strong>{sources.get(item.source) ?? "Diğer kaynak"}</strong>
        <time>{date(item.observed_at)}</time>
      </div>
      {verdict ? <p>Kaynak kararı · {verdict}</p>
        : category && typeof raw?.value === "string" ? <p>{category} · {display(raw.value)}</p>
        : typeof omitted === "number" ? <p>{omitted} ek kanıt özete dahil edilmedi.</p>
        : item.source === "reputation_collection" && raw?.collection_status === "partial" ? <p>Kısmi veri toplama</p>
        : <p>{display(item.description)}</p>}
    </li>
  );
}

function Score({ value, risk = false }: { value: number | null; risk?: boolean }) {
  return (
    <div className="rep-metric">
      <span className="rep-caption">{risk ? "RİSK PUANI" : "ANALİZ GÜVENİLİRLİĞİ"}</span>
      <strong>{value === null ? "Hesaplanamadı" : <>{number.format(value)} <small>/ 100</small></>}</strong>
      <div className="rep-track" aria-hidden="true">{value !== null && <i style={{ width: value + "%", background: risk ? "var(--warning)" : "var(--cyan)" }} />}</div>
      <p>{risk ? "Yüksek puan, daha fazla risk gösterir." : "Veri kalitesini gösterir. Adresin güvenliğini ölçmez."}</p>
    </div>
  );
}

export function Report({
  data,
  baseline,
  baselineLoading = false,
  baselineError = "",
}: {
  data: ReputationResponse;
  baseline: ReputationBaselineComparison | null;
  baselineLoading?: boolean;
  baselineError?: string;
}) {
  const [source, setSource] = useState("");
  const [level, setLevel] = useState("");
  const { module_result: result, collection_status: status } = data;
  const items = result.findings.flatMap(f => f.evidence);
  const names = Array.from(new Set(items.map(e => e.source))).filter(s => sources.has(s)).sort();
  const shown = result.findings.filter(f => (!level || f.severity === level) &&
    (!source || f.evidence.some(e => e.source === source)));
  return (
    <section className="rep-report" aria-label="İtibar raporu">
      <header className="rep-row">
        <div>
          <div className="rep-caption">İTİBAR RAPORU</div>
          <h2>{display(result.entity)}</h2>
          <time>{date(data.collected_at)}</time>
        </div>
        <span className={"rep-badge rep-" + status} role="status">{labels[status]}</span>
      </header>
      {status === "partial" && <p className="rep-note">Bazı kaynaklardan yanıt alınamadı. Puanlar elde edilen verilere dayanıyor.</p>}
      {status === "failed" && <p className="rep-note rep-error">Kullanılabilir veri alınamadı. Risk bilinmiyor. Daha sonra tekrar deneyin.</p>}
      {data.persistence_status === "saved" && <p className="rep-note">Bu sonuç analiz geçmişine kaydedildi.</p>}
      {data.persistence_status === "failed" && <p className="rep-note rep-error">Analiz sonucu üretildi ancak kalıcı geçmişe kaydedilemedi.</p>}
      <div className="rep-metrics">
        <Score value={result.risk_score} risk />
        <Score value={result.confidence_score} />
        <div className="rep-metric">
          <div className="rep-caption">BULGU / KANIT</div>
          <strong>{result.findings.length} <small>bulgu</small> · {items.length} <small>kayıt</small></strong>
          <p>Yalnızca raporda yer alan kanıt kayıtları sayılır.</p>
        </div>
      </div>
      <section className="rep-history-comparison" aria-label="Geçmiş karşılaştırması">
        <div className="rep-caption">ÖNCEKİ ANALİZLE KARŞILAŞTIRMA</div>
        {baselineLoading && <p role="status">Önceki analiz yükleniyor…</p>}
        {!baselineLoading && baselineError && <p className="rep-history-muted">{baselineError}</p>}
        {!baselineLoading && !baselineError && data.persistence_status !== "saved" && (
          <p className="rep-history-muted">Bu sonuç geçmişe kaydedilmediği için karşılaştırılamıyor.</p>
        )}
        {!baselineLoading && !baselineError && data.persistence_status === "saved" && baseline?.status === "no_baseline" && (
          <p className="rep-history-muted">Bu hedef için karşılaştırılabilir önceki bir kayıt yok. Bu analiz başlangıç noktası olabilir.</p>
        )}
        {!baselineLoading && !baselineError && baseline?.status === "comparable" && (
          <div className="rep-history-values">
            <div>
              <span>Önceki risk</span>
              <strong>{baseline.previous_risk_score === null ? "—" : number.format(baseline.previous_risk_score) + " / 100"}</strong>
              {baseline.previous_analyzed_at && <time>{date(baseline.previous_analyzed_at)}</time>}
            </div>
            <div>
              <span>Risk değişimi</span>
              <strong className={
                baseline.risk_score_delta !== null && baseline.risk_score_delta > 0
                  ? "rep-history-up"
                  : baseline.risk_score_delta !== null && baseline.risk_score_delta < 0
                    ? "rep-history-down"
                    : ""
              }>
                {baseline.risk_score_delta === null ? "—" :
                  (baseline.risk_score_delta > 0 ? "+" : "") + number.format(baseline.risk_score_delta) + " puan"}
              </strong>
              <small>
                {baseline.risk_score_delta !== null && baseline.risk_score_delta > 0
                  ? "Risk arttı"
                  : baseline.risk_score_delta !== null && baseline.risk_score_delta < 0
                    ? "Risk azaldı"
                    : "Değişim yok"}
              </small>
            </div>
            {baseline.confidence_score_delta !== null && (
              <div>
                <span>Confidence değişimi</span>
                <strong>{(baseline.confidence_score_delta > 0 ? "+" : "") + number.format(baseline.confidence_score_delta) + " puan"}</strong>
              </div>
            )}
          </div>
        )}
        {!baselineLoading && baseline?.status === "version_mismatch" && (
          <p className="rep-history-muted">Önceki kayıt var ancak analiz kuralı veya skor motoru sürümü değişmiş. Farklı sürümler karşılaştırılmadı.</p>
        )}
        {!baselineLoading && baseline?.status === "insufficient_data" && (
          <p className="rep-history-muted">Önceki kayıt mevcut ancak iki analiz de başarılı ve yeterli veriyle tamamlanmadığı için skor değişimi hesaplanmadı.</p>
        )}
      </section>
      <div className="rep-row rep-filters">
        <h3>Bulgular ve kanıtlar ({shown.length})</h3>
        {result.findings.length > 0 && <div>
          <select aria-label="Bulgu önem düzeyi" value={level} onChange={e => setLevel(e.target.value)}>
            <option value="">Tüm düzeyler</option>
            {Object.entries(severity).map(([key, label]) => <option key={key} value={key}>{label}</option>)}
          </select>
          <select aria-label="Kanıt kaynağı" value={source} onChange={e => setSource(e.target.value)}>
            <option value="">Tüm kaynaklar</option>
            {names.map(n => <option key={n} value={n}>{sources.get(n)}</option>)}
          </select>
        </div>}
      </div>
      {!shown.length && <p>{result.findings.length ? "Bu filtrelere uyan bulgu yok." : "Bu analizde bildirilen bulgu yok."}</p>}
      {shown.map((f, index) => {
        const copy = findingText.get(f.code);
        const contribution = f.evidence[0]?.raw?.risk_contribution;
        const scored = contribution && typeof contribution === "object" &&
          "included" in contribution && typeof contribution.included === "boolean"
          ? contribution.included : null;
        const evidence = f.evidence.filter(e => !source || e.source === source);
        return (
          <details className="rep-finding" key={f.code + index + source + level}>
            <summary>
              <span className={"rep-badge rep-" + f.severity}>{severity[f.severity]}</span>
              <strong>{f.is_anomaly && "Anomali · "}{copy?.[0] ?? display(f.title)}</strong>
              <span>{evidence.length} kanıt</span>
            </summary>
            <p>{copy?.[1] ?? display(f.rationale)}</p>
            {scored !== null && <p>{scored ? "Risk hesabına dahil edildi." : "Risk hesabına ayrıca eklenmedi."}</p>}
            {copy && <details className="rep-tech"><summary>Teknik gerekçe</summary><p>{display(f.rationale)}</p></details>}
            <ul>{evidence.map((item, i) => <Evidence key={i} item={item} />)}</ul>
          </details>
        );
      })}
      <p className="rep-hint">Düşük risk veya bulgu olmaması güvenliği garanti etmez. Kaynak listesi yalnızca gösterilen kanıtlara dayanır.</p>
    </section>
  );
}
