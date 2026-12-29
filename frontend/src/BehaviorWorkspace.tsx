import { FormEvent, useState } from "react";
import { analyzeBehavior, type BehaviorAnalyzeResponse } from "./services/api";
import "./BehaviorWorkspace.css";

const severityLabels: Record<string, string> = {
  info: "Bilgi",
  low: "Düşük",
  medium: "Orta",
  high: "Yüksek",
  critical: "Kritik",
};

const collectionLabels: Record<string, string> = {
  success: "Toplama tamamlandı",
  partial: "Kısmi toplama",
  failed: "HTTP yanıtı alınamadı",
};

const formatDate = (value?: string | null) =>
  value ? new Date(value).toLocaleString("tr-TR") : "—";

const storageLabels = {
  saved: "Veritabanına kaydedildi",
  failed: "Kayıt doğrulanamadı",
  conflict: "Kimlik çakışması nedeniyle kaydedilmedi",
  not_attempted: "Kayıt denenmedi",
};

const categoryLabels = {
  characteristic: "Gözlem", anomaly: "Anomali", indicator: "Gösterge", data_quality: "Veri kalitesi",
};

const riskReasons: Record<string, string> = {
  HTTPS_REDIRECT_DOWNGRADE: "Yönlendirme sırasında şifreli bağlantıdan HTTP’ye geçildi.",
  HTTPS_NOT_USED: "Son yanıt şifrelenmeden iletildi.",
  HSTS_NOT_EFFECTIVE: "Tarayıcı sonraki ziyaretlerde HTTPS kullanmaya zorlanmıyor.",
  CSP_MISSING: "Sayfanın yükleyebileceği kodları sınırlayan CSP başlığı bulunamadı.",
};

function hstsDuration(data: BehaviorAnalyzeResponse["normalized_data"]) {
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

function safeAddress(value: string) {
  return value.split(/[?#]/)[0].replace(/^(https?:\/\/)?[^/]*@/i, "$1");
}

export default function BehaviorWorkspace({ initialTarget = "" }: { initialTarget?: string }) {
  const [target, setTarget] = useState(initialTarget);
  const [result, setResult] = useState<BehaviorAnalyzeResponse | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const value = target.trim();
    if (!value || busy) return;

    try {
      const url = new URL(value.includes("://") ? value : "https://" + value);
      if (!["http:", "https:"].includes(url.protocol) || url.username || url.password || url.port) {
        throw new Error();
      }
    } catch {
      setResult(null);
      setError("Bir alan adı veya standart portta, kullanıcı bilgisi içermeyen HTTP(S) adresi girin.");
      return;
    }
    setBusy(true);
    setError("");
    setResult(null);
    try {
      setResult(await analyzeBehavior(value));
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Behavior analizi tamamlanamadı.");
    } finally {
      setBusy(false);
    }
  };

  const contributions = Object.entries(result?.risk_contributions ?? {});
  const data = result?.normalized_data;
  const findings = result?.analysis.findings ?? [];

  return (
    <section className="behavior-workspace" aria-labelledby="behavior-heading">
      <div className="behavior-workspace-kicker"><span /> WEB SIGNALS / MODULE 03</div>
      <div className="behavior-workspace-heading">
        <div>
          <h1 id="behavior-heading">Behavior <span>Analysis</span></h1>
          <p>HTTP yanıtlarını, yönlendirmeleri ve tarayıcı güvenlik başlıklarını açıklanabilir teknik bulgularla inceleyin.</p>
        </div>
        <div className="behavior-module-mark" aria-hidden="true">HTTP<span>03</span></div>
      </div>

      <form className="behavior-search" onSubmit={submit}>
        <label htmlFor="behavior-target">
          <small>ANALİZ EDİLECEK URL VEYA DOMAIN</small>
          <input
            id="behavior-target"
            maxLength={2048}
            disabled={busy}
            value={target}
            onChange={(event) => setTarget(event.target.value)}
            placeholder="https://example.com"
            aria-label="Analiz edilecek URL veya domain"
            autoComplete="url"
            spellCheck={false}
          />
        </label>
        <button type="submit" disabled={busy || !target.trim()}>
          {busy ? <><span className="behavior-button-spinner" /> Analiz ediliyor</> : <>HTTP davranışını analiz et <span>↗</span></>}
        </button>
      </form>
      <p className="behavior-search-hint">Yalnızca HTTP(S) ve genel internete açık hedefler desteklenir. Yerel ağ ve özel IP hedefleri güvenlik amacıyla reddedilir.</p>

      {busy && <div className="behavior-inline-state" role="status"><span className="behavior-loading-orbit" /> Güvenli HTTP toplama ve analiz sürüyor…</div>}
      {error && <div className="behavior-inline-error" role="alert"><strong>Analiz tamamlanamadı</strong><span>{error}</span></div>}

      {!result && !busy && !error && (
        <div className="behavior-empty-state">
          <div className="behavior-empty-icon">↗</div>
          <div><strong>Web davranışı analizini başlatın</strong><p>Bir URL veya domain girin. HTTP durumu, HTTPS, HSTS, CSP, yanıt süresi ve yönlendirme zinciri değerlendirilsin.</p></div>
        </div>
      )}

      {result && data && (
        <div className="behavior-report" aria-live="polite">
          <div className="behavior-report-header">
            <div><div className="behavior-overline">DAVRANIŞ RAPORU</div><h2>{safeAddress(result.target)}</h2><p>Gözlem: {formatDate(result.analysis.observed_at)} <span>·</span> Analiz: {formatDate(result.analysis.analyzed_at)}</p></div>
            <span className={`behavior-collection-status ${result.collection_status}`}>{collectionLabels[result.collection_status]}</span>
          </div>

          <section className="behavior-panel behavior-summary" aria-label="Analiz özeti">
            <div>
              <div className="behavior-overline">HTTP RİSKİ</div>
              {result.risk_score == null ? (
                <><strong>Değerlendirilemedi</strong><p>Puan hesaplamak için yeterli veri yok.</p></>
              ) : (
                <>
                  <strong className="behavior-score">{result.risk_score} <small>/ 100</small></strong>
                  <p>Puan yükseldikçe gözlenen HTTP riski artar. Bu puan bir güvenlik yüzdesi değildir.</p>
                  {contributions.length > 0 && (
                    <ul className="behavior-contributions" aria-label="Risk puanına katkılar">
                      {contributions.map(([code, points]) => (
                        <li key={code}><b>+{points} puan</b>
                          <span>{riskReasons[code] ?? findings.find(item => item.code === code)?.title ?? code}</span>
                        </li>
                      ))}
                    </ul>
                  )}
                </>
              )}
            </div>
            <div>
              <div className="behavior-overline">VERİTABANI</div>
              <strong className={result.persistence_status === "saved" ? "saved" : ""}>
                {result.persistence_status ? storageLabels[result.persistence_status] : "Kayıt durumu bilinmiyor"}
              </strong>
              {result.persistence_status === "failed" && <p>Sonucu bu ekranda inceleyebilirsiniz. Geçmişte görünmeyebilir.</p>}
              {result.persistence_status === "conflict" && <p>Mevcut kayıt korundu.</p>}
            </div>
          </section>
          {result.collection_error && <div className="behavior-collection-note">Hedefin herkese açık bir web adresi olduğunu kontrol edin. Eksik ölçümler değerlendirmeye alınmadı.</div>}

          <div className="behavior-metrics-grid">
            <Metric label="HTTP DURUMU" value={data.status_code == null ? "—" : String(data.status_code)} detail="Son HTTP yanıtı" />
            <Metric label="YANIT SÜRESİ" value={data.response_time_seconds == null ? "—" : `${(data.response_time_seconds * 1000).toLocaleString("tr-TR", { maximumFractionDigits: 2 })} ms`} detail="Ölçülen toplam süre" />
            <Metric label="HTTPS" value={data.https_enabled == null ? "Bilinmiyor" : data.https_enabled ? "Etkin" : "Etkin değil"} detail="Son bağlantının şifreleme durumu" />
            <Metric label="YÖNLENDİRME" value={data.status_code == null && !data.redirect_chain.length ? "—" : String(data.redirect_count)} detail="Gözlenen yönlendirme" />
            <Metric label="HSTS" value={hstsDuration(data)} detail="Tarayıcının HTTPS kullanacağı süre" />
            <Metric label="CSP" value={data.status_code == null ? "—" : data.security_headers.csp_header ? "Mevcut" : "Yok"} detail="Sayfanın yükleyebileceği kaynakları sınırlar" />
          </div>

          <div className={data.redirect_chain.length ? "behavior-detail-grid" : ""}>
            <section className="behavior-panel">
              <div className="behavior-overline">HTTP YANITI</div><h3>Yanıt bilgileri</h3>
              <dl className="behavior-definition-list">
                <dt>Content-Type</dt><dd>{data.content_type?.canonical ?? "Alınamadı"}</dd>
                <dt>Sayfa başlığı</dt><dd>{data.status_code == null ? "—" : data.page_title || "Bulunamadı"}</dd>
              </dl>
              <details className="behavior-technical">
                <summary>Teknik ayrıntılar</summary>
                <dl className="behavior-definition-list">
                  <dt>Kural sürümü</dt><dd>{result.analysis.rules_version}</dd>
                  <dt>İncelenen kural</dt><dd>{result.analysis.rules_evaluated.length}</dd>
                  {result.analysis_id && <><dt>Analiz kimliği</dt><dd className="behavior-id">{result.analysis_id}</dd></>}
                  <dt>Collection ID</dt><dd className="behavior-id">{result.collection_id}</dd>
                  <dt>Assessment ID</dt><dd className="behavior-id">{result.assessment_id}</dd>
                </dl>
              </details>
            </section>
            {data.redirect_chain.length > 0 && <section className="behavior-panel">
              <div className="behavior-overline">BAĞLANTI AKIŞI</div><h3>Yönlendirme zinciri</h3>
                <ol className="behavior-redirect-list">
                  {data.redirect_chain.map((item, index) => (
                    <li key={`${item.from}-${index}`}><span>{item.status_code}</span><div><strong>{safeAddress(item.from)}</strong><small>→ {safeAddress(item.to)}</small></div></li>
                  ))}
                </ol>
            </section>}
          </div>

          <section className="behavior-panel behavior-findings-panel">
            <div className="behavior-findings-heading"><div><div className="behavior-overline">KURAL SONUÇLARI</div><h3>Analiz bulguları</h3></div><span>{findings.length} bulgu</span></div>
            {findings.length ? (
              <div className="behavior-findings-list">
                {findings.map((finding, index) => (
                  <article className="behavior-finding" key={`${finding.code}-${index}`}>
                    <div className="behavior-finding-meta">
                      <span className={`behavior-severity ${finding.severity}`}>{severityLabels[finding.severity] ?? finding.severity}</span>
                      <span>{finding.is_anomaly ? "Anomali" : categoryLabels[finding.category]}</span><code>{finding.code}</code>
                    </div>
                    <h4>{finding.title}</h4><p>{finding.rationale}</p>
                    {finding.basis.length > 0 && <details>
                      <summary>Kanıt özeti</summary>
                      <p>{data.status_code != null || data.redirect_chain.length ? "HTTP gözlemi" : "Toplama kaydı"} · {formatDate(result.analysis.observed_at)}</p>
                      <ul>{finding.basis.map(({ feature, value }, i) => (
                        <li key={i}>{String(feature)} · {typeof value === "boolean" ? (value ? "Evet" : "Hayır")
                          : typeof value === "number" ? value : value == null ? "Veri yok" : "Ayrıntı gizlendi"}</li>
                      ))}</ul>
                    </details>}
                  </article>
                ))}
              </div>
            ) : <p className="behavior-muted">Bu gözlem için kural bulgusu üretilmedi.</p>}
          </section>

        </div>
      )}

      <div className="behavior-disclaimer">
        <strong>Kapsam</strong> HTTP riski yalnızca bu gözlemi kapsar. Düşük puan sitenin güvenli olduğunu garanti etmez.
      </div>
    </section>
  );
}

function Metric({ label, value, detail }: { label: string; value: string; detail: string }) {
  return <div className="behavior-metric"><small>{label}</small><strong>{value}</strong><span>{detail}</span></div>;
}
