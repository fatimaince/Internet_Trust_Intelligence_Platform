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

export default function BehaviorWorkspace() {
  const [target, setTarget] = useState("");
  const [result, setResult] = useState<BehaviorAnalyzeResponse | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const value = target.trim();
    if (!value || busy) return;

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
            <div><div className="behavior-overline">BEHAVIOR REPORT</div><h2>{result.target}</h2><p>Gözlem: {formatDate(result.analysis.observed_at)} <span>·</span> Analiz: {formatDate(result.analysis.analyzed_at)}</p></div>
            <span className={`behavior-collection-status ${result.collection_status}`}>{collectionLabels[result.collection_status]}</span>
          </div>

          {result.collection_error && <div className="behavior-collection-note">Toplama notu: {result.collection_error}</div>}

          <div className="behavior-metrics-grid">
            <Metric label="HTTP STATUS" value={data.status_code == null ? "—" : String(data.status_code)} detail="Son HTTP yanıtı" />
            <Metric label="RESPONSE TIME" value={data.response_time_seconds == null ? "—" : `${data.response_time_seconds.toFixed(4)} s`} detail="Ölçülen toplam süre" />
            <Metric label="HTTPS" value={data.https_enabled == null ? "Bilinmiyor" : data.https_enabled ? "Etkin" : "Etkin değil"} detail="Son yanıt URL şeması" />
            <Metric label="REDIRECTS" value={String(data.redirect_count)} detail="Gözlenen yönlendirme" />
            <Metric label="HSTS" value={data.security_headers.hsts_max_age ?? "Yok / doğrulanamadı"} detail="Normalize edilmiş max-age" />
            <Metric label="CSP" value={data.security_headers.csp_header ? "Mevcut" : "Yok"} detail="Content Security Policy" />
          </div>

          <div className="behavior-detail-grid">
            <section className="behavior-panel">
              <div className="behavior-overline">RESPONSE DETAILS</div><h3>Yanıt bilgileri</h3>
              <dl className="behavior-definition-list">
                <dt>Content-Type</dt><dd>{data.content_type?.canonical ?? "Alınamadı"}</dd>
                <dt>Sayfa başlığı</dt><dd>{data.page_title || "Bulunamadı"}</dd>
                <dt>Kural sürümü</dt><dd>{result.analysis.rules_version}</dd>
                <dt>Değerlendirilen kural</dt><dd>{result.analysis.rules_evaluated.length}</dd>
                <dt>Collection ID</dt><dd className="behavior-id">{result.collection_id}</dd>
                <dt>Assessment ID</dt><dd className="behavior-id">{result.assessment_id}</dd>
              </dl>
            </section>
            <section className="behavior-panel">
              <div className="behavior-overline">REDIRECT TRACE</div><h3>Yönlendirme zinciri</h3>
              {data.redirect_chain.length ? (
                <ol className="behavior-redirect-list">
                  {data.redirect_chain.map((item, index) => (
                    <li key={`${item.from}-${index}`}><span>{item.status_code}</span><div><strong>{item.from}</strong><small>→ {item.to}</small></div></li>
                  ))}
                </ol>
              ) : <p className="behavior-muted">Yönlendirme gözlenmedi.</p>}
            </section>
          </div>

          <section className="behavior-panel behavior-findings-panel">
            <div className="behavior-findings-heading"><div><div className="behavior-overline">EXPLAINABLE RULE OUTPUT</div><h3>Analiz bulguları</h3></div><span>{findings.length} bulgu</span></div>
            {findings.length ? (
              <div className="behavior-findings-list">
                {findings.map((finding, index) => (
                  <article className="behavior-finding" key={`${finding.code}-${index}`}>
                    <div className="behavior-finding-meta">
                      <span className={`behavior-severity ${finding.severity}`}>{severityLabels[finding.severity] ?? finding.severity}</span>
                      <span>{finding.category.replace(/_/g, " ")}</span><code>{finding.code}</code>
                    </div>
                    <h4>{finding.title}</h4><p>{finding.rationale}</p>
                    <details><summary>Teknik dayanakları göster</summary><pre>{JSON.stringify({ affected: finding.affected, basis: finding.basis, details: finding.details }, null, 2)}</pre></details>
                  </article>
                ))}
              </div>
            ) : <p className="behavior-muted">Bu gözlem için kural bulgusu üretilmedi.</p>}
          </section>

        </div>
      )}

      <div className="behavior-disclaimer">
        <strong>Skor yorumu yapılmadı.</strong> Behavior bu aşamada HTTP davranış göstergeleri ve açıklanabilir bulgular üretir. Modül bazlı risk/confidence skoru uydurulmaz; nihai ortak değerlendirme Trust Engine sözleşmesi tamamlandığında yapılır.
      </div>
    </section>
  );
}

function Metric({ label, value, detail }: { label: string; value: string; detail: string }) {
  return <div className="behavior-metric"><small>{label}</small><strong>{value}</strong><span>{detail}</span></div>;
}
