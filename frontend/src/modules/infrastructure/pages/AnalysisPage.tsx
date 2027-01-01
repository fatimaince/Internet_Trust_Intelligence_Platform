import { useEffect, useState } from "react";
import { DataQualityView } from "../components/DataQualityView.tsx";
import { ErrorNotice } from "../components/ErrorNotice.tsx";
import { EvidenceList } from "../components/EvidenceList.tsx";
import { FindingsList } from "../components/FindingsList.tsx";
import { NetworkTable } from "../components/NetworkTable.tsx";
import { ScoreBreakdownView } from "../components/ScoreBreakdownView.tsx";
import { ScoreCard } from "../components/ScoreCard.tsx";
import { SharedResultView } from "../components/SharedResultView.tsx";
import { StatusBanner } from "../components/StatusBanner.tsx";
import { Tabs } from "../components/Tabs.tsx";
import { useAnalysisPolling } from "../hooks/useAnalysisPolling.ts";
import { useAnalysisResults } from "../hooks/useAnalysisResults.ts";
import { formatDateTime } from "../lib/format.ts";
import { explainFinding, getAssessmentSummary } from "../lib/explanations.ts";

export function AnalysisPage({ id }: { id: string }) {
  const { analysis, error, done } = useAnalysisPolling(id);
  const results = useAnalysisResults(id, done);
  const [tab, setTab] = useState("summary");

  useEffect(() => { setTab("summary"); }, [id]);
  useEffect(() => { if (analysis) document.title = analysis.domain + " — Altyapı kontrolü"; }, [analysis]);

  if (error !== null && analysis === null) {
    return (
      <section className="panel">
        <ErrorNotice error={error} />
        <p><a href="#/">← Yeni kontrol başlat</a></p>
      </section>
    );
  }
  if (analysis === null) return <p className="muted" role="status">Analiz sonucu yükleniyor…</p>;

  const findings = results.findings;
  const summary = getAssessmentSummary(analysis, findings);
  const riskFindings = (findings ?? []).filter((finding) =>
    (finding.category === "indicator" || finding.category === "anomaly") && finding.severity !== "info"
  );
  const tabs = [
    { id: "summary", label: "Kolay anlatım" },
    { id: "findings", label: "Bulgu açıklamaları" },
    { id: "evidence", label: "Kanıtlar" },
    { id: "network", label: "IP / ASN ağı" },
    { id: "technical", label: "Teknik ayrıntılar" },
  ];

  return (
    <>
      <div className="analysis-back"><a href="#/">← Yeni kontrol</a><span>Analiz zamanı: {formatDateTime(analysis.completed_at || analysis.created_at)}</span></div>
      <header className="page-head friendly-page-head">
        <div><p className="eyebrow">ALTYAPI ANALİZİ</p><h2>{analysis.domain}</h2></div>
        <StatusBanner analysis={analysis} />
      </header>
      {error !== null && <ErrorNotice error={error} />}
      <ScoreCard analysis={analysis} />
      <p className="infrastructure-policy-note">
        <strong>Risk puanının kapsamı:</strong> Bu sürümde Infrastructure kuralları bilgi amaçlı veya düşük önem seviyesinde çalışır. Tek bir altyapı sinyali tek başına yüksek/kritik tehdit sayılmaz; sonucu bulgular ve veri güvenilirliği puanıyla birlikte değerlendirin.
      </p>

      {!done && error === null && (
        <section className="processing-explainer" role="status">
          <strong>Kontrol devam ediyor</strong>
          <p>Alan adının DNS kayıtları ve ağ sağlayıcısı bilgileri toplanıyor. Sonuçlar hazır olduğunda bu sayfa otomatik güncellenecek.</p>
        </section>
      )}

      {done && (
        <>
          <Tabs tabs={tabs} active={tab} onChange={setTab} idPrefix="analysis" />
          {results.loading && <p className="muted" role="status">Bulgular, kanıtlar ve ağ bilgileri yükleniyor…</p>}
          {results.errors.map((item, index) => <ErrorNotice key={index} error={item} />)}

          <div role="tabpanel" id={"analysis-panel-" + tab} aria-labelledby={"analysis-tab-" + tab} className="tabpanel" tabIndex={0}>
            {tab === "summary" && (
              <div className="plain-report">
                <section className={"assessment-summary tone-" + summary.tone}>
                  <p className="eyebrow">SONUÇ NE ANLAMA GELİYOR?</p>
                  <h3>{summary.headline}</h3>
                  <p>{summary.message}</p>
                  <div className="recommended-action">
                    <strong>Ne yapabilirsiniz?</strong>
                    <p>{summary.nextStep}</p>
                  </div>
                </section>

                <section className="plain-metrics" aria-label="Analiz özeti">
                  <article><strong>{findings === null ? "—" : findings.length}</strong><span>Toplam bulgu</span></article>
                  <article><strong>{findings === null ? "—" : riskFindings.length}</strong><span>Doğrulanması gereken işaret</span></article>
                  <article><strong>{results.network === null ? "—" : results.network.length}</strong><span>Bulunan IP adresi</span></article>
                </section>

                <section className="confidence-explainer">
                  <div><p className="eyebrow">VERİ NE KADAR TAM?</p><h3>Sonucun güvenilirliği</h3></div>
                  <p>{summary.confidenceText}</p>
                  <p className="muted">Bu puan sitenin güvenliğini değil, analiz için toplanan verinin yeterliliğini anlatır.</p>
                </section>

                <section className="overview-findings">
                  <div className="section-heading">
                    <div><p className="eyebrow">ÖNCE BUNLARA BAKIN</p><h3>Öne çıkan bulgular</h3></div>
                    <span>{riskFindings.length} işaret</span>
                  </div>
                  {findings === null ? (
                    <p className="empty">Bulgular yüklenemedi. Sayfayı yenileyerek tekrar deneyin.</p>
                  ) : riskFindings.length === 0 ? (
                    <p className="plain-empty">Bu analizde risk puanına katkı yapan bir bulgu gösterilmiyor. Bilgi ve veri kalitesi kayıtlarını “Bulgu açıklamaları” bölümünde inceleyebilirsiniz.</p>
                  ) : (
                    <ul className="preview-findings">
                      {riskFindings.slice(0, 3).map((finding) => {
                        const explanation = explainFinding(finding);
                        return <li key={finding.id}><span className={"severity-dot sev-" + finding.severity} /><div><strong>{explanation.heading}</strong><p>{explanation.meaning}</p></div></li>;
                      })}
                    </ul>
                  )}
                  {findings !== null && findings.length > 0 && (
                    <button type="button" className="secondary" onClick={() => setTab("findings")}>Tüm bulguları sade açıklamalarıyla gör</button>
                  )}
                </section>

                <section className="scope-note report-scope">
                  <strong>Bu raporun sınırları</strong>
                  <p>Bu modül DNS, IP adresleri ve ağ yönlendirme kayıtlarını inceler. Web sitesinin metinlerini, giriş ekranlarını, dosyalarını veya zararlı yazılım içerip içermediğini kontrol etmez. Tek başına bu raporla bir siteye güvenli ya da zararlı kararı verilmemelidir.</p>
                </section>
              </div>
            )}

            {tab === "findings" && (
              <div className="technical-section">
                <div className="section-heading">
                  <div><p className="eyebrow">NE BULUNDU, NE ANLAMA GELİYOR?</p><h3>Bulgu açıklamaları</h3></div>
                  <span>{findings?.length ?? 0} kayıt</span>
                </div>
                {findings ? <FindingsList findings={findings} /> : <p className="empty">Bulgular alınamadı.</p>}
              </div>
            )}

            {tab === "evidence" && (
              <div className="technical-section">
                <div className="section-heading"><div><p className="eyebrow">SONUCUN DAYANAKLARI</p><h3>Kanıtlar ve kaynaklar</h3></div></div>
                {results.evidence ? <EvidenceList data={results.evidence} /> : <p className="empty">Kanıtlar alınamadı.</p>}
              </div>
            )}

            {tab === "network" && (
              <div className="technical-section">
                <div className="section-heading"><div><p className="eyebrow">SİTE NASIL BAĞLANIYOR?</p><h3>IP adresleri ve ağ kuruluşları</h3></div></div>
                {results.network ? <NetworkTable rows={results.network} /> : <p className="empty">Ağ bilgileri alınamadı.</p>}
              </div>
            )}

            {tab === "technical" && (
              <div className="technical-section">
                <p className="plain-intro">Bu bölüm, teknik terimleri bilen veya raporun hesaplama ayrıntılarını incelemek isteyen kullanıcılar içindir. İlk kez kullananların bu bölümü açması gerekmez.</p>
                <DataQualityView data={analysis.data_quality} />
                {results.detail?.score_breakdown && <ScoreBreakdownView breakdown={results.detail.score_breakdown} />}
                {results.moduleResult && (
                  <details className="technical-details-block">
                    <summary>Diğer modüllerle paylaşılan teknik sonuç</summary>
                    <SharedResultView result={results.moduleResult} />
                  </details>
                )}
                <p className="muted">Kullanılan puanlama modeli: {analysis.score_model_version ?? "—"} · Analiz tarihi: {formatDateTime(analysis.completed_at || analysis.created_at)}</p>
              </div>
            )}
          </div>
        </>
      )}
    </>
  );
}
