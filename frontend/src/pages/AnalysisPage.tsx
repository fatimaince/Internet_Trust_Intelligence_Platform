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
import { SeverityBadge } from "../components/Badges.tsx";
import { useAnalysisPolling } from "../hooks/useAnalysisPolling.ts";
import { useAnalysisResults } from "../hooks/useAnalysisResults.ts";
import { formatDateTime } from "../lib/format.ts";
import { sortFindings } from "../lib/findings.ts";

export function AnalysisPage({ id }: { id: string }) {
  const { analysis, error, done } = useAnalysisPolling(id);
  const results = useAnalysisResults(id, done);
  const [tab, setTab] = useState("summary");

  useEffect(() => { setTab("summary"); }, [id]);
  useEffect(() => { if (analysis) document.title = `${analysis.domain} — Infrastructure Analysis`; }, [analysis]);

  if (error !== null && analysis === null) {
    return (
      <section className="panel">
        <ErrorNotice error={error} />
        <p><a href="#/">← Ana sayfaya dön</a></p>
      </section>
    );
  }
  if (analysis === null) return <p className="muted" role="status">Analiz yükleniyor…</p>;

  const findings = results.findings;
  const tabs = [
    { id: "summary", label: "Özet" },
    { id: "findings", label: findings ? `Bulgular (${findings.length})` : "Bulgular" },
    { id: "evidence", label: results.evidence ? `Kanıtlar (${results.evidence.items.length})` : "Kanıtlar" },
    { id: "network", label: results.network ? `IP / ASN (${results.network.length})` : "IP / ASN" },
    { id: "shared", label: "Ortak görünüm" },
  ];
  const notable = findings ? sortFindings(findings).filter((f) => f.severity !== "info") : [];

  return (
    <>
      <p><a href="#/">← Ana sayfa</a></p>
      <header className="page-head">
        <h2>{analysis.domain}</h2>
        <StatusBanner analysis={analysis} />
      </header>
      {error !== null && <ErrorNotice error={error} />}

      <ScoreCard analysis={analysis} />

      {!done && error === null && <p className="muted" role="status">Sonuçlar analiz tamamlanınca burada görünecek.</p>}

      {done && (
        <>
          <Tabs tabs={tabs} active={tab} onChange={setTab} idPrefix="analysis" />
          {results.loading && <p className="muted" role="status">Sonuçlar yükleniyor…</p>}
          {results.errors.map((e, i) => <ErrorNotice key={i} error={e} />)}

          <div role="tabpanel" id={`analysis-panel-${tab}`} aria-labelledby={`analysis-tab-${tab}`} className="tabpanel" tabIndex={0}>
            {tab === "summary" && (
              <>
                <h3>Öne çıkan bulgular</h3>
                {findings === null ? <p className="muted">Bulgular yüklenemedi.</p> : notable.length === 0 ? (
                  <p className="empty">Risk veya anomali göstergesi içeren bulgu yok. Tüm bulguları “Bulgular” sekmesinde görebilirsiniz.</p>
                ) : (
                  <ul className="plain">
                    {notable.map((f) => <li key={f.id}><SeverityBadge severity={f.severity} /> {f.title}</li>)}
                  </ul>
                )}
                {results.detail?.score_breakdown && <ScoreBreakdownView breakdown={results.detail.score_breakdown} />}
                <DataQualityView data={analysis.data_quality} />
                <p className="muted">
                  Skor modeli {analysis.score_model_version ?? "—"} · Oluşturulma: {formatDateTime(analysis.created_at)}
                </p>
              </>
            )}
            {tab === "findings" && (findings ? <FindingsList findings={findings} /> : <p className="empty">Bulgular alınamadı.</p>)}
            {tab === "evidence" && (results.evidence ? <EvidenceList data={results.evidence} /> : <p className="empty">Kanıtlar alınamadı.</p>)}
            {tab === "network" && (results.network ? <NetworkTable rows={results.network} /> : <p className="empty">IP/ASN bilgisi alınamadı.</p>)}
            {tab === "shared" && (results.moduleResult ? <SharedResultView result={results.moduleResult} /> : <p className="empty">Sonuç alınamadı.</p>)}
          </div>
        </>
      )}
    </>
  );
}
