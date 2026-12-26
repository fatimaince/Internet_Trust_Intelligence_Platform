import { FormEvent, useCallback, useEffect, useMemo, useState } from "react";
import {
  AnalysisView, EvidenceResponse, Finding, NetworkIp, getAnalyses, getAnalysis,
  getDatabaseHealth, getEvidence, getFindings, getHealth, getNetwork, startAnalysis,
} from "./services/api";
import "./styles.css";

type Tab = "overview" | "findings" | "evidence" | "network";
const activeStatuses = new Set(["pending", "running"]);
const formatDate = (value?: string | null) => value ? new Date(value).toLocaleString("tr-TR") : "—";
const scoreText = (value: number | null | undefined) => value == null ? "—" : `${Math.round(value)} / 100`;
const label = (value?: string | null) => value ? value.replaceAll("_", " ") : "Bilinmiyor";

export default function App() {
  const [domain, setDomain] = useState("");
  const [analysis, setAnalysis] = useState<AnalysisView | null>(null);
  const [history, setHistory] = useState<AnalysisView[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [evidence, setEvidence] = useState<EvidenceResponse | null>(null);
  const [network, setNetwork] = useState<NetworkIp[]>([]);
  const [tab, setTab] = useState<Tab>("overview");
  const [health, setHealth] = useState<"checking" | "online" | "offline">("checking");
  const [dbHealth, setDbHealth] = useState<"checking" | "online" | "offline" | "unconfigured" | "auth-error">("checking");
  const [dbMessage, setDbMessage] = useState("");
  const [historyLoading, setHistoryLoading] = useState(true);
  const [historyError, setHistoryError] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const refreshHistory = useCallback(async (): Promise<AnalysisView[] | null> => {
    setHistoryLoading(true);
    try {
      const items = await getAnalyses(10);
      setHistory(items);
      setHistoryError("");
      return items;
    } catch (e) {
      setHistory([]);
      setHistoryError(e instanceof Error ? e.message : "Analiz geçmişi yüklenemedi.");
      return null;
    } finally {
      setHistoryLoading(false);
    }
  }, []);

  const loadDetails = useCallback(async (id: string) => {
    const [nextFindings, nextEvidence, nextNetwork] = await Promise.all([
      getFindings(id), getEvidence(id), getNetwork(id),
    ]);
    setFindings(nextFindings);
    setEvidence(nextEvidence);
    setNetwork(nextNetwork);
  }, []);

  const selectAnalysis = useCallback(async (item: AnalysisView) => {
    setError(""); setNotice("");
    try {
      const full = await getAnalysis(item.id);
      setAnalysis(full);
      if (!activeStatuses.has(full.status)) await loadDetails(full.id);
      else { setFindings([]); setEvidence(null); setNetwork([]); }
    } catch (e) {
      setError(e instanceof Error ? e.message : "Analiz detayları yüklenemedi.");
    }
  }, [loadDetails]);

  useEffect(() => {
    let cancelled = false;
    getHealth().then(() => { if (!cancelled) setHealth("online"); }).catch(() => { if (!cancelled) setHealth("offline"); });
    getDatabaseHealth().then(() => {
      if (!cancelled) { setDbHealth("online"); setDbMessage(""); }
    }).catch((e: Error) => {
      if (cancelled) return;
      const message = e.message || "Veritabanı durumu alınamadı.";
      const lower = message.toLowerCase();
      setDbMessage(message);
      if (lower.includes("api-key") || lower.includes("api anahtar") || lower.includes("geçersiz")) {
        setDbHealth("auth-error");
      } else if (lower.includes("not configured") || lower.includes("yapılandır") || lower.includes("tanımlı olmalı")) {
        setDbHealth("unconfigured");
      } else {
        setDbHealth("offline");
      }
    });

    const loadLatest = async () => {
      const items = await refreshHistory();
      if (cancelled || !items?.length) return;
      const latest = items[0];
      setAnalysis(latest);
      if (!activeStatuses.has(latest.status)) {
        try {
          const full = await getAnalysis(latest.id);
          if (cancelled) return;
          setAnalysis(full);
          await loadDetails(full.id);
        } catch (e) {
          if (!cancelled) setError(e instanceof Error ? e.message : "Son analiz yüklenemedi.");
        }
      }
    };
    void loadLatest();
    return () => { cancelled = true; };
  }, [loadDetails, refreshHistory]);

  useEffect(() => {
    if (!analysis || !activeStatuses.has(analysis.status)) return;
    let cancelled = false;
    const poll = async () => {
      try {
        const updated = await getAnalysis(analysis.id);
        if (cancelled) return;
        setAnalysis(updated);
        if (!activeStatuses.has(updated.status)) {
          try { await loadDetails(updated.id); } catch (e) { setError(e instanceof Error ? e.message : "Sonuçlar yüklenemedi."); }
          await refreshHistory();
        }
      } catch (e) {
        if (!cancelled) setError(e instanceof Error ? e.message : "Analiz durumu alınamadı.");
      }
    };
    const timer = window.setInterval(() => void poll(), 2500);
    void poll();
    return () => { cancelled = true; window.clearInterval(timer); };
  }, [analysis?.id, analysis?.status, loadDetails, refreshHistory]);

  const onSubmit = async (event: FormEvent) => {
    event.preventDefault();
    if (!domain.trim()) return;
    setBusy(true); setError(""); setNotice(""); setTab("overview");
    try {
      const accepted = await startAnalysis(domain.trim());
      setNotice(accepted.reused ? "Aynı domain için devam eden analiz bulundu; mevcut sonuç izleniyor." : "Analiz kuyruğa alındı. Sonuçlar otomatik güncellenecek.");
      const current = await getAnalysis(accepted.analysis_id);
      setAnalysis(current); setFindings([]); setEvidence(null); setNetwork([]);
      await refreshHistory();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Analiz başlatılamadı.");
    } finally { setBusy(false); }
  };

  const riskTone = useMemo(() => {
    const score = analysis?.risk.score;
    if (score == null) return "neutral";
    return score >= 75 ? "danger" : score >= 45 ? "warning" : "good";
  }, [analysis?.risk.score]);

  const statusText = (status: string) => ({ pending: "Bekliyor", running: "Çalışıyor", completed: "Tamamlandı", failed: "Başarısız" }[status] || status);

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand"><div className="brand-mark">IT</div><div><strong>Internet Trust</strong><span>INTELLIGENCE PLATFORM</span></div></div>
        <div className="side-label">MODÜLLER</div>
        <button className="side-link selected"><span className="side-icon">◈</span> Infrastructure Analysis <span className="side-dot" /></button>
        <div className="side-note"><span className="pulse" /> Geliştirme ortamı</div>
        <div className="sidebar-bottom"><div className="side-label">SİSTEM DURUMU</div><StatusLine title="Backend API" status={health} /><StatusLine title="Supabase veritabanı" status={dbHealth} detail={dbMessage} /></div>
      </aside>

      <main className="main-content">
        <header className="topbar"><div><div className="eyebrow">SECURITY INTELLIGENCE / MODULE 02</div><h1>Infrastructure Analysis</h1><p>Domain altyapısını analiz et, riskleri ve kanıtları incele.</p></div><div className="top-status"><span className="live-dot" /> LOCAL ENVIRONMENT</div></header>

        <section className="search-panel">
          <div className="panel-heading"><div><span className="eyebrow">YENİ ANALİZ</span><h2>Bir domain ile başlayın</h2></div><span className="step-tag">01 / INPUT</span></div>
          <form className="search-form" onSubmit={onSubmit}>
            <label className="domain-field"><span>DOMAIN</span><input value={domain} onChange={(e) => setDomain(e.target.value)} placeholder="example.com" autoComplete="off" spellCheck={false} /></label>
            <button className="primary-button" type="submit" disabled={busy || !domain.trim()}>{busy ? <><span className="button-spinner" /> Başlatılıyor</> : <>Analizi başlat <span>↗</span></>}</button>
          </form>
          <div className="form-hint">Yalnızca domain girin. Örnek: <button type="button" onClick={() => setDomain("github.com")}>github.com</button></div>
        </section>

        {error && <div className="alert error"><strong>İşlem tamamlanamadı</strong><span>{error}</span><button onClick={() => setError("")} aria-label="Kapat">×</button></div>}
        {notice && <div className="alert info"><span>{notice}</span><button onClick={() => setNotice("")} aria-label="Kapat">×</button></div>}

        <div className="content-grid">
          <section className="results-column">
            <div className="section-heading"><div><span className="eyebrow">ANALYSIS WORKSPACE</span><h2>Analiz sonucu</h2></div>{analysis && <span className={`status-pill ${analysis.status}`}>{statusText(analysis.status)}</span>}</div>
            {!analysis ? <div className="empty-state"><div className="empty-icon">⌁</div><h3>Henüz bir analiz seçilmedi</h3><p>Yukarıdaki alana bir domain yazıp analizi başlatın. Sonuçlar burada görüntülenecek.</p><div className="empty-steps"><span>01 <b>Domain gir</b></span><i /> <span>02 <b>Analizi bekle</b></span><i /> <span>03 <b>Kanıtları incele</b></span></div></div> : <>
              <div className="entity-card"><div className="entity-symbol">◎</div><div className="entity-info"><span>ANALİZ EDİLEN DOMAIN</span><strong>{analysis.domain}</strong><small>ID: {analysis.id}</small></div><div className="entity-date"><span>OLUŞTURULMA</span><strong>{formatDate(analysis.created_at)}</strong></div></div>
              {activeStatuses.has(analysis.status) ? <div className="progress-card"><div className="progress-head"><div><span className="eyebrow">ANALİZ MOTORU</span><h3>Altyapı verileri toplanıyor</h3></div><span className="working-indicator"><span className="pulse" /> LIVE</span></div><div className="progress-track"><span /></div><p>DNS ve ASN kaynakları inceleniyor. Bu alan otomatik olarak güncellenecek.</p></div> : <>
                <div className="metric-grid">
                  <Metric title="RISK SCORE" value={scoreText(analysis.risk.score)} detail={label(analysis.risk.level)} tone={riskTone} icon="◉" />
                  <Metric title="CONFIDENCE SCORE" value={scoreText(analysis.confidence.score)} detail={label(analysis.confidence.level)} tone="blue" icon="⌖" />
                  <Metric title="FINDINGS" value={String(findings.length)} detail={`${findings.filter((f) => f.severity === "critical" || f.severity === "high").length} yüksek öncelik`} tone="purple" icon="◇" />
                </div>
                <div className="tabs">{([ ["overview", "Genel Bakış"], ["findings", `Bulgular (${findings.length})`], ["evidence", `Kanıtlar (${evidence?.items.length ?? 0})`], ["network", `Network (${network.length})`] ] as [Tab, string][]).map(([key, title]) => <button key={key} className={tab === key ? "active" : ""} onClick={() => setTab(key)}>{title}</button>)}</div>
                <div className="tab-content">
                  {tab === "overview" && <><div className="summary-card"><div className="card-title">ANALİZ ÖZETİ</div><p>{analysis.summary || (analysis.status === "failed" ? analysis.error_message || "Analiz başarısız oldu." : "Analiz tamamlandı. Ayrıntılı sonuçları diğer sekmelerden inceleyebilirsiniz.")}</p><div className="summary-meta"><span>Skor modeli: {analysis.score_model_version || "—"}</span><span>Tamamlanma: {formatDate(analysis.completed_at)}</span></div></div><div className="summary-card"><div className="card-title">SKOR DEĞERLENDİRMESİ</div><div className="score-row"><span>Risk değerlendirmesi</span><b>{label(analysis.risk.assessment_status)}</b></div><div className="score-row"><span>Risk seviyesi</span><b>{label(analysis.risk.level)}</b></div><div className="score-row"><span>Confidence seviyesi</span><b>{label(analysis.confidence.level)}</b></div><div className="score-row"><span>Anomali bulguları</span><b>{findings.filter((f) => f.is_anomaly).length}</b></div></div></>}
                  {tab === "findings" && <div className="list-card">{findings.length ? findings.map((f) => <article className="finding" key={f.id}><div className="finding-top"><span className={`severity ${f.severity}`}>{label(f.severity)}</span>{f.is_anomaly && <span className="anomaly-tag">ANOMALY</span>}<code>{f.code}</code></div><h3>{f.title}</h3><p>{f.rationale}</p><div className="finding-foot"><span>{label(f.category)}</span><span>{f.entity || "Genel"}</span></div></article>) : <EmptyMessage text="Bu analiz için bulgu kaydı bulunamadı." />}</div>}
                  {tab === "evidence" && <div className="list-card">{evidence?.source_summary?.length ? <div className="source-summary">{evidence.source_summary.map((s) => <div key={s.source_code}><b>{s.evidence_count}</b><span>{label(s.source_code)}</span><small>{s.entity_count} entity</small></div>)}</div> : null}{evidence?.items.length ? evidence.items.map((item) => <article className="evidence-item" key={item.id}><div className="finding-top"><span className={`severity ${item.severity}`}>{label(item.severity)}</span><code>{item.finding_code || "EVIDENCE"}</code></div><h3>{item.description}</h3><p>{item.entity}</p><div className="finding-foot"><span>Kaynak: {label(item.source)}</span><span>{formatDate(item.observed_at)}</span></div></article>) : <EmptyMessage text="Bu analiz için kanıt kaydı bulunamadı." />}</div>}
                  {tab === "network" && <div className="table-wrap"><table><thead><tr><th>IP ADRESİ</th><th>TÜR</th><th>TTL</th><th>ASN</th><th>ORGANİZASYON</th><th>ÜLKE</th></tr></thead><tbody>{network.map((n) => <tr key={`${n.ip}-${n.record_type}`}><td className="mono">{n.ip}</td><td>{n.record_type}</td><td>{n.ttl ?? "—"}</td><td className="mono">{n.asn?.asn ?? "—"}</td><td>{n.asn?.org_name || n.asn?.as_name || "—"}</td><td>{n.asn?.registry_country_code || "—"}</td></tr>)}</tbody></table>{!network.length && <EmptyMessage text="Network kaydı bulunamadı." />}</div>}
                </div>
              </>}
            </>}
          </section>

          <aside className="history-column"><div className="history-heading"><div><span className="eyebrow">GEÇMİŞ</span><h2>Son analizler</h2></div><button onClick={() => void refreshHistory()} title="Yenile" aria-label="Analiz geçmişini yenile">↻</button></div>{historyLoading ? <div className="history-empty">Analiz geçmişi yükleniyor…</div> : history.length ? <div className="history-list">{history.map((item) => <button className={`history-item ${analysis?.id === item.id ? "current" : ""}`} key={item.id} onClick={() => void selectAnalysis(item)} aria-pressed={analysis?.id === item.id}><span className="history-status" data-status={item.status} /><span className="history-info"><strong>{item.domain}</strong><small>{formatDate(item.created_at)}</small></span><span className="history-score">{item.risk.score == null ? "—" : Math.round(item.risk.score)}</span></button>)}</div> : historyError ? <div className="history-error"><strong>Geçmiş yüklenemedi</strong><span>{historyError}</span><small>frontend/.env.local içindeki ITI_API_KEY değerini backend/.env dosyasındaki API_KEY ile karşılaştırın ve Vite sunucusunu yeniden başlatın.</small></div> : <div className="history-empty">Henüz kayıtlı analiz yok.</div>}<div className="history-foot">Son 10 analiz gösteriliyor.</div></aside>
        </div>
        <footer><span>INTERNET TRUST INTELLIGENCE</span><span>INFRASTRUCTURE ANALYSIS · LOCAL DEVELOPMENT</span></footer>
      </main>
    </div>
  );
}

function StatusLine({ title, status, detail }: { title: string; status: string; detail?: string }) {
  const text = status === "online" ? "Bağlı" : status === "checking" ? "Kontrol ediliyor" : status === "unconfigured" ? "Yapılandırılmadı" : status === "auth-error" ? "API anahtarı gerekli" : "Bağlantı yok";
  return <div className="status-line" title={detail || text}><span className={`status-light ${status}`} /><span>{title}</span><small>{text}</small></div>;
}
function Metric({ title, value, detail, tone, icon }: { title: string; value: string; detail: string; tone: string; icon: string }) {
  return <div className={`metric-card ${tone}`}><div className="metric-top"><span>{title}</span><i>{icon}</i></div><strong>{value}</strong><small>{detail}</small></div>;
}
function EmptyMessage({ text }: { text: string }) { return <div className="inline-empty">{text}</div>; }
