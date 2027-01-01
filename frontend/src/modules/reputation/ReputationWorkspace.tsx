import { useEffect, useRef, useState } from "react";
import { analyzeReputation, getReputationHistory, prepareTarget } from "./services/api";
import type { ReputationBaselineComparison, ReputationResponse } from "./types/api";
import { Coverage } from "./components/Coverage";
import { Report } from "./components/Report";
import "./styles/reputation.css";

export default function ReputationWorkspace({ initialTarget = "" }: { initialTarget?: string }) {
  const [target, setTarget] = useState(() => prepareTarget(initialTarget) ?? "");
  const [result, setResult] = useState<ReputationResponse | null>(null);
  const [baseline, setBaseline] = useState<ReputationBaselineComparison | null>(null);
  const [baselineLoading, setBaselineLoading] = useState(false);
  const [baselineError, setBaselineError] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const active = useRef<AbortController | null>(null);
  useEffect(() => () => active.current?.abort(), []);

  async function submit() {
    if (active.current) return;
    const value = prepareTarget(target);
    setResult(null);
    setBaseline(null);
    setBaselineError("");
    setBaselineLoading(false);
    if (!value) {
      setError("Domain, IP veya HTTP(S) adresini kontrol edin. Kullanıcı bilgilerini ve gizli parametreleri kaldırın.");
      return;
    }
    const controller = new AbortController();
    active.current = controller;
    setBusy(true);
    setError("");
    setTarget(value);
    try {
      const report = await analyzeReputation(value, controller.signal);
      if (controller.signal.aborted) return;
      setResult(report);
      if (report.persistence_status === "saved") {
        setBaselineLoading(true);
        try {
          const history = await getReputationHistory(value, 1, controller.signal);
          if (!controller.signal.aborted) {
            setBaseline(history[0]?.baseline_comparison ?? { status: "no_baseline" });
          }
        } catch {
          if (!controller.signal.aborted) setBaselineError("Geçmiş karşılaştırması şu anda yüklenemedi.");
        } finally {
          if (!controller.signal.aborted) setBaselineLoading(false);
        }
      }
    } catch (cause) {
      if (controller.signal.aborted) return;
      const status = cause instanceof Error && "status" in cause ? Number(cause.status) : 0;
      if (status === 400 || status === 422) setError("Hedefi kontrol edin. Yalnızca herkese açık adresler ve hassas bilgi içermeyen URL’ler kabul edilir.");
      else if (status === 401 || status === 403) setError("Bu analiz için erişim izninizi kontrol edin.");
      else if (status === 503) setError("Analiz hizmeti henüz kullanıma hazır değil. Sistem yöneticisine başvurun.");
      else setError("Sonuç alınamadı. Bağlantınızı kontrol edip tekrar deneyin.");
    } finally {
      active.current = null;
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return (
    <section className="rep-workspace" aria-labelledby="rep-title">
      <div className="rep-kicker"><i /> THREAT INTELLIGENCE / MODULE 04</div>
      <header className="rep-heading">
        <div>
          <h1 id="rep-title">Reputation <span>Analysis</span></h1>
          <p>Bir adresin kara liste, oltalama ve zararlı yazılım kayıtlarını kaynaklarıyla birlikte inceleyin.</p>
        </div>
        <span className="rep-mark" aria-hidden="true">REP <b>04</b></span>
      </header>
      <form className="rep-search" onSubmit={e => { e.preventDefault(); void submit(); }}>
        <label>
          <span className="rep-caption">DOMAIN, URL VEYA IP ADRESİ</span>
          <input aria-label="Analiz edilecek domain, URL veya IP" aria-describedby="rep-hint"
            placeholder="example.com, https://example.com veya 8.8.8.8"
            value={target} disabled={busy} maxLength={2048} autoComplete="off" spellCheck={false}
            autoCapitalize="none" onChange={e => { setTarget(e.target.value); setError(""); setResult(null); }} />
        </label>
        <button disabled={busy || !target.trim()}>
          {busy ? "Analiz ediliyor…" : "İtibarı analiz et"} <span aria-hidden="true">↗</span>
        </button>
      </form>
      <p className="rep-hint" id="rep-hint">Adresiniz harici tehdit kaynaklarıyla paylaşılabilir. Parola, oturum bilgisi veya özel bağlantı girmeyin.</p>
      {error && <p className="rep-note rep-error" role="alert">{error}</p>}
      {busy && <div className="rep-note" role="status"><i className="rep-spinner" /> Uygun kaynaklardan veriler toplanıyor…</div>}
      {result && <Report
        data={result}
        baseline={baseline}
        baselineLoading={baselineLoading}
        baselineError={baselineError}
      />}
      {!result && !busy && !error && <Coverage />}
    </section>
  );
}
