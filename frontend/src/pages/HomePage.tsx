import { useState } from "react";
import { DomainForm } from "../components/DomainForm.tsx";
import { ErrorNotice } from "../components/ErrorNotice.tsx";
import { HistoryTable } from "../components/HistoryTable.tsx";
import { useAsync } from "../hooks/useAsync.ts";
import { routeToHash } from "../lib/route.ts";
import { api } from "../services/api.ts";

export function HomePage() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const history = useAsync((signal) => api.listAnalyses({ limit: 20, signal }), []);

  const start = async (domain: string) => {
    setBusy(true);
    setError(null);
    try {
      const r = await api.analyze(domain);
      window.location.hash = routeToHash({ name: "analysis", id: r.analysis_id });
    } catch (e) {
      setError(e);
      setBusy(false);
    }
  };

  return (
    <>
      <section className="panel" aria-labelledby="start-h">
        <h2 id="start-h">Yeni analiz</h2>
        <DomainForm onSubmit={start} busy={busy} />
        {error !== null && <ErrorNotice error={error} />}
      </section>

      <section className="panel" aria-labelledby="history-h">
        <div className="panel-head">
          <h2 id="history-h">Analiz geçmişi</h2>
          <button type="button" className="secondary" onClick={history.reload} disabled={history.loading}>Yenile</button>
        </div>
        {history.loading && history.data === null && <p className="muted" role="status">Yükleniyor…</p>}
        {history.error !== null && <ErrorNotice error={history.error} onRetry={history.reload} />}
        {history.data !== null && <HistoryTable items={history.data} />}
      </section>
    </>
  );
}
