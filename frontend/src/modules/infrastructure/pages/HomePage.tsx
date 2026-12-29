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
      const result = await api.analyze(domain);
      window.location.hash = routeToHash({ name: "analysis", id: result.analysis_id });
    } catch (cause) {
      setError(cause);
      setBusy(false);
    }
  };

  return (
    <>
      <section className="welcome-hero" aria-labelledby="welcome-title">
        <p className="eyebrow">ALTYAPI KONTROLÜ</p>
        <h1 id="welcome-title">Bir internet adresinin arka planını anlayın.</h1>
        <p className="welcome-copy">
          Alan adını yazın. Sistem, sitenin internete hangi sunucu adresleri üzerinden bağlandığını ve bu ağ kayıtlarında dikkat edilmesi gereken işaretler olup olmadığını incelesin.
        </p>
        <div className="what-we-check">
          <article>
            <span className="check-number">01</span>
            <div><strong>Bağlantı adresleri</strong><p>Site hangi IP adreslerine yönleniyor?</p></div>
          </article>
          <article>
            <span className="check-number">02</span>
            <div><strong>Ağ sağlayıcısı</strong><p>Bu adresleri hangi ağ kuruluşu duyuruyor?</p></div>
          </article>
          <article>
            <span className="check-number">03</span>
            <div><strong>Değişim ve tutarsızlıklar</strong><p>Önceki kayıtlara göre dikkat çeken bir değişiklik var mı?</p></div>
          </article>
        </div>
        <div className="scope-note">
          <strong>Bu kontrol neyi kapsamaz?</strong>
          <p>Web sayfasının içeriğini, dosyalarını, zararlı yazılımını veya uygulama açıklarını taramaz. Sonuç, sitenin tamamen güvenli ya da zararlı olduğuna dair kesin hüküm değildir.</p>
        </div>
      </section>

      <section className="panel start-panel" aria-labelledby="start-h">
        <div className="panel-intro">
          <p className="eyebrow">YENİ KONTROL</p>
          <h2 id="start-h">Hangi alan adını inceleyelim?</h2>
          <p>Örnek biçim: <code>example.com</code>. Tam bağlantıyı değil, yalnızca alan adını girin.</p>
        </div>
        <DomainForm onSubmit={start} busy={busy} />
        {error !== null && <ErrorNotice error={error} />}
      </section>

      <section className="panel history-panel" aria-labelledby="history-h">
        <div className="panel-head">
          <div><p className="eyebrow">ÖNCEKİ KONTROLLER</p><h2 id="history-h">Analiz geçmişi</h2></div>
          <button type="button" className="secondary" onClick={history.reload} disabled={history.loading}>Yenile</button>
        </div>
        {history.loading && history.data === null && <p className="muted" role="status">Geçmiş yükleniyor…</p>}
        {history.error !== null && <ErrorNotice error={history.error} onRetry={history.reload} />}
        {history.data !== null && <HistoryTable items={history.data} />}
      </section>
    </>
  );
}
