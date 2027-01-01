import { useEffect } from "react";
import { useHashRoute } from "./hooks/useHashRoute.ts";
import { AnalysisPage } from "./pages/AnalysisPage.tsx";
import { HomePage } from "./pages/HomePage.tsx";
import "./styles/infrastructure.css";

export default function InfrastructureWorkspace({ onExit }: { onExit: () => void }) {
  const route = useHashRoute();

  useEffect(() => {
    document.title = route.name === "analysis"
      ? "Altyapı analizi — Internet Trust Intelligence"
      : "Altyapı kontrolü — Internet Trust Intelligence";
  }, [route]);

  return (
    <section className="infrastructure-workspace iti-module-page">
      <div className="infrastructure-workspace-bar friendly-workspace-bar">
        <button type="button" className="secondary" onClick={onExit}>← Ana çalışma alanına dön</button>
        <span>İNTERNET ALTYAPISI KONTROLÜ</span>
      </div>
      <div className="app">
        <header className="site-header friendly-site-header">
          <a href="#/" className="brand">
            <span className="brand-title">Altyapı kontrolü</span>
            <span className="brand-sub">Bir alan adının internete nasıl bağlandığını anlayın.</span>
          </a>
        </header>
        <main id="infrastructure-main" tabIndex={-1}>
          {route.name === "home" && <HomePage />}
          {route.name === "analysis" && <AnalysisPage key={route.id} id={route.id} />}
          {route.name === "notfound" && (
            <section className="panel"><h2>Sayfa bulunamadı</h2><p><a href="#/">Yeni kontrol başlat</a></p></section>
          )}
        </main>
        <footer className="site-footer friendly-footer">
          Bu rapor DNS ve ağ kayıtlarına dayalı bir altyapı kontrolüdür. Tek başına bir sitenin güvenli veya zararlı olduğunu kanıtlamaz.
        </footer>
      </div>
    </section>
  );
}
