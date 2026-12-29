import { useEffect } from "react";
import { useHashRoute } from "./hooks/useHashRoute.ts";
import { AnalysisPage } from "./pages/AnalysisPage.tsx";
import { HomePage } from "./pages/HomePage.tsx";

export default function App() {
  const route = useHashRoute();
  useEffect(() => { if (route.name !== "analysis") document.title = "Internet Trust Intelligence — Infrastructure Analysis"; }, [route]);

  return (
    <div className="app">
      <header className="site-header">
        <a href="#/" className="brand">
          <span className="brand-title">Internet Trust Intelligence</span>
          <span className="brand-sub">Infrastructure Analysis</span>
        </a>
      </header>
      <main id="main" tabIndex={-1}>
        {route.name === "home" && <HomePage />}
        {route.name === "analysis" && <AnalysisPage key={route.id} id={route.id} />}
        {route.name === "notfound" && (
          <section className="panel"><h2>Sayfa bulunamadı</h2><p><a href="#/">Ana sayfaya dön</a></p></section>
        )}
      </main>
      <footer className="site-footer">
        Skorlar bir hüküm değil, kanıta dayalı sinyaldir. Risk Skoru altyapının risk düzeyini, Güven Skoru sonucun güvenilirliğini gösterir.
      </footer>
    </div>
  );
}
