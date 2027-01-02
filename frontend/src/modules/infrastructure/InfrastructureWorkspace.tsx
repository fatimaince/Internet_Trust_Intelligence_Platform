import { useEffect } from "react";
import { useHashRoute } from "./hooks/useHashRoute.ts";
import { AnalysisPage } from "./pages/AnalysisPage.tsx";
import { HomePage } from "./pages/HomePage.tsx";
import "./styles/infrastructure.css";

export default function InfrastructureWorkspace({ onExit }: { onExit: () => void }) {
  const route = useHashRoute();

  useEffect(() => {
    document.title = route.name === "analysis"
      ? "Infrastructure analysis — Internet Trust Intelligence"
      : "Infrastructure check — Internet Trust Intelligence";
  }, [route]);

  return (
    <section className="infrastructure-workspace iti-module-page">
      <div className="infrastructure-workspace-bar friendly-workspace-bar">
        <button type="button" className="secondary" onClick={onExit}>← Back to workspace</button>
        <span>INTERNET INFRASTRUCTURE CHECK</span>
      </div>
      <div className="app">
        <header className="site-header friendly-site-header">
          <a href="#/" className="brand">
            <span className="brand-title">Infrastructure check</span>
            <span className="brand-sub">Understand how a domain connects to the internet.</span>
          </a>
        </header>
        <main id="infrastructure-main" tabIndex={-1}>
          {route.name === "home" && <HomePage />}
          {route.name === "analysis" && <AnalysisPage key={route.id} id={route.id} />}
          {route.name === "notfound" && (
            <section className="panel"><h2>Page not found</h2><p><a href="#/">Start a new check</a></p></section>
          )}
        </main>
        <footer className="site-footer friendly-footer">
          This report is an infrastructure check based on DNS and network registry records. It does not prove by itself that a site is safe or malicious.
        </footer>
      </div>
    </section>
  );
}
