import { useEffect } from "react";
import HomePage from "./pages/HomePage";
import "./styles/domain.css";

interface DomainWorkspaceProps {
  onExit: () => void;
}

export default function DomainWorkspace({ onExit }: DomainWorkspaceProps) {
  useEffect(() => {
    document.title = "Domain Intelligence — Internet Trust Intelligence";
  }, []);

  return (
    <div className="domain-workspace">
      <div className="domain-workspace-bar">
        <button type="button" onClick={onExit}>
          ← Ana çalışma alanına dön
        </button>
        <span>DOMAIN INTELLIGENCE</span>
      </div>

      <div className="domain-app">
        <header className="domain-header">
          <h1>Domain Intelligence</h1>
          <p>Understand the trust behind every digital identity.</p>
        </header>

        <main className="domain-main">
          <HomePage />
        </main>
      </div>
    </div>
  );
}
