
import { useEffect, useState } from "react";
import HomePage from "./pages/HomePage";
import AnalysisPage from "./pages/AnalysisPage";
import "./styles/domain.css";

interface DomainWorkspaceProps {
  onExit: () => void;
}

export default function DomainWorkspace({ onExit }: DomainWorkspaceProps) {
  const [analysisId, setAnalysisId] = useState<string | null>(null);

  useEffect(() => {
    document.title = "Domain Intelligence — Internet Trust Intelligence";
    window.scrollTo(0, 0);

    return () => {
      document.title = "Internet Trust Intelligence";
    };
  }, []);

  return (
    <div className="domain-workspace">
      <div className="domain-workspace-bar">
        <button
          type="button"
          onClick={() => {
            if (analysisId) {
              setAnalysisId(null);
            } else {
              onExit();
            }
          }}
          aria-label="Back"
        >
          ←
        </button>

        <span>DOMAIN INTELLIGENCE</span>
      </div>

      <div className="domain-app">
        {analysisId ? (
          <AnalysisPage id={analysisId} />
        ) : (
          <HomePage onAnalysisStarted={setAnalysisId} />
        )}
      </div>
    </div>
  );
}
