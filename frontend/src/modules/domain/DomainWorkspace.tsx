
import { useEffect, useState } from "react";
import HomePage from "./pages/HomePage";
import AnalysisPage from "./pages/AnalysisPage";
import "./styles/domain.css";

interface DomainWorkspaceProps {
  onExit: () => void;
  theme: "dark" | "light";
}

export default function DomainWorkspace({
  onExit,
  theme,
}: DomainWorkspaceProps) {
  const [analysisId, setAnalysisId] = useState<string | null>(null);

  useEffect(() => {
    document.title = "Domain Intelligence — Internet Trust Intelligence";
    window.scrollTo(0, 0);

    return () => {
      document.title = "Internet Trust Intelligence";
    };
  }, []);

  const handleBack = () => {
    setAnalysisId(null);
  };

  return (
    <div className="domain-workspace" data-theme={theme}>
      {analysisId && (
        <div className="domain-workspace-bar">
          <button
            type="button"
            className="domain-workspace-back"
            onClick={handleBack}
            aria-label="Back to Domain Intelligence"
          >
            <span aria-hidden="true">←</span>
          </button>
        </div>
      )}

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
