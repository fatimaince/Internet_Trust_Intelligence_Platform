import { useEffect } from "react";
import HomePage from "./pages/HomePage";
import "./styles/domain.css";

interface DomainWorkspaceProps {
  onExit: () => void;
}

export default function DomainWorkspace({ onExit }: DomainWorkspaceProps) {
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
          onClick={onExit}
          aria-label="Back to main workspace"
        >
          ←
        </button>
        <span>DOMAIN INTELLIGENCE</span>
      </div>

      <div className="domain-app">
        <HomePage />
      </div>
    </div>
  );
}
