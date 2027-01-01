import { useState } from "react";

const tabs = [
  "Overview",
  "Infrastructure",
  "Indicators",
  "Evidence",
];

interface AnalysisTabsProps {
  children: React.ReactNode[];
}

export default function AnalysisTabs({
  children,
}: AnalysisTabsProps) {
  const [activeTab, setActiveTab] = useState(0);

  return (
    <section className="analysis-tabs-container">
      <nav className="intelligence-tabs">
        {tabs.map((tab, index) => (
          <button
            key={tab}
            className={activeTab === index ? "active" : ""}
            onClick={() => setActiveTab(index)}
          >
            {tab}
          </button>
        ))}
      </nav>

      <div className="analysis-tab-content">
        {children[activeTab]}
      </div>
    </section>
  );
}
