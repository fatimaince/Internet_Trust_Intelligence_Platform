
import { useMemo, useState } from "react";
import type { DomainFindingView } from "../types/api";

interface FindingsExplorerProps {
  findings: DomainFindingView[];
}

type SeverityFilter = "all" | DomainFindingView["severity"];

function severityLabel(severity: DomainFindingView["severity"]) {
  const labels = {
    critical: "Critical",
    high: "High",
    medium: "Medium",
    low: "Low",
    info: "Informational",
  };

  return labels[severity];
}

function getFindingDetails(finding: DomainFindingView) {
  if (finding.code === "CT_CERTIFICATE_VOLUME_HIGH") {
    return {
      detected:
        "An unusually high number of certificates was detected for this domain.",
      why:
        "A high certificate volume may indicate complex infrastructure, frequent changes, or potential misuse.",
      impact:
        "If certificate activities are not properly managed, the risk of impersonation or unauthorized certificate usage may increase.",
      action:
        "Review the certificate issuance history and verify that the certificates belong to authorized domains and services.",
    };
  }

  return {
    detected:
      finding.rationale ||
      "This security signal was detected during the analysis.",
    why:
      "The significance of this finding should be evaluated in the context of the relevant system and infrastructure.",
    impact:
      "The potential impact cannot be determined without validating the available evidence and system context.",
    action:
      "Review the relevant entity and supporting evidence to verify this finding.",
  };
}

export default function FindingsExplorer({
  findings,
}: FindingsExplorerProps) {
  const [selectedId, setSelectedId] = useState<string | null>(
    findings[0]?.id ?? null,
  );
  const [filter, setFilter] = useState<SeverityFilter>("all");
  const [search, setSearch] = useState("");

  const filteredFindings = useMemo(() => {
    return findings.filter((finding) => {
      const matchesSeverity =
        filter === "all" || finding.severity === filter;

      const query = search.toLowerCase();

      const matchesSearch =
        finding.title.toLowerCase().includes(query) ||
        finding.code.toLowerCase().includes(query) ||
        (finding.rationale || "").toLowerCase().includes(query);

      return matchesSeverity && matchesSearch;
    });
  }, [findings, filter, search]);

  const selectedFinding =
    filteredFindings.find((item) => item.id === selectedId) ??
    filteredFindings[0] ??
    null;

  const details = selectedFinding
    ? getFindingDetails(selectedFinding)
    : null;

  const selectedIndex = selectedFinding
    ? filteredFindings.findIndex(
        (item) => item.id === selectedFinding.id,
      )
    : -1;

  const selectRelative = (direction: number) => {
    if (selectedIndex < 0 || filteredFindings.length === 0) return;

    const nextIndex =
      (selectedIndex + direction + filteredFindings.length) %
      filteredFindings.length;

    setSelectedId(filteredFindings[nextIndex].id);
  };

  const filters: { label: string; value: SeverityFilter }[] = [
    { label: "All", value: "all" },
    { label: "Critical", value: "critical" },
    { label: "High", value: "high" },
    { label: "Medium", value: "medium" },
    { label: "Low", value: "low" },
    { label: "Info", value: "info" },
  ];

  return (
    <section className="findings-workspace">
      <header className="findings-workspace-header">
        <div>
          <span className="domain-report-kicker">
            SECURITY ANALYSIS
          </span>
          <h2>Findings Investigation Workspace</h2>
          <p>
            Explore detected security findings and their recommended actions.
          </p>
        </div>

        <span className="domain-report-count">
          {findings.length} FINDINGS
        </span>
      </header>

      <div className="findings-workspace-body">
        <aside className="findings-browser">
          <input
            className="findings-search"
            type="search"
            placeholder="Search findings..."
            value={search}
            onChange={(event) => setSearch(event.target.value)}
          />

          <div className="findings-filters">
            {filters.map((item) => (
              <button
                key={item.value}
                type="button"
                className={
                  filter === item.value ? "active" : ""
                }
                onClick={() => {
                  setFilter(item.value);
                  setSelectedId(null);
                }}
              >
                {item.label}
                {item.value !== "all" &&
                  ` (${findings.filter(
                    (finding) => finding.severity === item.value,
                  ).length})`}
                {item.value === "all" && ` (${findings.length})`}
              </button>
            ))}
          </div>

          <div className="findings-list">
            {filteredFindings.map((finding) => (
              <button
                type="button"
                key={finding.id}
                className={`finding-list-item ${
                  selectedFinding?.id === finding.id ? "selected" : ""
                }`}
                onClick={() => setSelectedId(finding.id)}
              >
                <span
                  className={`finding-severity-dot ${finding.severity}`}
                />

                <span className="finding-list-content">
                  <strong>{finding.title}</strong>
                  <small>{severityLabel(finding.severity)}</small>
                  <small>{finding.code}</small>
                </span>

                <span className="finding-list-arrow">›</span>
              </button>
            ))}

            {filteredFindings.length === 0 && (
              <div className="findings-empty">
                No findings match your search.
              </div>
            )}
          </div>

          <footer className="findings-list-footer">
            Showing {filteredFindings.length} of {findings.length} findings
          </footer>
        </aside>

        <div className="finding-detail-panel">
          {selectedFinding && details ? (
            <>
              <header className="finding-detail-header">
                <div>
                  <span
                    className={`finding-severity-badge ${selectedFinding.severity}`}
                  >
                    {severityLabel(selectedFinding.severity)}
                  </span>

                  <small>{selectedFinding.code}</small>

                  <h2>{selectedFinding.title}</h2>
                  <p>{details.detected}</p>
                </div>

                <div className="finding-navigation">
                  <button
                    type="button"
                    disabled={filteredFindings.length <= 1}
                    onClick={() => selectRelative(-1)}
                    aria-label="Previous finding"
                  >
                    ‹
                  </button>

                  <span>
                    {selectedIndex + 1} of {filteredFindings.length}
                  </span>

                  <button
                    type="button"
                    disabled={filteredFindings.length <= 1}
                    onClick={() => selectRelative(1)}
                    aria-label="Next finding"
                  >
                    ›
                  </button>
                </div>
              </header>

              <div className="finding-detail-metrics">
                <article>
                  <span>01</span>
                  <strong>Detection</strong>
                  <p>Security signal identified</p>
                </article>

                <article>
                  <span>02</span>
                  <strong>Assessment</strong>
                  <p>Context and significance</p>
                </article>

                <article>
                  <span>03</span>
                  <strong>Response</strong>
                  <p>Recommended action</p>
                </article>
              </div>

              <div className="finding-detail-sections">
                <article>
                  <span className="detail-icon">ⓘ</span>
                  <div>
                    <strong>What Was Detected?</strong>
                    <p>{details.detected}</p>
                  </div>
                </article>

                <article>
                  <span className="detail-icon">◎</span>
                  <div>
                    <strong>Why Does It Matter?</strong>
                    <p>{details.why}</p>
                  </div>
                </article>

                <article>
                  <span className="detail-icon warning">⚠</span>
                  <div>
                    <strong>Potential Impact</strong>
                    <p>{details.impact}</p>
                  </div>
                </article>

                <article className="recommended-action">
                  <span className="detail-icon">ϟ</span>
                  <div>
                    <strong>Recommended Action</strong>
                    <p>{details.action}</p>
                  </div>
                </article>
              </div>

              {selectedFinding.entity && (
                <div className="finding-related-entity">
                  Related Entity: {selectedFinding.entity}
                </div>
              )}
            </>
          ) : (
            <div className="findings-empty detail-empty">
              <span>◎</span>
              <h3>No Finding Selected</h3>
              <p>Select a finding from the list to view its details.</p>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
