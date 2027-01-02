import { useState } from "react";
import type { DomainFindingView } from "../types/api";

interface FindingsExplorerProps {
  findings: DomainFindingView[];
}


function severityLabel(severity: DomainFindingView["severity"]) {
  const labels: Record<DomainFindingView["severity"], string> = {
    critical: "Critical",
    high: "High",
    medium: "Medium",
    low: "Low",
    info: "Info",
  };
  return labels[severity];
}

function getFindingTitle(finding: DomainFindingView) {
  if (finding.code === "DNSSEC_DISABLED") return "DNSSEC Disabled";
  if (finding.code === "CT_CERTIFICATE_VOLUME_HIGH") return "High Certificate Volume";
  return finding.title;
}

function getFindingDetails(finding: DomainFindingView) {
  if (finding.code === "CT_CERTIFICATE_VOLUME_HIGH") {
    return {
      detected: "An unusually high number of certificates was detected for this domain.",
      why: "A high certificate volume may indicate complex infrastructure, frequent changes, or potential misuse.",
      impact: "If certificate activities are not properly managed, the risk of impersonation or unauthorized certificate usage may increase.",
      action: "Review the certificate issuance history and verify that the certificates belong to authorized domains and services.",
    };
  }
  if (finding.code === "DNSSEC_DISABLED") {
    return {
      detected: "DNSSEC is not enabled for this domain. This may limit the ability to verify DNS responses.",
      why: "DNSSEC helps verify that DNS responses have not been altered in transit.",
      impact: "Without DNSSEC, users may be more exposed to certain DNS spoofing and cache-poisoning attacks.",
      action: "Enable DNSSEC with your DNS provider and verify the DS record at the parent zone.",
    };
  }
  return {
    detected: finding.rationale || "This security signal was detected during the analysis.",
    why: "The significance of this finding should be evaluated in the context of the relevant system and infrastructure.",
    impact: "The potential impact cannot be determined without validating the available evidence and system context.",
    action: "Review the relevant entity and supporting evidence to verify this finding.",
  };
}

export default function FindingsExplorer({ findings }: FindingsExplorerProps) {
  const [selectedId, setSelectedId] = useState<string | null>(findings[0]?.id ?? null);
  const [activeSeverity, setActiveSeverity] = useState<string>("all");
  const filteredFindings = activeSeverity === "all"
    ? findings
    : findings.filter((item) => item.severity === activeSeverity);
  const selectedFinding =
    filteredFindings.find((item) => item.id === selectedId) ??
    filteredFindings[0] ??
    null;

  const details = selectedFinding ? getFindingDetails(selectedFinding) : null;
  const selectedIndex = selectedFinding
    ? filteredFindings.findIndex((item) => item.id === selectedFinding.id)
    : -1;

  const selectRelative = (direction: number) => {
    if (selectedIndex < 0 || filteredFindings.length === 0) return;
    const nextIndex = (selectedIndex + direction + filteredFindings.length) % filteredFindings.length;
    setSelectedId(filteredFindings[nextIndex].id);
  };

  return (
    <section className="findings-workspace findings-workspace-clean">
      <header className="findings-workspace-header">
        <div>
          <span className="domain-report-kicker">SECURITY ANALYSIS</span>
          <h2>Security Findings</h2>
          <p>Detected issues, their potential impact and recommended actions.</p>
        </div>
        <span className="domain-report-count">{findings.length} {findings.length === 1 ? "FINDING" : "FINDINGS"}</span>
      </header>

      <div className="findings-workspace-body">
        <aside className="findings-browser" aria-label="Finding list">
          <div className="finding-severity-filters" role="group" aria-label="Filter findings by severity">
            {["all", "critical", "high", "medium", "low", "info"].map((severity) => (
              <button
                type="button"
                key={severity}
                className={`finding-filter-chip ${activeSeverity === severity ? "active" : ""} ${severity}`}
                onClick={() => {
                  setActiveSeverity(severity);
                  const next = severity === "all" ? findings : findings.filter((item) => item.severity === severity);
                  setSelectedId(next[0]?.id ?? null);
                }}
                aria-pressed={activeSeverity === severity}
              >
                {severity === "all" ? "All" : severityLabel(severity as DomainFindingView["severity"])}
                <span>{severity === "all" ? findings.length : findings.filter((item) => item.severity === severity).length}</span>
              </button>
            ))}
          </div>
          <div className="findings-list">
            {filteredFindings.map((finding) => (
              <button
                type="button"
                key={finding.id}
                className={`finding-list-item ${selectedFinding?.id === finding.id ? "selected" : ""}`}
                onClick={() => setSelectedId(finding.id)}
                aria-pressed={selectedFinding?.id === finding.id}
              >
                <span className={`finding-severity-dot ${finding.severity}`} />
                <span className="finding-list-content">
                  <strong>{getFindingTitle(finding)}</strong>
                  <small>{severityLabel(finding.severity)} · {finding.code}</small>
                </span>
                <span className="finding-list-arrow" aria-hidden="true">›</span>
              </button>
            ))}
            {filteredFindings.length === 0 && (
              <div className="findings-empty">No findings in this severity level.</div>
            )}
          </div>
          <footer className="findings-list-footer">
            {filteredFindings.length} {filteredFindings.length === 1 ? "finding" : "findings"} shown
          </footer>
        </aside>

        <div className="finding-detail-panel">
          {selectedFinding && details ? (
            <>
              <header className="finding-detail-header">
                <div>
                  <small>{selectedFinding.code}</small>
                  <h2>{getFindingTitle(selectedFinding)}</h2>
                  <p>{details.detected}</p>
                </div>
                <div className="finding-navigation">
                  <button
                    type="button"
                    disabled={filteredFindings.length <= 1}
                    onClick={() => selectRelative(-1)}
                    aria-label="Previous finding"
                  >‹</button>
                  <span>{selectedIndex + 1} / {filteredFindings.length}</span>
                  <button
                    type="button"
                    disabled={filteredFindings.length <= 1}
                    onClick={() => selectRelative(1)}
                    aria-label="Next finding"
                  >›</button>
                </div>
              </header>

              <div className="finding-detail-sections">
                <article>
                  <div>
                    <strong>Why It Matters</strong>
                    <p>{details.why}</p>
                  </div>
                </article>
                <article>
                  <div>
                    <strong>Potential Impact</strong>
                    <p>{details.impact}</p>
                  </div>
                </article>
                <article className="recommended-action">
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
              <span aria-hidden="true">◎</span>
              <h3>No Finding Selected</h3>
              <p>Select a finding from the list to view its details.</p>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
