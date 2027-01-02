import { useEffect, useState } from "react";
import { DataQualityView } from "../components/DataQualityView.tsx";
import { ErrorNotice } from "../components/ErrorNotice.tsx";
import { EvidenceList } from "../components/EvidenceList.tsx";
import { FindingsList } from "../components/FindingsList.tsx";
import { NetworkTable } from "../components/NetworkTable.tsx";
import { ScoreBreakdownView } from "../components/ScoreBreakdownView.tsx";
import { ScoreCard } from "../components/ScoreCard.tsx";
import { SharedResultView } from "../components/SharedResultView.tsx";
import { StatusBanner } from "../components/StatusBanner.tsx";
import { Tabs } from "../components/Tabs.tsx";
import { useAnalysisPolling } from "../hooks/useAnalysisPolling.ts";
import { useAnalysisResults } from "../hooks/useAnalysisResults.ts";
import { formatDateTime } from "../lib/format.ts";
import { explainFinding, getAssessmentSummary } from "../lib/explanations.ts";

export function AnalysisPage({ id }: { id: string }) {
  const { analysis, error, done } = useAnalysisPolling(id);
  const results = useAnalysisResults(id, done);
  const [tab, setTab] = useState("summary");

  useEffect(() => { setTab("summary"); }, [id]);
  useEffect(() => { if (analysis) document.title = analysis.domain + " — Infrastructure check"; }, [analysis]);

  if (error !== null && analysis === null) {
    return (
      <section className="panel">
        <ErrorNotice error={error} />
        <p><a href="#/">← Start a new check</a></p>
      </section>
    );
  }
  if (analysis === null) return <p className="muted" role="status">Loading analysis result…</p>;

  const findings = results.findings;
  const summary = getAssessmentSummary(analysis, findings);
  const riskFindings = (findings ?? []).filter((finding) =>
    (finding.category === "indicator" || finding.category === "anomaly") && finding.severity !== "info"
  );
  const tabs = [
    { id: "summary", label: "Plain-language summary" },
    { id: "findings", label: "Finding explanations" },
    { id: "evidence", label: "Evidence" },
    { id: "network", label: "IP / ASN network" },
    { id: "technical", label: "Technical details" },
  ];

  return (
    <>
      <div className="analysis-back"><a href="#/">← New check</a><span>Analysis time: {formatDateTime(analysis.completed_at || analysis.created_at)}</span></div>
      <header className="page-head friendly-page-head">
        <div><p className="eyebrow">INFRASTRUCTURE ANALYSIS</p><h2>{analysis.domain}</h2></div>
        <StatusBanner analysis={analysis} />
      </header>
      {error !== null && <ErrorNotice error={error} />}
      <ScoreCard analysis={analysis} />
      <p className="infrastructure-policy-note">
        <strong>Risk score scope:</strong> In this version, Infrastructure rules are informational or low severity. A single infrastructure signal is not a high or critical threat by itself; consider the findings and data confidence score together.
      </p>

      {!done && error === null && (
        <section className="processing-explainer" role="status">
          <strong>Check in progress</strong>
          <p>The domain's DNS records and network provider information are being collected. This page will update automatically when results are ready.</p>
        </section>
      )}

      {done && (
        <>
          <Tabs tabs={tabs} active={tab} onChange={setTab} idPrefix="analysis" />
          {results.loading && <p className="muted" role="status">Loading findings, evidence, and network information…</p>}
          {results.errors.map((item, index) => <ErrorNotice key={index} error={item} />)}

          <div role="tabpanel" id={"analysis-panel-" + tab} aria-labelledby={"analysis-tab-" + tab} className="tabpanel" tabIndex={0}>
            {tab === "summary" && (
              <div className="plain-report">
                <section className={"assessment-summary tone-" + summary.tone}>
                  <p className="eyebrow">WHAT DOES THE RESULT MEAN?</p>
                  <h3>{summary.headline}</h3>
                  <p>{summary.message}</p>
                  <div className="recommended-action">
                    <strong>Ne yapabilirsiniz?</strong>
                    <p>{summary.nextStep}</p>
                  </div>
                </section>

                <section className="plain-metrics" aria-label="Analysis summary">
                  <article><strong>{findings === null ? "—" : findings.length}</strong><span>Total findings</span></article>
                  <article><strong>{findings === null ? "—" : riskFindings.length}</strong><span>Indicators to verify</span></article>
                  <article><strong>{results.network === null ? "—" : results.network.length}</strong><span>IP addresses found</span></article>
                </section>

                <section className="confidence-explainer">
                  <div><p className="eyebrow">HOW COMPLETE IS THE DATA?</p><h3>Result confidence</h3></div>
                  <p>{summary.confidenceText}</p>
                  <p className="muted">This score describes the sufficiency of data collected for the analysis, not the site's safety.</p>
                </section>

                <section className="overview-findings">
                  <div className="section-heading">
                    <div><p className="eyebrow">REVIEW THESE FIRST</p><h3>Key findings</h3></div>
                    <span>{riskFindings.length} indicators</span>
                  </div>
                  {findings === null ? (
                    <p className="empty">Findings could not be loaded. Refresh the page to try again.</p>
                  ) : riskFindings.length === 0 ? (
                    <p className="plain-empty">No findings contributing to the risk score are shown in this analysis. Review informational and data quality records in the “Finding explanations” section.</p>
                  ) : (
                    <ul className="preview-findings">
                      {riskFindings.slice(0, 3).map((finding) => {
                        const explanation = explainFinding(finding);
                        return <li key={finding.id}><span className={"severity-dot sev-" + finding.severity} /><div><strong>{explanation.heading}</strong><p>{explanation.meaning}</p></div></li>;
                      })}
                    </ul>
                  )}
                  {findings !== null && findings.length > 0 && (
                    <button type="button" className="secondary" onClick={() => setTab("findings")}>View all findings with plain-language explanations</button>
                  )}
                </section>

                <section className="scope-note report-scope">
                  <strong>Report limitations</strong>
                  <p>This module inspects DNS, IP addresses, and network routing records. It does not inspect website text, login pages, files, or malware content. This report alone should not be used to decide whether a site is safe or malicious.</p>
                </section>
              </div>
            )}

            {tab === "findings" && (
              <div className="technical-section">
                <div className="section-heading">
                  <div><p className="eyebrow">WHAT WAS FOUND, AND WHAT DOES IT MEAN?</p><h3>Finding explanations</h3></div>
                  <span>{findings?.length ?? 0} records</span>
                </div>
                {findings ? <FindingsList findings={findings} /> : <p className="empty">Findings could not be retrieved.</p>}
              </div>
            )}

            {tab === "evidence" && (
              <div className="technical-section">
                <div className="section-heading"><div><p className="eyebrow">EVIDENCE BEHIND THE RESULT</p><h3>Evidence and sources</h3></div></div>
                {results.evidence ? <EvidenceList data={results.evidence} /> : <p className="empty">Evidence could not be retrieved.</p>}
              </div>
            )}

            {tab === "network" && (
              <div className="technical-section">
                <div className="section-heading"><div><p className="eyebrow">HOW DOES THE SITE CONNECT?</p><h3>IP addresses and network organizations</h3></div></div>
                {results.network ? <NetworkTable rows={results.network} /> : <p className="empty">Network information could not be retrieved.</p>}
              </div>
            )}

            {tab === "technical" && (
              <div className="technical-section">
                <p className="plain-intro">This section is for users familiar with technical terminology or interested in the report's calculation details. First-time users do not need to open it.</p>
                <DataQualityView data={analysis.data_quality} />
                {results.detail?.score_breakdown && <ScoreBreakdownView breakdown={results.detail.score_breakdown} />}
                {results.moduleResult && (
                  <details className="technical-details-block">
                    <summary>Technical result shared with other modules</summary>
                    <SharedResultView result={results.moduleResult} />
                  </details>
                )}
                <p className="muted">Scoring model: {analysis.score_model_version ?? "—"} · Analysis date: {formatDateTime(analysis.completed_at || analysis.created_at)}</p>
              </div>
            )}
          </div>
        </>
      )}
    </>
  );
}
