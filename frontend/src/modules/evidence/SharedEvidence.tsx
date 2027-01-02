import { useEffect, useMemo, useState } from "react";
import type { AssessmentDetail, Severity } from "../../types/integration";
import { loadModule, type ModuleEvidence, type ModuleName } from "./load";
import "./evidence.css";

type State = "loading" | "error" | "missing" | ModuleEvidence;

const MODULES: ModuleName[] = ["domain", "infrastructure", "behavior", "reputation"];
const labels: Record<ModuleName, string> = {
  domain: "Domain", infrastructure: "Infrastructure", behavior: "Behavior", reputation: "Reputation",
};
const severities: Severity[] = ["critical", "high", "medium", "low", "info"];
const severityLabels: Record<Severity, string> = {
  critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info",
};
const sourceNames = new Map([
  ["dns", "DNS records"], ["team_cymru_dns", "Internet routing records"], ["analysis_history", "Previous scans"],
  ["virustotal", "VirusTotal"], ["urlhaus", "URLhaus"], ["abuseipdb", "AbuseIPDB"],
  ["openphish", "OpenPhish"], ["alienvault_otx", "AlienVault OTX"],
]);
const sourceName = (value: string | null) => value ? sourceNames.get(value) ?? value.replace(/_/g, " ").toUpperCase() : "Source not specified";
const rank = (value: Severity) => {
  const index = severities.indexOf(value);
  return index < 0 ? severities.length : index;
};
const date = (value: string) => {
  const when = new Date(value);
  return Number.isFinite(when.getTime()) ? when.toLocaleString("tr-TR") : "—";
};

export default function SharedEvidence({ detail }: { detail: AssessmentDetail }) {
  const [states, setStates] = useState<Partial<Record<ModuleName, State>>>({});
  const [attempt, setAttempt] = useState(0);
  const [module, setModule] = useState("");
  const [level, setLevel] = useState("");
  // Avoid repeating requests when the same report is re-rendered.
  const key = JSON.stringify(detail.modules.map(run => [run.module, run.persistence_status === "saved" ? run.analysis_id : null]));

  useEffect(() => {
    const controller = new AbortController();
    const runs = new Map<ModuleName, string | null>(JSON.parse(key));
    const initial: Partial<Record<ModuleName, State>> = {};
    for (const name of MODULES) {
      const id = runs.get(name);
      initial[name] = id ? "loading" : "missing";
      if (!id) continue;
      const finish = (state: State) => {
        if (!controller.signal.aborted) setStates(current => ({ ...current, [name]: state }));
      };
      loadModule(name, id, controller.signal).then(finish, () => finish("error"));
    }
    setStates(initial);
    return () => controller.abort();
  }, [key, detail.assessment_id, attempt]);

  const ready = MODULES.flatMap(name => {
    const state = states[name];
    return state && typeof state === "object" ? [{ name, state }] : [];
  });
  const failed = MODULES.filter(name => states[name] === "error");
  const missing = MODULES.filter(name => states[name] === "missing");
  const loading = MODULES.some(name => !states[name] || states[name] === "loading");
  const findings = useMemo(
    () => ready.flatMap(({ state }) => state.findings).sort((a, b) => rank(a.severity) - rank(b.severity)),
    [states],
  );
  const shown = findings.filter(item => (!module || item.module === module) && (!level || item.severity === level));

  return (
    <section className="shared-evidence" aria-label="Findings and evidence">
      <header>
        <h3>Findings and evidence ({shown.length})</h3>
        <div className="evidence-filters">
          <label>Module
            <select value={module} onChange={event => setModule(event.target.value)}>
              <option value="">All</option>
              {MODULES.map(name => <option key={name} value={name}>{labels[name]}</option>)}
            </select>
          </label>
          <label>Severity
            <select value={level} onChange={event => setLevel(event.target.value)}>
              <option value="">All</option>
              {severities.map(name => <option key={name} value={name}>{severityLabels[name]}</option>)}
            </select>
          </label>
        </div>
      </header>

      {loading && <p role="status">Loading evidence…</p>}
      {failed.length > 0 && !loading && (
        <div className="evidence-error" role="alert">
          <p>{failed.map(name => labels[name]).join(", ")} findings could not be loaded. The list may be incomplete.</p>
          <button type="button" onClick={() => setAttempt(value => value + 1)}>Try again</button>
        </div>
      )}

      {shown.length > 0 ? (
        <ul className="evidence-findings">
          {shown.map(item => (
            <li key={item.key} data-testid="shared-finding">
              <div className="evidence-meta">
                <span className={`evidence-level level-${item.severity}`}>{severityLabels[item.severity] ?? item.severity}</span>
                <span>{labels[item.module]}{item.anomaly && " · Anomali"}</span>
              </div>
              <h4>{item.title}</h4>
              {item.rationale && <p>{item.rationale}</p>}
              {item.evidence.length > 0 && (
                <details>
                  <summary>{item.evidence.length} evidence</summary>
                  <ul>
                    {item.evidence.map(row => (
                      <li key={row.id}>
                        <strong>{sourceName(row.source)}</strong> <time>{date(row.observedAt)}</time>
                        <p>{row.description}</p>
                        <small>{row.entity}</small>
                      </li>
                    ))}
                  </ul>
                </details>
              )}
            </li>
          ))}
        </ul>
      ) : !loading && (
        <p>{findings.length ? "No findings match these filters."
          : failed.length || missing.length ? "No findings are available in the reports that loaded. This does not prove that the address is safe."
          : "No saved findings. This does not prove that the address is safe."}</p>
      )}

      {!loading && (
        <ul className="evidence-notes">
          {missing.map(name => <li key={name}>{labels[name]}: No saved report.</li>)}
          {ready.filter(({ state }) => !state.detailed).map(({ name, state }) => (
            <li key={name}>{labels[name]}: A finding summary is shown; this module does not save detailed evidence.
              {state.sources.length > 0 && ` Responding sources: ${state.sources.map(sourceName).join(", ")}.`}</li>
          ))}
          {ready.filter(({ state }) => state.unlinked > 0).map(({ name, state }) => (
            <li key={name + "-unlinked"}>{labels[name]}: {state.unlinked} evidence items did not match a listed finding.</li>
          ))}
        </ul>
      )}
    </section>
  );
}
