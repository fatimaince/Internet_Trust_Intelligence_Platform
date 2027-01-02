import { useMemo, useState } from "react";
import type { ChangeEvent } from "react";
import { formatDateTime, sourceLabel } from "../lib/format.ts";
import { formatRaw, groupEvidence } from "../lib/evidence.ts";
import type { EvidenceResponse } from "../types/api.ts";
import { SeverityBadge } from "./Badges.tsx";

const SOURCE_HELP: Record<string, string> = {
  dns: "DNS response showing which IP addresses the domain resolves to.",
  team_cymru_dns: "Network number and prefix information for the network announcing the IP address. This source does not identify physical location.",
  analysis_history: "Comparison information from previous checks of this domain.",
};

export function EvidenceList({ data }: { data: EvidenceResponse }) {
  const [source, setSource] = useState("");
  const sources = useMemo(
    () => [...new Set(data.items.map((item) => item.source).filter((value): value is NonNullable<typeof value> => !!value))],
    [data.items],
  );
  const groups = useMemo(
    () => groupEvidence(data.items.filter((item) => !source || item.source === source)),
    [data.items, source],
  );

  return (
    <section aria-label="Analysis evidence">
      <p className="plain-intro">
        Evidence shows which real records the system observed. It helps verify why a finding was reported;
        a single record does not prove that a site is malicious.
      </p>

      {data.source_summary.length > 0 && (
        <div className="source-summary-grid">
          {data.source_summary.map((item) => (
            <article key={item.source_code}>
              <span>{sourceLabel(item.source_code)}</span>
              <strong>{item.evidence_count}</strong>
              <small>{item.entity_count} distinct addresses or records</small>
              <p>{SOURCE_HELP[item.source_code] ?? "Data source used in the analysis."}</p>
              <small>First seen: {formatDateTime(item.first_observed_at)} · Last seen: {formatDateTime(item.last_observed_at)}</small>
            </article>
          ))}
        </div>
      )}

      <div className="filters">
        <div className="field">
          <label htmlFor="f-source">Filter by source</label>
          <select id="f-source" value={source} onChange={(event: ChangeEvent<HTMLSelectElement>) => setSource(event.target.value)}>
            <option value="">All sources</option>
            {sources.map((value) => <option key={value} value={value}>{sourceLabel(value)}</option>)}
          </select>
        </div>
      </div>

      {groups.length === 0 && <p className="empty">No evidence to display.</p>}
      {groups.map((group) => (
        <section key={group.findingId ?? group.findingCode} className="evidence-group" aria-label="Evidence for a finding">
          <h4>{group.items[0]?.finding_code ? "Finding: " + group.items[0].finding_code : "No associated finding"} <span className="muted">({group.items.length} records)</span></h4>
          <ul className="cards">
            {group.items.map((item) => {
              const raw = formatRaw(item.raw);
              return (
                <li key={item.id}>
                  <article className="card evidence">
                    <header>
                      <span className="tag">{sourceLabel(item.source)}</span>
                      <SeverityBadge severity={item.severity} />
                      <code className="code">{item.entity}</code>
                    </header>
                    <p>{item.description}</p>
                    <p className="muted">Recorded: {formatDateTime(item.observed_at)}</p>
                    {raw && <details><summary>Show raw data record</summary><pre>{raw}</pre></details>}
                  </article>
                </li>
              );
            })}
          </ul>
        </section>
      ))}
    </section>
  );
}
