import { severityLabel } from "../lib/format.ts";

/** Color alone does not convey meaning: every badge includes a text label. */
export function SeverityBadge({ severity }: { severity: string }) {
  return <span className={`badge sev-${severity}`}>{severityLabel(severity)}</span>;
}
