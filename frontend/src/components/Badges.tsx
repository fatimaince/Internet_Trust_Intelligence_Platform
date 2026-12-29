import { severityLabel } from "../lib/format.ts";

/** Renk tek başına anlam taşımaz: her rozet metin etiketi içerir. */
export function SeverityBadge({ severity }: { severity: string }) {
  return <span className={`badge sev-${severity}`}>{severityLabel(severity)}</span>;
}
