import { formatDateTime } from "../lib/format.ts";
import type { AnalysisView } from "../types/api.ts";

export function StatusBanner({ analysis }: { analysis: AnalysisView }) {
  const inProgress = analysis.status === "pending" || analysis.status === "running";
  const label = analysis.status === "completed"
    ? "Check completed"
    : analysis.status === "failed"
      ? "Check could not be completed"
      : analysis.status === "pending"
        ? "Check queued"
        : "Check in progress";

  return (
    <div className={"status status-" + analysis.status} role="status" aria-live="polite">
      <span className="status-label">{label}</span>
      {inProgress && <span> — Domain and network records are being inspected. This page will update when results are ready.</span>}
      {analysis.status === "completed" && <span> — {formatDateTime(analysis.completed_at)}</span>}
      {analysis.status === "failed" && (
        <span> — {analysis.error_message ?? "An issue occurred during the analysis."} Any partial information retrieved is shown below.</span>
      )}
    </div>
  );
}
