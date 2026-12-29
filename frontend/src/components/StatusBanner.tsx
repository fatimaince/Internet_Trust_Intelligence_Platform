import { formatDateTime, statusLabel } from "../lib/format.ts";
import type { AnalysisView } from "../types/api.ts";

export function StatusBanner({ analysis }: { analysis: AnalysisView }) {
  const inProgress = analysis.status === "pending" || analysis.status === "running";
  return (
    <div className={`status status-${analysis.status}`} role="status" aria-live="polite">
      <span className="status-label">{statusLabel(analysis.status)}</span>
      {inProgress && <span> — DNS ve ASN sorguları çalışıyor, bu birkaç saniye sürebilir…</span>}
      {analysis.status === "completed" && <span> — {formatDateTime(analysis.completed_at)}</span>}
      {analysis.status === "failed" && (
        <span> — {analysis.error_message ?? "Analiz başarısız oldu."} Elde edilen kısmi sonuçlar varsa aşağıda gösterilir.</span>
      )}
    </div>
  );
}
