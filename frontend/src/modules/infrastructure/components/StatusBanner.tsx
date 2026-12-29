import { formatDateTime } from "../lib/format.ts";
import type { AnalysisView } from "../types/api.ts";

export function StatusBanner({ analysis }: { analysis: AnalysisView }) {
  const inProgress = analysis.status === "pending" || analysis.status === "running";
  const label = analysis.status === "completed"
    ? "Kontrol tamamlandı"
    : analysis.status === "failed"
      ? "Kontrol tamamlanamadı"
      : analysis.status === "pending"
        ? "Kontrol sırada"
        : "Kontrol sürüyor";

  return (
    <div className={"status status-" + analysis.status} role="status" aria-live="polite">
      <span className="status-label">{label}</span>
      {inProgress && <span> — Alan adı ve ağ kayıtları inceleniyor. Sonuçlar hazır olduğunda bu sayfa güncellenecek.</span>}
      {analysis.status === "completed" && <span> — {formatDateTime(analysis.completed_at)}</span>}
      {analysis.status === "failed" && (
        <span> — {analysis.error_message ?? "Analiz sırasında bir sorun oluştu."} Elde edilen kısmi bilgiler varsa aşağıda gösterilir.</span>
      )}
    </div>
  );
}
