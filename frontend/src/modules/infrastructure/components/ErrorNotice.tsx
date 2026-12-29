import { describeError } from "../lib/errors.ts";

export function ErrorNotice({ error, onRetry }: { error: unknown; onRetry?: () => void }) {
  const d = describeError(error);
  return (
    <div className="notice notice-error" role="alert">
      <strong>{d.title}</strong>
      <p>{d.message}</p>
      {d.hint && <p className="hint">{d.hint}</p>}
      {onRetry && <button type="button" className="secondary" onClick={onRetry}>Tekrar dene</button>}
    </div>
  );
}
