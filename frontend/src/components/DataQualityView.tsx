import { QUALITY_KEYS, qualityLabel } from "../lib/format.ts";

export function DataQualityView({ data }: { data: Record<string, number> | null | undefined }) {
  if (!data) return null;
  const keys = QUALITY_KEYS.filter((k) => k in data);
  if (keys.length === 0) return null;
  return (
    <section aria-label="Veri kalitesi">
      <h3>Veri kalitesi</h3>
      <dl className="facts">
        {keys.map((k) => (
          <div key={k}><dt>{qualityLabel(k)}</dt><dd>{data[k]}</dd></div>
        ))}
      </dl>
    </section>
  );
}
