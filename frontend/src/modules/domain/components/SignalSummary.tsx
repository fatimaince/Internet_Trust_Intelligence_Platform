interface SignalSummaryProps {
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export default function SignalSummary({
  critical,
  high,
  medium,
  low,
}: SignalSummaryProps) {
  const signals = [
    { label: "Critical", value: critical },
    { label: "High", value: high },
    { label: "Medium", value: medium },
    { label: "Low", value: low },
  ];

  return (
    <section className="signal-summary">
      <h2>Signal Summary</h2>

      <div className="signal-grid">
        {signals.map((signal) => (
          <article
            className="signal-card"
            key={signal.label}
          >
            <span>{signal.label}</span>
            <strong>{signal.value}</strong>
          </article>
        ))}
      </div>
    </section>
  );
}
