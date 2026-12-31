
interface TlsSectionProps {
  data: Record<string, string | number | boolean | null | undefined>;
}

export default function TlsSection({ data }: TlsSectionProps) {
  return (
    <section className="domain-section">
      <h2>TLS Security</h2>

      {Object.entries(data).length === 0 ? (
        <p>No TLS information available.</p>
      ) : (
        Object.entries(data).map(([key, value]) => (
          <article className="dns-record" key={key}>
            <strong>{key}</strong>
            <span>{value == null ? "Not available" : String(value)}</span>
          </article>
        ))
      )}
    </section>
  );
}
