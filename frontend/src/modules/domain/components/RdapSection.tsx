
interface RdapSectionProps {
  data: Record<string, string | number | null | undefined>;
}

export default function RdapSection({ data }: RdapSectionProps) {
  return (
    <section className="domain-section">
      <h2>RDAP Registration Information</h2>

      {Object.entries(data).length === 0 ? (
        <p>No registration information available.</p>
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
