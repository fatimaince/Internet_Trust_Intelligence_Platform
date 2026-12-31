
interface CtSectionProps {
  records: {
    name: string;
    issuer?: string;
    date?: string;
  }[];
}

export default function CtSection({ records }: CtSectionProps) {
  return (
    <section className="domain-section">
      <h2>Certificate Transparency</h2>

      {records.length === 0 ? (
        <p>No certificate transparency records available.</p>
      ) : (
        records.map((record, index) => (
          <article className="dns-record" key={`${record.name}-${index}`}>
            <strong>{record.name}</strong>
            {record.issuer && <span>Issuer: {record.issuer}</span>}
            {record.date && <small>Date: {record.date}</small>}
          </article>
        ))
      )}
    </section>
  );
}
