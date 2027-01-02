
export interface DnsRecord {
  type: string;
  name: string;
  value: string;
  ttl?: number | null;
}

interface DnsRecordsProps {
  records: DnsRecord[];
}

export default function DnsRecords({ records }: DnsRecordsProps) {
  return (
    <section className="domain-section">
      <h2>DNS Records</h2>

      {records.length === 0 ? (
        <p>DNS record data is not available yet.</p>
      ) : (
        <div className="dns-record-list">
          {records.map((record, index) => (
            <article className="dns-record" key={`${record.type}-${record.name}-${index}`}>
              <strong>{record.type}</strong>
              <span>{record.name}</span>
              <code>{record.value}</code>
              {record.ttl != null && <small>TTL: {record.ttl}</small>}
            </article>
          ))}
        </div>
      )}
    </section>
  );
}
