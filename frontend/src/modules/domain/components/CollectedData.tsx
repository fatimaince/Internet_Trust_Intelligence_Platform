import type { ReactNode } from "react";

type Values = Record<string, string | number | null>;

interface Collected {
  rdap?: Values;
  tls?: Values;
  dns?: Record<string, string[]>;
  certificates?: {
    common_name?: string | null;
    issuer?: string | null;
    not_before?: string | null;
  }[];
}

function formatDate(value: unknown): string {
  const date = new Date(String(value));
  return value && !Number.isNaN(date.getTime())
    ? date.toLocaleDateString("en-GB", {
        day: "numeric",
        month: "short",
        year: "numeric",
        timeZone: "UTC",
      })
    : "Not available";
}

function Card({
  title,
  children,
  className = "",
}: {
  title: string;
  children: ReactNode;
  className?: string;
}) {
  return (
    <article className={`domain-collected-card ${className}`.trim()}>
      <h3 className="domain-collected-card-title">{title}</h3>
      <div className="domain-collected-card-body">{children}</div>
    </article>
  );
}

function Rows({ items }: { items: [string, ReactNode][] }) {
  return (
    <>
      {items.map(([label, value], index) => (
        <div className="domain-collected-row" key={`${label}-${index}`}>
          <span className="domain-collected-label">{label}</span>
          <span className="domain-collected-value">
            {value || "Not available"}
          </span>
        </div>
      ))}
    </>
  );
}

export default function CollectedData({ data }: { data?: unknown }) {
  // Analyses performed before this field was added do not contain this data.
  if (!data) return null;

  const { rdap = {}, tls = {}, dns = {}, certificates = [] } = data as Collected;
  const records: [string, ReactNode][] = Object.entries(dns).flatMap(
    ([type, values]) =>
      values.map((value): [string, ReactNode] => [type, value]),
  );
  const age = rdap.domain_age_days;

  return (
    <section className="domain-collected-data">
      <h2>COLLECTED DOMAIN DATA</h2>

      <div className="domain-collected-grid">
        <Card title="DNS Records">
          {records.length ? (
            <Rows items={records} />
          ) : (
            <p className="domain-collected-label">No DNS data.</p>
          )}
        </Card>

        <Card title="Domain Registration">
          <Rows
            items={[
              ["Registrar", rdap.registrar],
              [
                "Domain age",
                age == null
                  ? null
                  : `${(Number(age) / 365.25).toFixed(1)} years`,
              ],
              ["Registered", formatDate(rdap.registration_date)],
              ["Expires", formatDate(rdap.expiration_date)],
            ]}
          />
        </Card>

        <Card title="TLS Certificate">
          {tls.issuer || tls.valid_to ? (
            <Rows
              items={[
                ["Issuer", tls.issuer],
                ["Valid from", formatDate(tls.valid_from)],
                ["Valid until", formatDate(tls.valid_to)],
              ]}
            />
          ) : (
            <p className="domain-collected-warning">
              TLS certificate could not be read or verified. Do not treat this
              domain as safe.
            </p>
          )}
        </Card>

        <Card title="Certificate Transparency" className="domain-collected-card--ct">
          {certificates.length ? (
            <div className="domain-collected-list">
              <Rows
                items={certificates.map((item): [string, ReactNode] => [
                  formatDate(item.not_before),
                  item.common_name || item.issuer || "Unknown certificate",
                ])}
              />
            </div>
          ) : (
            <p className="domain-collected-warning" role="alert">
              Certificate data could not be retrieved. Results may be
              incomplete.
            </p>
          )}
        </Card>
      </div>
    </section>
  );
}
