import type { CSSProperties, ReactNode } from "react";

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

const card: CSSProperties = {
  background: "rgba(8, 28, 48, 0.75)",
  border: "1px solid rgba(56, 189, 248, 0.16)",
  borderRadius: 12,
  padding: 18,
  minWidth: 0,
  overflowWrap: "anywhere",
  color: "#e6f1fb",
};
const warning: CSSProperties = { color: "#f5c542", fontSize: 13, margin: 0 };
const muted: CSSProperties = { color: "#8fa9c4", fontSize: 12 };
const row: CSSProperties = {
  display: "flex",
  justifyContent: "space-between",
  gap: 16,
  padding: "9px 0",
  borderTop: "1px solid rgba(148, 163, 184, 0.14)",
  fontSize: 13,
};

// Formats ISO dates as "9 Oct 2028".
function formatDate(value: unknown): string {
  const date = new Date(String(value));
  return value && !Number.isNaN(date.getTime())
    ? date.toLocaleDateString("en-GB", {
        day: "numeric", month: "short", year: "numeric", timeZone: "UTC",
      })
    : "Not available";
}

function Card({ title, children }: { title: string; children: ReactNode }) {
  return (
    <article style={card}>
      <h3 style={{ margin: "0 0 14px", fontSize: 16 }}>{title}</h3>
      {children}
    </article>
  );
}

function Rows({ items }: { items: [string, ReactNode][] }) {
  return (
    <>
      {items.map(([label, value], index) => (
        <div style={row} key={`${label}-${index}`}>
          <span style={muted}>{label}</span>
          <span style={{ textAlign: "right", minWidth: 0 }}>{value || "Not available"}</span>
        </div>
      ))}
    </>
  );
}

export default function CollectedData({ data }: { data?: unknown }) {
  // Analyses performed before this field was added do not contain this data.
  if (!data) return null;

  const { rdap = {}, tls = {}, dns = {}, certificates = [] } = data as Collected;
  const records: [string, ReactNode][] = Object.entries(dns).flatMap(([type, values]) =>
    values.map((value): [string, ReactNode] => [type, value]),
  );
  const age = rdap.domain_age_days;

  return (
    <section
      style={{
        gridColumn: "1 / -1",
        background: "#0d2238",
        border: "1px solid rgba(56, 189, 248, 0.22)",
        borderRadius: 14,
        padding: 20,
      }}
    >
      <h2 style={{ margin: "0 0 16px", fontSize: 12, letterSpacing: "0.12em", color: "#5fd9ee" }}>
        COLLECTED DOMAIN DATA
      </h2>
      <div
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(240px, 1fr))",
          gap: 14,
        }}
      >
      <Card title="DNS Records">
        {records.length ? <Rows items={records} /> : <p style={muted}>No DNS data.</p>}
      </Card>
      <Card title="Domain Registration">
        <Rows
          items={[
            ["Registrar", rdap.registrar],
            ["Domain age", age == null ? null : `${(Number(age) / 365.25).toFixed(1)} years`],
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
          <p style={warning}>
            TLS certificate could not be read or verified. Do not treat this domain as safe.
          </p>
        )}
      </Card>
      <Card title="Certificate Transparency">
        {certificates.length ? (
          <Rows
            items={certificates.slice(0, 8).map((item): [string, ReactNode] => [
              formatDate(item.not_before),
              item.common_name,
            ])}
          />
        ) : (
          <p role="alert" style={warning}>
            Certificate data could not be retrieved. Results may be incomplete.
          </p>
        )}
      </Card>
      </div>
    </section>
  );
}
