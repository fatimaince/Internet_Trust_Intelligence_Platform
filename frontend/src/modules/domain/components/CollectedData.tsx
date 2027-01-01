import CtSection from "./CtSection";
import DnsRecords from "./DnsRecords";
import RdapSection from "./RdapSection";
import TlsSection from "./TlsSection";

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

export default function CollectedData({ data }: { data?: unknown }) {
  // Bu alan eklenmeden önce yapılan analizlerde veri yoktur.
  if (!data) return null;

  const { rdap = {}, tls = {}, dns = {}, certificates = [] } = data as Collected;
  const records = Object.entries(dns).flatMap(([type, values]) =>
    values.map((value) => ({ type, name: "", value })),
  );

  return (
    <div style={{ gridColumn: "1 / -1", overflowWrap: "anywhere" }}>
      <DnsRecords records={records} />
      <RdapSection data={rdap} />
      <TlsSection data={tls} />
      <CtSection
        records={certificates.map((item) => ({
          name: item.common_name ?? "Unknown",
          issuer: item.issuer ?? undefined,
          date: item.not_before ?? undefined,
        }))}
      />
    </div>
  );
}
