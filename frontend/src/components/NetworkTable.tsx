import { formatTtl, lookupLabel } from "../lib/format.ts";
import { summarizeNetwork } from "../lib/network.ts";
import type { NetworkIp } from "../types/api.ts";

export function NetworkTable({ rows }: { rows: NetworkIp[] }) {
  if (rows.length === 0) return <p className="empty">Bu analiz için IP adresi yok.</p>;
  const s = summarizeNetwork(rows);
  return (
    <section aria-label="IP ve ASN bilgileri">
      <p className="muted">
        {s.total} IP ({s.v4} IPv4, {s.v6} IPv6) · {s.withAsn} adreste ASN bulundu · {s.uniqueAsns.length} benzersiz ASN
        {s.uniqueAsns.length > 0 && <> ({s.uniqueAsns.map((n) => `AS${n}`).join(", ")})</>}
      </p>
      <div className="table-wrap">
        <table>
          <thead>
            <tr><th>IP</th><th>Kayıt</th><th>TTL</th><th>Kategori</th><th>ASN</th><th>AS adı</th><th>Prefix</th><th>Registry</th><th>Registry ülkesi*</th><th>Durum</th></tr>
          </thead>
          <tbody>
            {rows.map((r) => {
              const a = r.asn;
              return (
                <tr key={r.ip}>
                  <td><code>{r.ip}</code></td>
                  <td>{r.record_type}</td>
                  <td>{formatTtl(r.ttl)}</td>
                  <td>{r.address_category ?? "—"}{r.flags.length > 0 && <span className="muted"> ({r.flags.join(", ")})</span>}</td>
                  <td>{a?.origin_asns.length ? a.origin_asns.map((n) => `AS${n}`).join(", ") : "—"}</td>
                  <td>{a?.as_name ?? "—"}</td>
                  <td>{a?.bgp_prefix ? <code>{a.bgp_prefix}</code> : "—"}</td>
                  <td>{a?.registry ?? "—"}</td>
                  <td>{a?.registry_country_code ?? "—"}</td>
                  <td>
                    {a ? lookupLabel(a.lookup_status) : "ASN kaydı yok"}
                    {a?.error_message && <span className="muted"> — {a.error_message}</span>}
                    {a && a.missing_fields.length > 0 && a.lookup_status === "ok" && <span className="muted"> (eksik: {a.missing_fields.join(", ")})</span>}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <p className="muted">* Registry (RIR) kaydındaki ülkedir; IP adresinin fiziksel konumu değildir. Barındırma/CDN kullanımı tek başına risk kanıtı değildir.</p>
    </section>
  );
}
