import { formatTtl, lookupLabel } from "../lib/format.ts";
import { summarizeNetwork } from "../lib/network.ts";
import type { NetworkIp } from "../types/api.ts";

export function NetworkTable({ rows }: { rows: NetworkIp[] }) {
  if (rows.length === 0) return <p className="empty">Bu analizde IP adresi bulunamadı.</p>;
  const summary = summarizeNetwork(rows);

  return (
    <section className="network-explainer" aria-label="Ağ bağlantısı ayrıntıları">
      <p className="plain-intro">
        IP adresi, sitenin internette ulaşılan sunucu adresidir. ASN ise bu adresi internete duyuran ağ kuruluşunu belirtir.
        Bu bilgiler sitenin kime ait olduğunu veya fiziksel olarak nerede bulunduğunu tek başına kanıtlamaz.
      </p>
      <div className="plain-metrics network-metrics">
        <article><strong>{summary.total}</strong><span>IP adresi</span></article>
        <article><strong>{summary.v4}</strong><span>IPv4 adresi</span></article>
        <article><strong>{summary.v6}</strong><span>IPv6 adresi</span></article>
        <article><strong>{summary.withAsn}</strong><span>Ağ bilgisi bulunan adres</span></article>
      </div>

      <div className="term-guide">
        <div><strong>IP adresi</strong><p>İnternetteki sunucu adresi.</p></div>
        <div><strong>Ağ kuruluşu (ASN)</strong><p>IP adresini internete duyuran ağın kimlik numarası.</p></div>
        <div><strong>TTL</strong><p>DNS bilgisinin ne kadar süre önbellekte tutulabileceği.</p></div>
        <div><strong>Ağ aralığı</strong><p>Birlikte yönetilen IP adreslerinin bulunduğu adres bloğu.</p></div>
      </div>

      <details className="network-technical">
        <summary>{rows.length} IP adresinin teknik kayıtlarını göster</summary>
        <div className="table-wrap">
          <table>
            <thead>
              <tr><th>IP adresi</th><th>Kayıt türü</th><th>TTL</th><th>Adres türü</th><th>Ağ numarası</th><th>Ağ adı</th><th>Ağ aralığı</th><th>Kayıt ülkesi*</th><th>Sorgu durumu</th></tr>
            </thead>
            <tbody>
              {rows.map((row) => {
                const asn = row.asn;
                return (
                  <tr key={row.ip}>
                    <td><code>{row.ip}</code></td>
                    <td>{row.record_type}</td>
                    <td>{formatTtl(row.ttl)}</td>
                    <td>{row.address_category ?? "Bilinmiyor"}</td>
                    <td>{asn?.origin_asns.length ? asn.origin_asns.map((number) => "AS" + number).join(", ") : "—"}</td>
                    <td>{asn?.as_name ?? "—"}</td>
                    <td>{asn?.bgp_prefix ? <code>{asn.bgp_prefix}</code> : "—"}</td>
                    <td>{asn?.registry_country_code ?? "—"}</td>
                    <td>{asn ? lookupLabel(asn.lookup_status) : "Ağ bilgisi alınamadı"}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        <p className="muted">* Ülke bilgisi ağ kaydının tutulduğu kayıt kurumuna aittir; IP adresinin fiziksel konumunu göstermez.</p>
      </details>
    </section>
  );
}
