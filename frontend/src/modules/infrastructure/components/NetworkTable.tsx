import { useMemo, useState } from "react";
import { formatTtl, lookupLabel } from "../lib/format.ts";
import { summarizeNetwork } from "../lib/network.ts";
import type { NetworkIp } from "../types/api.ts";

type NetworkFilter = "all" | "ipv4" | "ipv6" | "asn";

interface AsnGroup {
  number: number;
  name: string;
  ips: Set<string>;
  prefixes: Set<string>;
  countries: Set<string>;
}

export function NetworkTable({ rows }: { rows: NetworkIp[] }) {
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState<NetworkFilter>("all");

  const summary = useMemo(() => summarizeNetwork(rows), [rows]);

  const asnGroups = useMemo(() => {
    const groups = new Map<number, AsnGroup>();
    rows.forEach((row) => {
      const asn = row.asn;
      if (!asn) return;
      const numbers = asn.origin_asns.length
        ? asn.origin_asns
        : asn.asn !== null
          ? [asn.asn]
          : [];
      numbers.forEach((number) => {
        const current = groups.get(number) ?? {
          number,
          name: asn.org_name || asn.as_name || "Ağ adı belirtilmemiş",
          ips: new Set<string>(),
          prefixes: new Set<string>(),
          countries: new Set<string>(),
        };
        if (current.name === "Ağ adı belirtilmemiş" && (asn.org_name || asn.as_name)) {
          current.name = asn.org_name || asn.as_name || current.name;
        }
        current.ips.add(row.ip);
        if (asn.bgp_prefix) current.prefixes.add(asn.bgp_prefix);
        if (asn.registry_country_code) current.countries.add(asn.registry_country_code);
        groups.set(number, current);
      });
    });
    return [...groups.values()].sort((a, b) => a.number - b.number);
  }, [rows]);

  const filteredRows = useMemo(() => {
    const query = search.trim().toLocaleLowerCase();
    return rows.filter((row) => {
      if (filter === "ipv4" && row.version !== 4) return false;
      if (filter === "ipv6" && row.version !== 6) return false;
      if (filter === "asn" && row.asn?.lookup_status !== "ok") return false;
      if (!query) return true;
      const asn = row.asn;
      const haystack = [
        row.ip,
        row.record_type,
        row.address_category ?? "",
        String(asn?.asn ?? ""),
        ...(asn?.origin_asns ?? []).map((value) => String(value)),
        asn?.org_name ?? "",
        asn?.as_name ?? "",
        asn?.bgp_prefix ?? "",
        asn?.registry_country_code ?? "",
      ].join(" ").toLocaleLowerCase();
      return haystack.includes(query);
    });
  }, [rows, search, filter]);

  if (rows.length === 0) {
    return (
      <section className="network-empty-state">
        <span className="network-empty-icon" aria-hidden="true">⌁</span>
        <h4>Bu analizde IP adresi bulunamadı</h4>
        <p>DNS yanıtı IP adresi içermediği için ASN ve ağ sağlayıcısı ayrıntıları da gösterilemiyor.</p>
      </section>
    );
  }

  return (
    <section className="network-explainer" aria-label="IP adresleri ve ASN ağ bilgileri">
      <div className="network-intro">
        <div>
          <p className="eyebrow">NETWORK INTELLIGENCE</p>
          <h4>Bu alan adı hangi ağlara bağlı?</h4>
          <p>IP adresleri sitenin internetteki erişim noktalarını, ASN kayıtları ise bu adresleri duyuran ağ kuruluşlarını gösterir.</p>
        </div>
        <div className="network-intro-mark" aria-hidden="true">
          <span /><span /><span /><span /><i />
        </div>
      </div>

      <div className="plain-metrics network-metrics" aria-label="Ağ özeti">
        <article><span>TOPLAM IP</span><strong>{summary.total}</strong><small>bulunan adres</small></article>
        <article><span>IPv4</span><strong>{summary.v4}</strong><small>IPv4 adresi</small></article>
        <article><span>IPv6</span><strong>{summary.v6}</strong><small>IPv6 adresi</small></article>
        <article><span>ASN EŞLEŞMESİ</span><strong>{summary.withAsn}</strong><small>ağ bilgisi bulunan IP</small></article>
        <article><span>FARKLI ASN</span><strong>{asnGroups.length}</strong><small>tespit edilen ağ kimliği</small></article>
      </div>

      <section className="asn-provider-section" aria-labelledby="asn-provider-title">
        <div className="network-section-heading">
          <div><span className="eyebrow">AUTONOMOUS SYSTEMS</span><h4 id="asn-provider-title">Tespit edilen ağ kuruluşları</h4></div>
          <span className="network-count">{asnGroups.length} ASN</span>
        </div>
        {asnGroups.length > 0 ? (
          <div className="asn-provider-grid">
            {asnGroups.map((group) => (
              <article className="asn-provider-card" key={group.number}>
                <div className="asn-provider-top">
                  <span className="asn-symbol">AS</span>
                  <span className="asn-number">{group.number}</span>
                  <span className="asn-live-dot" />
                </div>
                <h5>{group.name}</h5>
                <div className="asn-provider-meta">
                  <span><strong>{group.ips.size}</strong> IP adresi</span>
                  <span><strong>{group.prefixes.size}</strong> ağ aralığı</span>
                </div>
                {group.prefixes.size > 0 && (
                  <div className="asn-prefix-list">
                    {[...group.prefixes].slice(0, 3).map((prefix) => <code key={prefix}>{prefix}</code>)}
                    {group.prefixes.size > 3 && <small>+{group.prefixes.size - 3} diğer prefix</small>}
                  </div>
                )}
                {group.countries.size > 0 && (
                  <div className="asn-country-list">
                    Kayıt ülkesi: {[...group.countries].join(" · ")}
                  </div>
                )}
              </article>
            ))}
          </div>
        ) : (
          <p className="network-no-asn">Bu analizde doğrulanmış bir ASN eşleşmesi bulunamadı. IP adresleri listelenmeye devam eder.</p>
        )}
      </section>

      <section className="network-address-section" aria-labelledby="network-address-title">
        <div className="network-section-heading">
          <div><span className="eyebrow">RESOLVED ADDRESSES</span><h4 id="network-address-title">IP adresleri</h4></div>
          <span className="network-count">{filteredRows.length} / {rows.length} kayıt</span>
        </div>
        <div className="network-toolbar">
          <label className="network-search">
            <span aria-hidden="true">⌕</span>
            <input
              type="search"
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              placeholder="IP, ASN, ağ adı veya prefix ara"
              aria-label="IP ve ASN kayıtlarında ara"
            />
            {search && <button type="button" onClick={() => setSearch("")} aria-label="Aramayı temizle">×</button>}
          </label>
          <div className="network-filter-group" aria-label="IP adresi filtresi">
            {([
              ["all", "Tümü"],
              ["ipv4", "IPv4"],
              ["ipv6", "IPv6"],
              ["asn", "ASN eşleşen"],
            ] as [NetworkFilter, string][]).map(([value, label]) => (
              <button
                key={value}
                type="button"
                className={filter === value ? "active" : ""}
                aria-pressed={filter === value}
                onClick={() => setFilter(value)}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        {filteredRows.length > 0 ? (
          <div className="network-address-grid">
            {filteredRows.map((row) => {
              const asn = row.asn;
              const numbers = asn && asn.origin_asns.length
                ? asn.origin_asns
                : asn && asn.asn !== null
                  ? [asn.asn]
                  : [];
              const status = asn ? lookupLabel(asn.lookup_status) : "Ağ bilgisi alınamadı";
              return (
                <article className="network-address-card" key={row.ip + row.record_type}>
                  <div className="network-address-card-head">
                    <span className={"network-family ipv" + row.version}>IPv{row.version}</span>
                    <span className={"network-lookup-status " + (asn?.lookup_status ?? "missing")}>{status}</span>
                  </div>
                  <strong className="network-ip-value">{row.ip}</strong>
                  <div className="network-address-facts">
                    <span>DNS türü <b>{row.record_type}</b></span>
                    <span>TTL <b>{formatTtl(row.ttl)}</b></span>
                  </div>
                  <div className="network-address-asn">
                    <span>ASN / AĞ KİMLİĞİ</span>
                    <strong>{numbers.length ? numbers.map((number) => "AS" + number).join(" · ") : "Eşleşme bulunamadı"}</strong>
                    <p>{asn?.org_name || asn?.as_name || "Ağ sağlayıcısı adı alınamadı"}</p>
                  </div>
                  <div className="network-address-foot">
                    <span>{asn?.bgp_prefix || "BGP prefix yok"}</span>
                    {asn?.registry_country_code && <small>{asn.registry_country_code}</small>}
                  </div>
                </article>
              );
            })}
          </div>
        ) : (
          <div className="network-filter-empty">Bu filtrelerle eşleşen IP kaydı bulunamadı.</div>
        )}
      </section>

      <div className="network-term-guide">
        <div><strong>IP adresi</strong><p>Sitenin internette ulaşılan sunucu adresi.</p></div>
        <div><strong>ASN</strong><p>IP adresini internete duyuran ağ kuruluşunun kimlik numarası.</p></div>
        <div><strong>BGP prefix</strong><p>Ağ tarafından duyurulan IP adres aralığı.</p></div>
        <div><strong>TTL</strong><p>DNS bilgisinin ne kadar süre önbellekte tutulabileceği.</p></div>
      </div>

      <details className="network-technical">
        <summary>Tüm teknik kayıtları göster ({filteredRows.length})</summary>
        <div className="table-wrap">
          <table>
            <thead>
              <tr><th>IP adresi</th><th>Kayıt türü</th><th>TTL</th><th>Adres türü</th><th>Ağ numarası</th><th>Ağ adı</th><th>Ağ aralığı</th><th>Kayıt ülkesi*</th><th>Sorgu durumu</th></tr>
            </thead>
            <tbody>
              {filteredRows.map((row) => {
                const asn = row.asn;
                return (
                  <tr key={row.ip + row.record_type}>
                    <td><code>{row.ip}</code></td>
                    <td>{row.record_type}</td>
                    <td>{formatTtl(row.ttl)}</td>
                    <td>{row.address_category ?? "Bilinmiyor"}</td>
                    <td>{asn?.origin_asns.length ? asn.origin_asns.map((number) => "AS" + number).join(", ") : asn?.asn !== null && asn?.asn !== undefined ? "AS" + asn.asn : "—"}</td>
                    <td>{asn?.as_name ?? asn?.org_name ?? "—"}</td>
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
