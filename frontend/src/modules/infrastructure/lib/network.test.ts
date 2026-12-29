import type { NetworkIp } from "../types/api.ts";
import { summarizeNetwork } from "./network.ts";

const asn = (status: "ok" | "not_found" | "error", origin: number[] = []) => ({
  lookup_status: status, asn: origin[0] ?? null, origin_asns: origin, asn_class: null, as_name: null, org_name: null, bgp_prefix: null,
  registry: null, registry_country_code: null, allocated_on: null, missing_fields: [], flags: [], error_message: null, collected_at: null,
});
const row = (ip: string, version: 4 | 6, a: NetworkIp["asn"]): NetworkIp => ({ ip, version, record_type: version === 4 ? "A" : "AAAA", ttl: 60, address_category: "global", flags: [], collected_at: null, asn: a });

describe("network", () => {
  it("özetler", () => {
    const s = summarizeNetwork([row("1.1.1.1", 4, asn("ok", [13335, 64501])), row("10.0.0.1", 4, asn("not_found")),
      row("2606:4700::1", 6, asn("ok", [13335])), row("8.8.8.8", 4, asn("error")), row("9.9.9.9", 4, null)]);
    expect(s).toEqual({ total: 5, v4: 4, v6: 1, withAsn: 2, notFound: 1, errors: 1, uniqueAsns: [13335, 64501] });
  });
});
