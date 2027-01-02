import { QUALITY_KEYS, qualityLabel } from "../lib/format.ts";

const QUALITY_HELP: Record<string, string> = {
  ips_received: "Total number of IP addresses returned by DNS.",
  ips_valid: "Addresses validated for format and type and included in the analysis.",
  ips_invalid: "Addresses excluded because they had an invalid format.",
  duplicates_removed: "Duplicate occurrences removed from repeated addresses.",
  ips_non_global: "Private or reserved addresses that are not directly routable on the public internet.",
  asn_ok: "IP addresses for which network provider information was successfully found.",
  asn_not_found: "Addresses with no network registry record in the selected source.",
  asn_error: "Addresses for which the network provider lookup failed.",
  asn_with_missing_fields: "Addresses with a network record but missing descriptive fields.",
  unique_asns: "Number of distinct network organizations found.",
  unique_prefixes: "Number of distinct IP network prefixes found.",
  cleaning_issues: "Number of issues noted during data cleaning.",
};

export function DataQualityView({ data }: { data: Record<string, number> | null | undefined }) {
  if (!data) return null;
  const keys = QUALITY_KEYS.filter((key) => key in data);
  if (keys.length === 0) return null;

  return (
    <section className="data-quality-view" aria-label="Collected data coverage">
      <h3>Collected data coverage</h3>
      <p className="plain-intro">These figures describe how many records and what kinds of data were collected. They do not represent the site's risk level.</p>
      <dl className="facts friendly-quality-facts">
        {keys.map((key) => (
          <div key={key}>
            <dt>{qualityLabel(key)}</dt>
            <dd>{data[key]}</dd>
            <p>{QUALITY_HELP[key] ?? "Data quality information recorded during the analysis."}</p>
          </div>
        ))}
      </dl>
    </section>
  );
}
