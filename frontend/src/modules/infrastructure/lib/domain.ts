/** Client-side pre-validation provides quick feedback only. The backend remains authoritative. */
const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;
const LABEL = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/i;

/** Extracts a domain from a URL, path, or port input; returns null for a plain domain. */
export function suggestDomain(input: string): string | null {
  const v = input.trim();
  if (!v) return null;
  let host: string | null = null;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(v)) {
    try { host = new URL(v).hostname; } catch { return null; }
  } else if (/[/?#:]/.test(v)) {
    const head = v.split(/[/?#]/)[0] ?? "";
    host = head.replace(/:\d+$/, "");
  }
  if (host === null) return null;
  host = host.toLowerCase().replace(/\.$/, "");
  return host && host !== v.toLowerCase() ? host : null;
}

export function validateDomainInput(input: string): string | null {
  const v = input.trim();
  if (!v) return "Enter a domain (for example, example.com).";
  if (/\s/.test(v)) return "A domain cannot contain spaces.";
  if (suggestDomain(v)) return "Enter a domain only, not a URL, path, or port.";
  if (IPV4.test(v) || v.includes(":")) return "Enter a domain, not an IP address.";
  const d = v.replace(/\.$/, "");
  if (d.length > 253) return "A domain cannot exceed 253 characters.";
  const labels = d.split(".");
  if (labels.length < 2) return "A domain must contain at least two labels (for example, example.com).";
  // The backend converts IDN (non-ASCII) labels to punycode; this check validates ASCII labels only.
  const bad = labels.find((l) => /^[\x00-\x7f]*$/.test(l) && !LABEL.test(l));
  if (bad !== undefined) return `Invalid domain label: “${bad}”.`;
  return null;
}
