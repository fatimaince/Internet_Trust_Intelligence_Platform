const DOMAIN_REGEX =
  /^(?=.{1,253}$)(?!-)[a-zA-Z0-9-]+(?<!-)(\.[a-zA-Z0-9-]+)+\.?$/;

export function normalizeDomain(value: string): string {
  return value
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .replace(/^www\./, "")
    .replace(/\/.*$/, "")
    .replace(/\.$/, "");
}

export function isValidDomain(value: string): boolean {
  const domain = normalizeDomain(value);

  return (
    DOMAIN_REGEX.test(domain) &&
    domain.split(".").every(
      (label) =>
        label.length > 0 &&
        label.length <= 63 &&
        !label.startsWith("-") &&
        !label.endsWith("-"),
    )
  );
}

export function getDomainExtension(domain: string): string {
  const labels = normalizeDomain(domain).split(".");
  return labels.length > 1 ? labels[labels.length - 1] : "";
}
