import type { AnalysisView, FindingView } from "../types/api.ts";

export interface FindingExplanation {
  heading: string;
  meaning: string;
  why: string;
  nextStep: string;
  kind: "risk" | "data" | "neutral";
  riskNote: string;
}

const EXPLANATIONS: Record<string, Omit<FindingExplanation, "riskNote">> = {
  DNS_NXDOMAIN: {
    heading: "Domain not found in DNS records",
    meaning: "No IP address was returned for this domain in this query, so the site's server infrastructure could not be assessed.",
    why: "The DNS service returned “record not found” for the domain. The domain may be misspelled, expired, or not yet active.",
    nextStep: "Check the domain spelling and whether it is active. If the details are correct, try again later or verify with another DNS service.",
    kind: "data",
  },
  DNS_NO_ADDRESSES: {
    heading: "No web server address found for the domain",
    meaning: "The domain may exist, but this query did not return the IPv4 or IPv6 address used for web connections.",
    why: "The domain did not return an A or AAAA IP record. Other DNS records may still exist.",
    nextStep: "Check whether A/AAAA records exist in the domain's DNS settings. This may be normal for domains used only for email.",
    kind: "data",
  },
  DNS_RESOLUTION_ERROR: {
    heading: "DNS query could not be completed",
    meaning: "The IP addresses associated with the domain could not be determined, so a reliable infrastructure assessment cannot be made.",
    why: "The DNS server may not have responded, the query may have timed out, or a temporary connection issue may have occurred.",
    nextStep: "Try again after a while. If the issue persists, check with another DNS service.",
    kind: "data",
  },
  ANALYSIS_TRUNCATED: {
    heading: "Not all returned IP addresses could be inspected",
    meaning: "The domain returned more IP addresses than expected. The system analyzed only a subset to stay within its safety limits.",
    why: "The analysis reached the IP inspection limit defined for a single domain.",
    nextStep: "Do not interpret the result as covering the entire infrastructure. Review the IP list separately if a broader inspection is required.",
    kind: "data",
  },
  ASN_LOOKUP_FAILED: {
    heading: "Network owner not found for some IP addresses",
    meaning: "IP addresses were retrieved, but the associated network organization could not be identified for every address.",
    why: "Some IP-to-network lookups failed. This does not mean that the network is malicious.",
    nextStep: "Retry the missing network lookups later. Consider the data gap when interpreting the results.",
    kind: "data",
  },
  ASN_NOT_ANNOUNCED_FOR_GLOBAL_IP: {
    heading: "No public network record found for an IP address",
    meaning: "The selected network source did not contain a routing record for an IP address expected to be publicly reachable.",
    why: "No record was returned showing which network announces the IP address on the internet. A new network, temporary source delay, or private routing may explain this.",
    nextStep: "Do not treat this result as a threat by itself. Verify the IP address with another network registry source.",
    kind: "risk",
  },
  INCOMPLETE_ASN_METADATA: {
    heading: "Network information is partially missing",
    meaning: "The network associated with the IP address was identified, but some descriptive fields in the registry record were unavailable.",
    why: "The selected source returned some fields empty. Missing information was not guessed.",
    nextStep: "If the missing fields are critical, verify them using the provider's own records or a second source.",
    kind: "data",
  },
  INCONSISTENT_REGISTRY_METADATA: {
    heading: "Inconsistent network registry information",
    meaning: "Some fields in the network source are not in the expected format, so they were not used in the assessment.",
    why: "The registry returned an unrecognized registration authority or a future allocation date.",
    nextStep: "Do not treat these fields as definitive. Verify the record through another source.",
    kind: "data",
  },
  INFRA_PROFILE: {
    heading: "The domain's network connection was identified",
    meaning: "Basic information was found about the IP addresses the domain resolves to and the networks announcing them.",
    why: "DNS records and network ownership information were successfully collected.",
    nextStep: "This information helps explain how the infrastructure is hosted. It does not indicate safety or maliciousness by itself.",
    kind: "neutral",
  },
  NO_IPV6: {
    heading: "No IPv6 connection address found",
    meaning: "An IPv4 address was found for the domain, but no IPv6 address was found. This is a common configuration for many websites.",
    why: "The DNS response did not contain an AAAA record for IPv6.",
    nextStep: "If IPv6 support is specifically required, check the DNS and server configuration. Otherwise, this finding does not require action by itself.",
    kind: "neutral",
  },
  NO_IPV4: {
    heading: "No IPv4 connection address found",
    meaning: "An IPv6 address was found for the domain, but no IPv4 address was found. Some older networks may not be able to reach the site.",
    why: "The DNS response did not contain an A record for IPv4.",
    nextStep: "If access from all network types is expected, check whether IPv4 support is required. This finding does not indicate malicious activity by itself.",
    kind: "neutral",
  },
  MULTIPLE_ASNS: {
    heading: "The site uses multiple network providers",
    meaning: "The domain is served through multiple independent networks. This may be used for redundancy or to serve different regions.",
    why: "The collected IP addresses appear to belong to multiple network organizations. CDN usage and load balancing are common reasons.",
    nextStep: "No action is needed if multiple providers are expected. Confirm unexpected changes with the domain administrator.",
    kind: "neutral",
  },
  MULTI_ORIGIN_ASN: {
    heading: "A network address is announced by multiple networks",
    meaning: "The same network prefix is associated with multiple network organizations. This can occur with legitimate techniques such as multihoming or anycast.",
    why: "The network routing source recorded multiple announcements for the same IP range.",
    nextStep: "No action is usually needed if your provider is known to use this configuration. Consult the network provider if it is unexpected.",
    kind: "neutral",
  },
  SHORT_DNS_TTL: {
    heading: "IP address information has a short cache lifetime",
    meaning: "The DNS record has a short refresh interval. This allows addresses to change more frequently and is common with CDNs or load-balancing systems.",
    why: "The DNS record's TTL is below the system's short-lifetime threshold.",
    nextStep: "A short lifetime is not a risk by itself. Compare historical scans to determine whether frequent IP changes are expected.",
    kind: "neutral",
  },
  RECENT_PREFIX_ALLOCATION: {
    heading: "Network prefix was allocated recently",
    meaning: "The network prefix associated with the IP address was allocated recently. This can also be normal for newly established legitimate networks.",
    why: "The most recent allocation date in the registry is within the system's recent-date threshold.",
    nextStep: "Do not treat the allocation date as suspicious by itself. Consider the provider's identity and other findings together.",
    kind: "neutral",
  },
  TRANSITION_OR_MAPPED_ADDRESS: {
    heading: "A transition IPv6 address was detected",
    meaning: "Some IPv6 addresses use special formats for IPv4 compatibility or network transition.",
    why: "The IP address was classified as 6to4, Teredo, NAT64, or IPv4-mapped IPv6.",
    nextStep: "This is informational if a legacy or specialized network configuration is expected. Otherwise, check the DNS record and network settings.",
    kind: "neutral",
  },
  NON_GLOBAL_IP_IN_PUBLIC_DNS: {
    heading: "Private network address found in a public DNS response",
    meaning: "An IP address that is not directly routable on the internet appeared in a public DNS response. This may be caused by a misconfiguration or a private DNS setup.",
    why: "The address in the DNS response belongs to a private, local, test, or reserved range.",
    nextStep: "Query another DNS service. If the result is the same, check the domain's DNS settings. This finding is not proof of an attack by itself.",
    kind: "risk",
  },
  NON_PUBLIC_ASN_ORIGIN: {
    heading: "IP address matched a non-public network number",
    meaning: "The network number found for the IP is in a category not expected to be used for public internet routing.",
    why: "The network source reported a private, reserved, or test network number.",
    nextStep: "Verify the result with a second BGP or network source. If confirmed, review your network provider's configuration.",
    kind: "risk",
  },
  IP_OUTSIDE_REPORTED_PREFIX: {
    heading: "IP address does not match the reported network prefix",
    meaning: "The IP range reported by the network source does not include the queried address. This data inconsistency should be verified.",
    why: "The IP address did not match the range returned by the source.",
    nextStep: "Do not make a definitive decision based on this record. Check the IP and network prefix with a second source.",
    kind: "risk",
  },
  NO_BASELINE: {
    heading: "Changes could not be compared because no previous scan exists",
    meaning: "There is no previous analysis available for comparison for this domain.",
    why: "This is the first analysis, or no previous analysis history is available.",
    nextStep: "Analyze the same domain again later to track changes over time.",
    kind: "neutral",
  },
  DOMAIN_NO_LONGER_RESOLVES: {
    heading: "The domain no longer resolves to an IP address",
    meaning: "A domain that returned an IP address in the previous check could not be resolved in this check. This change does not indicate malicious intent by itself.",
    why: "The DNS response no longer returns an IP address compared with the previous record.",
    nextStep: "Check whether the domain is still active and whether the DNS service is experiencing an outage. Try again later.",
    kind: "neutral",
  },
  ASN_SET_REPLACED: {
    heading: "The network provider has changed completely since the previous scan",
    meaning: "The organizations announcing the domain's IP addresses differ from the previous check. This may be due to a hosting or CDN change.",
    why: "No shared network number was found between the current and previous network records.",
    nextStep: "This may be expected after a planned migration or CDN change. If it was unexpected, confirm it with the domain administrator.",
    kind: "risk",
  },
  ASN_SET_CHANGED: {
    heading: "Some network providers have changed",
    meaning: "Some network providers have been added or removed compared with the previous analysis.",
    why: "Partial changes were observed in this domain's network records over time. Redundancy or a provider migration may explain them.",
    nextStep: "Check whether a CDN or hosting change was expected. Run another analysis if the change was unexpected.",
    kind: "neutral",
  },
  IP_ASN_MAPPING_CHANGED: {
    heading: "The network owner information for the same IP address has changed",
    meaning: "The same IP address matched a different network organization in this analysis than in the previous one.",
    why: "Network routing records returned different results between the two analyses. A source update or routing change may be responsible.",
    nextStep: "Verify the change with another BGP source. A change in a single source is not proof of an attack.",
    kind: "risk",
  },
  IP_ROTATION_SAME_NETWORK: {
    heading: "The server IP address changed, but the network stayed the same",
    meaning: "The domain has started using different IP addresses, but they remain within the same network organization.",
    why: "The previous and current IP lists differ, but the network provider information is largely unchanged.",
    nextStep: "This may be normal if a CDN, load-balancing, or server refresh was expected. Confirm unexpected changes with the domain administrator.",
    kind: "neutral",
  },
  IP_COUNT_CHANGE_LARGE: {
    heading: "The number of IP addresses for the domain has changed significantly",
    meaning: "The number of IP addresses returned by the domain has increased or decreased significantly since the previous check.",
    why: "The difference between the IP address counts in the two analyses exceeded the defined threshold.",
    nextStep: "Check whether CDN or load-balancing settings have changed. This is not a risk indicator by itself.",
    kind: "neutral",
  },
  IP_FAMILY_CHANGED: {
    heading: "IPv4 or IPv6 support has changed",
    meaning: "An IPv4 or IPv6 address has appeared or disappeared compared with the previous analysis.",
    why: "The A and AAAA DNS records differ between the two analyses.",
    nextStep: "No action is needed if the DNS change was planned. Check the relevant DNS records if access problems occur.",
    kind: "neutral",
  },
  TTL_SHARPLY_REDUCED: {
    heading: "DNS address refresh interval has shortened significantly",
    meaning: "DNS records are configured to refresh more frequently. This may be done for traffic management or an infrastructure migration.",
    why: "The current TTL value is significantly lower than in the previous analysis.",
    nextStep: "This may be expected if a DNS or CDN change was planned. Check with the domain administrator if the change is unfamiliar.",
    kind: "neutral",
  },
  NON_GLOBAL_IP_NEWLY_APPEARED: {
    heading: "A private network address has newly appeared in the DNS response",
    meaning: "An IP address not routable on the public internet appeared in the public DNS response, although it was not present in the previous analysis.",
    why: "A new address in the current DNS records belongs to a private or reserved range.",
    nextStep: "Check again with another DNS service. If the result persists, verify that the DNS configuration is not accidentally publishing an internal network address.",
    kind: "risk",
  },
  FAST_FLUX_LIKE_PATTERN: {
    heading: "IP addresses show a frequently changing pattern",
    meaning: "The domain has used different IP addresses over short intervals. This can occur in some malicious networks, but CDNs and load-balancing systems can behave similarly.",
    why: "IP and DNS changes over time formed a pattern resembling rapid address rotation.",
    nextStep: "Do not use this finding alone to classify a site as malicious. Review it alongside the domain's age, content, and independent threat sources.",
    kind: "risk",
  },
};

export function explainFinding(finding: FindingView): FindingExplanation {
  const mapped = EXPLANATIONS[finding.code];
  const fallbackKind = finding.category === "data_quality"
    ? "data"
    : finding.category === "indicator" || finding.category === "anomaly"
      ? "risk"
      : "neutral";
  const fallback: Omit<FindingExplanation, "riskNote"> = {
    heading: finding.title || "Infrastructure finding",
    meaning: finding.category === "data_quality"
      ? "This record relates to data collection or data integrity. It does not indicate that the site is risky by itself."
      : finding.category === "characteristic"
        ? "This record describes how the site's network infrastructure works; it does not indicate a threat by itself."
        : "This record is an indicator observed during the check and may need verification.",
    why: finding.rationale,
    nextStep: "Consider this finding alongside the other results. Review the technical details and supporting records if needed.",
    kind: fallbackKind,
  };
  const result = mapped ?? fallback;
  const riskNote = result.kind === "risk" && finding.severity !== "info"
    ? "This finding may contribute to the risk score; it does not prove that the site is malicious by itself."
    : "This finding is informational or relates to data quality; it does not increase the risk score by itself.";
  return { ...result, riskNote };
}

export interface AssessmentSummary {
  headline: string;
  message: string;
  nextStep: string;
  tone: "positive" | "caution" | "neutral";
  riskFindingCount: number;
  confidenceText: string;
}

export function getAssessmentSummary(analysis: AnalysisView, findings: FindingView[] | null): AssessmentSummary {
  const items = findings ?? [];
  const riskFindingCount = items.filter((f) =>
    (f.category === "indicator" || f.category === "anomaly") && f.severity !== "info"
  ).length;

  if (analysis.status === "failed") {
    return {
      headline: "Analysis could not be completed",
      message: analysis.error_message || "An error occurred during the analysis, so the retrieved data may be incomplete.",
      nextStep: "Check the domain and try again. Contact the system administrator if the issue persists.",
      tone: "caution",
      riskFindingCount,
      confidenceText: "Interpret the result cautiously because the analysis was not completed.",
    };
  }

  if (analysis.risk.score === null || analysis.risk.score === undefined) {
    return {
      headline: "Insufficient infrastructure data was retrieved for this domain",
      message: "No risk score was calculated because IP address information was unavailable. The absence of a score does not mean that the site is safe or malicious.",
      nextStep: "Check that the domain is spelled correctly and is active. Run the analysis again later.",
      tone: "neutral",
      riskFindingCount,
      confidenceText: "A confidence level cannot be assigned to this assessment because there is not enough data.",
    };
  }

  let headline: string;
  let message: string;
  let nextStep: string;
  let tone: AssessmentSummary["tone"];

  if (analysis.risk.score === 0) {
    headline = "No risk-scoring indicators were found in this scan";
    message = "No risk-scoring indicators were detected in the inspected DNS, IP, and network records. This is a positive result, but it does not mean that every security aspect of the site was checked or that it is completely safe.";
    nextStep = "Treat this result as an infrastructure check. The site's content, software, and files are not inspected by this analysis.";
    tone = "positive";
  } else {
    headline = "Infrastructure risk indicators require verification";
    message = "The risk score is calculated based on the severity of indicators found in this analysis. It is not the probability that the site is malicious and is not conclusive on its own.";
    nextStep = "First review the risk indicators and their supporting evidence below. Confirm unexpected changes with the domain or network provider.";
    tone = "caution";
  }

  if (analysis.risk.assessment_status === "partial") {
    message += " The assessment is partial because some network information was unavailable. Missing data does not increase the risk score; it reduces confidence in the result.";
  }

  let confidenceText = "This score describes the sufficiency of the data supporting the analysis, not the site's safety.";
  if (analysis.confidence.score === null || analysis.confidence.score === undefined) {
    confidenceText = "Data confidence could not be calculated separately.";
  } else if (analysis.confidence.score < 40) {
    confidenceText = "Data coverage is limited. Do not make a definitive decision based on this result; missing records should be verified.";
  } else if (analysis.confidence.score < 70) {
    confidenceText = "Some data is available, but certain fields are missing or comparisons are limited. Consider the result alongside other information.";
  } else {
    confidenceText = "The collected data appears largely sufficient for this analysis. However, this does not mean that every security aspect of the site has been verified.";
  }

  return { headline, message, nextStep, tone, riskFindingCount, confidenceText };
}

export function plainCategoryLabel(category: string | null): string {
  switch (category) {
    case "data_quality": return "Data collection information";
    case "characteristic": return "Infrastructure characteristic";
    case "indicator": return "Indicator to verify";
    case "anomaly": return "Change over time";
    default: return "Other finding";
  }
}

export function plainRuleLabel(code: string): string {
  return EXPLANATIONS[code]?.heading ?? code.replace(/_/g, " ").toLocaleLowerCase("en-US");
}
