import { FormEvent, useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AnalysisView, EvidenceResponse, Finding, NetworkIp, getAnalyses, getAnalysis,
  getDatabaseHealth, getEvidence, getFindings, getHealth, getNetwork, startAnalysis,
} from "./services/api";
import ReputationWorkspace from "./modules/reputation";
import AssessmentWorkspace from "./modules/assessment/AssessmentWorkspace";
import BehaviorWorkspace from "./modules/behavior";
import InfrastructureWorkspace from "./modules/infrastructure";
import DomainWorkspace from "./modules/domain";
import "./styles.css";
import "./premium-design.css";

type Tab = "overview" | "assessment" | "infrastructure" | "findings" | "evidence" | "behavior" | "domain" | "reputation";
const activeStatuses = new Set(["pending", "running"]);
const formatDate = (value?: string | null) => value ? new Date(value).toLocaleString("en-US") : "—";
const scoreText = (value: number | null | undefined) => value == null ? "—" : `${Math.round(value)} / 100`;
const label = (value?: string | null) => {
  if (!value) return "Bilinmiyor";
  const translations: Record<string, string> = {
    low: "Low",
    medium: "Orta",
    high: "High",
    critical: "Critical",
    info: "Info",
    assessed: "Completed",
    partial: "Partially assessed",
    not_assessable: "Not assessable",
    not_assessed: "Not assessed"
  };
  return translations[value] || value.replace(/_/g, " ");
};
type FindingGuide = {
  title: string;
  meaning: string;
  why: string;
  next: string;
};

const findingGuides: Record<string, FindingGuide> = {
  INFRA_PROFILE: {
    title: "Website infrastructure",
    meaning: "This describes the network and hosting infrastructure used to serve the website. CDNs such as Cloudflare are commonly used to improve performance and distribute traffic.",
    why: "The site's IP addresses and the networks announcing them were examined. This helps explain how the infrastructure is configured; it is not a threat indicator by itself.",
    next: "No action is needed for this information. Confirm any unexpected infrastructure change with the site administrator."
  },
  NO_BASELINE: {
    title: "No historical baseline available",
    meaning: "No completed scan is available for comparison, so infrastructure changes over time cannot yet be determined.",
    why: "Understanding changes requires comparing today's results with earlier scans. It is normal not to have a comparison record on the first scan.",
    next: "No action is needed right now. A future scan can be compared with this record."
  },
  NO_IPV6: {
    title: "No IPv6 address found",
    meaning: "The site uses IPv4, but no IPv6 address was returned in this scan. IPv4-only configurations are common.",
    why: "The domain's IPv4 and IPv6 records were queried separately. An IPv4 response was received, but no IPv6 response was returned.",
    next: "This is not a security issue by itself. No change is needed solely because of this finding if the site is reachable."
  },
  NO_IPV4: {
    title: "No IPv4 address found",
    meaning: "An IPv6 address was found, but no IPv4 address was returned. Some older networks and devices support only IPv4.",
    why: "The domain's IPv4 and IPv6 records were checked separately.",
    next: "Check whether the site is reachable from different devices and networks. This finding does not indicate malicious activity on its own."
  },
  SHORT_DNS_TTL: {
    title: "DNS address has a short cache lifetime",
    meaning: "DNS records have a short cache lifetime, allowing address changes to propagate more quickly.",
    why: "The observed DNS records have a short time-to-live. Websites may use this for traffic distribution, CDNs, or rapid failover.",
    next: "This is not a risk signal by itself, and no action is needed right now. Frequent IP changes should be reviewed alongside historical scans."
  },
  DNS_NXDOMAIN: {
    title: "No address found for the domain",
    meaning: "The DNS query returned no record for this domain. The domain may not be active yet, may have expired, or may be experiencing a temporary DNS issue.",
    why: "The domain's public address records were queried, but the response indicated that the domain could not be found.",
    next: "Check the spelling of the domain and try again later. This result alone does not establish whether the site is safe or malicious."
  },
  DNS_NO_ADDRESSES: {
    title: "No web server address found",
    meaning: "The domain exists in DNS, but no IP address used for web hosting was returned. The domain may still be used for other services, such as email.",
    why: "No IPv4 or IPv6 address required to inspect the web infrastructure was found.",
    next: "Try again later. The site's infrastructure cannot be assessed conclusively without an IP address."
  },
  DNS_RESOLUTION_ERROR: {
    title: "Domain address lookup failed",
    meaning: "The DNS query timed out or encountered a temporary server error, so the site's infrastructure could not be fully inspected.",
    why: "The address lookup did not return the expected response. The cause may be the site itself or the DNS service in use.",
    next: "Try again later. If the issue persists, check from another internet connection. This error is not a risk finding by itself."
  },
  ANALYSIS_TRUNCATED: {
    title: "Too many addresses returned to inspect",
    meaning: "The domain returned many IP addresses. The system analyzed only a subset to stay within its safety limits.",
    why: "The analyzed records may not represent every address.",
    next: "Treat this result as partial. A complete assessment would require reviewing the analysis limit and collection capacity."
  },
  ASN_LOOKUP_FAILED: {
    title: "Network owner not found for some addresses",
    meaning: "The network owner could not be identified for one or more IP addresses. This is missing information, not a direct threat indicator.",
    why: "The source used to query network registration records did not return a response for these addresses.",
    next: "Interpret the result cautiously and try again later. Missing network information may reduce the confidence score."
  },
  ASN_NOT_ANNOUNCED_FOR_GLOBAL_IP: {
    title: "Network announcement could not be verified for an IP address",
    meaning: "The selected source did not contain a network announcement for an IP address expected to be publicly reachable. New records or source delays may explain this.",
    why: "The source was queried for the network announcing the IP address, but no matching record was returned.",
    next: "Verify this information with another network registry source. It is not proof of malicious intent by itself."
  },
  INCOMPLETE_ASN_METADATA: {
    title: "Some network provider details are missing",
    meaning: "The network associated with the IP address was identified, but some registry fields were unavailable.",
    why: "The registry source did not provide all details. Missing fields were not filled with guesses.",
    next: "Interpret the result cautiously until the missing information is available. You can check again later."
  },
  INCONSISTENT_REGISTRY_METADATA: {
    title: "Inconsistent network registry information",
    meaning: "Some information from the network registry source is not in the expected format. This may be caused by incorrect or outdated source data.",
    why: "The registry returned an unknown registration authority or an unexpected date.",
    next: "Do not interpret this result as a risk on its own. Verify it with another trusted network registry source."
  },
  MULTIPLE_ASNS: {
    title: "The site uses multiple networks",
    meaning: "The site's addresses are announced through multiple networks. This may be due to redundancy, multiple providers, or CDN usage.",
    why: "The domain's IP addresses matched more than one network operator.",
    next: "This is a common infrastructure setup and does not create risk by itself. Compare unexpected changes with previous scans."
  },
  MULTI_ORIGIN_ASN: {
    title: "A network address is announced by multiple networks",
    meaning: "The same IP network is announced to the internet by multiple operators. This can be used for network redundancy.",
    why: "Multiple announcement sources were found for the same address range in network records.",
    next: "This is not a risk indicator by itself. Ask the network provider to verify it if the configuration is unexpected."
  },
  RECENT_PREFIX_ALLOCATION: {
    title: "IP address range was allocated recently",
    meaning: "The IP address range has a recent registration date. This can be normal for new networks and services.",
    why: "The allocation date in the registry falls within the system's recent-date threshold. This is not the website's launch date.",
    next: "This information does not create risk by itself. Other records are needed to determine how long the domain has been in use."
  },
  TRANSITION_OR_MAPPED_ADDRESS: {
    title: "A special transition IP address was detected",
    meaning: "One address uses a special format designed for compatibility between IP versions. This can appear in legacy or specialized network configurations.",
    why: "A transition or mapped address format was detected in DNS responses.",
    next: "This is not an attack indicator by itself. The site administrator should review it if the configuration is unexpected."
  },
  NON_GLOBAL_IP_IN_PUBLIC_DNS: {
    title: "A private network address appeared in a public DNS response",
    meaning: "A domain expected to be reachable from the internet returned an IP address used only on internal networks. An incorrect DNS setting or internal DNS configuration may explain this.",
    why: "The returned IP address is not within a publicly routable range.",
    next: "If this domain is expected to be public, query another DNS service and review its DNS settings."
  },
  NON_PUBLIC_ASN_ORIGIN: {
    title: "IP network record does not match a public network",
    meaning: "The network record announcing the IP address is not in an expected category for public internet networks. A private network or registry inconsistency may be involved.",
    why: "The classification in the network registry did not match the expected public-network category.",
    next: "Verify this with the provider's official records and another BGP source. Do not draw a firm conclusion from a single source."
  },
  IP_OUTSIDE_REPORTED_PREFIX: {
    title: "IP address does not match the reported network range",
    meaning: "The IP range reported by the registry does not contain the inspected address. This may be a data inconsistency.",
    why: "The IP address did not match the range reported by the network source.",
    next: "Verify the network owner with another trusted source. Treat this record cautiously until it is confirmed."
  },
  DOMAIN_NO_LONGER_RESOLVES: {
    title: "The site previously resolved, but its address is now unavailable",
    meaning: "A domain that resolved to an IP address in a previous scan could not be resolved by DNS in this scan. Its configuration may have changed, it may have expired, or it may be experiencing a temporary issue.",
    why: "Today's DNS result differs from the previously recorded result.",
    next: "If the change was unexpected, confirm it with the domain owner or DNS provider. Check again with another DNS service."
  },
  ASN_SET_REPLACED: {
    title: "The site's network providers appear to have changed completely",
    meaning: "The network providers seen in the previous scan are completely different from those seen today. This may be a normal hosting or CDN migration.",
    why: "No network provider was shared between the two scans.",
    next: "Confirm the change if the site owner did not plan a migration. This finding is not proof of an attack by itself."
  },
  ASN_SET_CHANGED: {
    title: "Some of the site's network providers have changed",
    meaning: "Compared with the previous scan, new network providers have appeared or some are no longer visible. CDN and redundancy settings can cause this.",
    why: "Today's network records partially differ from the previous scan.",
    next: "Check whether the infrastructure change was expected. Confirm any unfamiliar change with the site administrator."
  },
  IP_ASN_MAPPING_CHANGED: {
    title: "The network associated with an IP address appears to have changed",
    meaning: "The same IP address matched a different network in the previous scan. A transfer of the IP block or updated source data may explain this.",
    why: "Historical and current network records show different providers for the same IP.",
    next: "Verify this with another network registry source. Ask the provider for an explanation if the change was unexpected."
  },
  IP_ROTATION_SAME_NETWORK: {
    title: "The site's IP addresses changed, but its network provider stayed the same",
    meaning: "Different IP addresses appeared compared with the previous scan, but the same network provider remains in use. This is normal for load balancing and CDN systems.",
    why: "The IP addresses changed, but the network provider records remained the same.",
    next: "No action is usually needed. This change is not a risk indicator by itself."
  },
  IP_COUNT_CHANGE_LARGE: {
    title: "The number of site IP addresses changed significantly",
    meaning: "The number of IP addresses found today differs significantly from the previous scan. Increased traffic, load balancing, or regional servers may explain the change.",
    why: "The difference between today's and the previous IP counts exceeded the defined threshold.",
    next: "Confirm the change with the DNS provider if it was unexpected. It does not indicate malicious intent by itself."
  },
  IP_FAMILY_CHANGED: {
    title: "IPv4 or IPv6 support has changed",
    meaning: "The site has changed how it serves IPv4 or IPv6 addresses compared with the previous scan. This may be a normal network configuration change.",
    why: "Today's address types differ from those in the previous scan.",
    next: "No action may be needed if the site remains reachable. Check the DNS settings if the change was unexpected."
  },
  TTL_SHARPLY_REDUCED: {
    title: "The IP address cache lifetime has shortened significantly",
    meaning: "DNS records now have a shorter cache lifetime than in the previous scan. This may indicate a planned server migration or traffic-distribution change.",
    why: "Today's DNS cache lifetime is significantly shorter than in the previous scan.",
    next: "Check the DNS settings if this was not a planned change. It is not a threat indicator by itself."
  },
  NON_GLOBAL_IP_NEWLY_APPEARED: {
    title: "A private network address appeared in the new scan",
    meaning: "The previous scan returned public internet addresses, while this scan also returned an IP address that is not directly routable on the internet.",
    why: "The new DNS response contains a private or non-routable address that was not present in the previous analysis.",
    next: "Check again using another DNS service. Review the domain's DNS settings if the result is unexpected."
  },
  FAST_FLUX_LIKE_PATTERN: {
    title: "Frequent IP changes require closer review",
    meaning: "Multiple scans returned many different IP addresses and network providers. This pattern can resemble some abuse techniques, but CDNs and large traffic-distribution systems can produce similar results.",
    why: "IP addresses changed over short intervals, and the same addresses did not appear in every scan. The system flagged this pattern.",
    next: "Do not treat this finding as a confirmed threat on its own. Verify it with other DNS and network registry sources, and check whether the site owner planned the change."
  }
};

function explainFinding(finding: Finding): FindingGuide {
  const known = findingGuides[finding.code];
  if (known) return known;
  if (finding.category === "data_quality") {
    return {
      title: finding.title,
      meaning: "Some information required for this check could not be retrieved or verified. Missing information does not mean the site is malicious.",
      why: "Some records were missing, unavailable, or inconsistent during the analysis.",
      next: "Interpret the result cautiously and, if possible, run the analysis again later."
    };
  }
  if (finding.category === "anomaly") {
    return {
      title: finding.title,
      meaning: "A change was detected compared with the previous analysis of this domain. Changes can also result from normal hosting or DNS updates.",
      why: "Today's records were compared with previously saved infrastructure information.",
      next: "Confirm with the domain owner or DNS provider if the change was unexpected. This is not proof of an attack by itself."
    };
  }
  if (finding.category === "indicator") {
    return {
      title: finding.title,
      meaning: "This check found an unusual technical signal. It warrants a closer look, but does not prove that the site is malicious.",
      why: "An IP or network record did not match the expected technical conditions.",
      next: "Review the technical details alongside the other findings and verify them with another source when possible."
    };
  }
  return {
    title: finding.title,
    meaning: "This finding describes how the site's internet infrastructure works. It does not indicate a security issue by itself.",
    why: "Technical information from DNS and network records was evaluated.",
    next: "No action is needed right now. Compare unexpected changes with previous scans."
  };
}

const severityLabel = (value: string) => ({
  info: "Info",
  low: "Review",
  medium: "Warning",
  high: "High priority",
  critical: "Critical"
}[value] || label(value));

const categoryLabel = (value?: string | null) => ({
  data_quality: "Data quality",
  characteristic: "Infrastructure information",
  indicator: "Indicator",
  anomaly: "Historical change"
}[value || ""] || "General finding");

const sourceLabel = (value?: string | null) => ({
  dns: "DNS records",
  team_cymru_dns: "Internet routing records",
  analysis_history: "Previous scans"
}[value || ""] || label(value));

const sourceExplanation = (value?: string | null) => ({
  dns: "Records showing which IP addresses the domain resolves to.",
  team_cymru_dns: "Records showing which networks announce the IP addresses.",
  analysis_history: "Information recorded during previous scans of this domain."
}[value || ""] || "This is the data source used to support the finding.");

function getAnalysisInterpretation(analysis: AnalysisView, findings: Finding[]) {
  if (analysis.status === "failed") {
    return {
      tone: "caution",
      title: "Analysis could not be completed",
      message: analysis.error_message || "An error occurred during the analysis, so a reliable risk assessment could not be produced for this domain.",
      next: "Try again after a while."
    };
  }
  if (analysis.risk.score == null || analysis.risk.assessment_status === "not_assessable") {
    return {
      tone: "caution",
      title: "Insufficient data for a risk assessment",
      message: "No assessable IP information was retrieved for the domain's internet infrastructure, so no risk score was generated. The absence of a score does not mean the site is safe.",
      next: "Check the domain and your connection, then try again later."
    };
  }
  if (analysis.risk.assessment_status === "partial") {
    return {
      tone: "caution",
      title: "Assessment partially completed",
      message: "Some infrastructure information was retrieved, but part of the network registry data could not be verified. The displayed risk score is based only on the data available.",
      next: "Do not treat this result as definitive. Run the analysis again when the missing records are available."
    };
  }
  if (analysis.risk.score === 0) {
    const infoCount = findings.filter((item) => item.severity === "info").length;
    return {
      tone: "good",
      title: "No risk-scoring indicators were found in this scan",
      message: infoCount
        ? `${findings.length} findings are shown, including ${infoCount} informational items. None of the completed checks identified an indicator that increases the risk score.`
        : "The completed checks did not identify an indicator that increases the risk score.",
      next: "This is a positive result, but a single infrastructure scan cannot guarantee that the site is completely safe."
    };
  }
  const level = analysis.risk.level;
  const messages: Record<string, { title: string; message: string }> = {
    low: {
      title: "A small number of review indicators were found",
      message: "Some findings contributed to the risk score. They do not prove that the site is malicious; review their details."
    },
    medium: {
      title: "Findings requiring attention",
      message: "Multiple or more significant technical indicators affected the risk score. Review the findings and their supporting records together."
    },
    high: {
      title: "High-priority risk indicators were found",
      message: "The analysis identified multiple strong indicators that deserve attention. Verify the findings before sharing sensitive information with the site."
    },
    critical: {
      title: "Serious risk indicators were found",
      message: "The analysis contains high-priority indicators. This result is not conclusive on its own, but caution is warranted."
    }
  };
  const selected = messages[level || "low"] || messages.low;
  return {
    tone: "caution",
    title: selected.title,
    message: selected.message,
    next: "Review below why each finding appeared and which record supports it."
  };
}

function confidenceExplanation(score?: number | null) {
  const meaning = "This score is not the probability that the site is safe or the accuracy percentage of the analysis. It describes the coverage and consistency of the data used.";
  if (score == null) return "The result's confidence could not be calculated because there is not enough data. " + meaning;
  if (score >= 80) return "Data coverage and record consistency are good. " + meaning;
  if (score >= 60) return "Some checks were completed, but information is missing or could not be verified. Interpret the result cautiously. " + meaning;
  return "A significant amount of information is missing or inconsistent. Do not make a definitive decision based on this result; run the analysis again later. " + meaning;
}

export default function App() {
  const [domain, setDomain] = useState("");
  const [analysis, setAnalysis] = useState<AnalysisView | null>(null);
  const [history, setHistory] = useState<AnalysisView[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [evidence, setEvidence] = useState<EvidenceResponse | null>(null);
  const [network, setNetwork] = useState<NetworkIp[]>([]);
  const [menuOpen, setMenuOpen] = useState(false);
  const menuButton = useRef<HTMLButtonElement>(null);
  const menu = useRef<HTMLDivElement>(null);
  const [theme, setTheme] = useState<"dark" | "light">(() => {
    try { return window.localStorage.getItem("iti-theme") === "light" ? "light" : "dark"; }
    catch { return "dark"; }
  });

  useEffect(() => {
    document.documentElement.dataset.itiTheme = theme;
    document.documentElement.style.colorScheme = theme;
    try { window.localStorage.setItem("iti-theme", theme); } catch { /* Keep the selected theme for this session. */ }
  }, [theme]);

  const toggleTheme = () => setTheme(current => current === "dark" ? "light" : "dark");

  useEffect(() => {
    if (!menuOpen) return;
    const dismiss = (event: Event) => {
      const target = event.target as Node;
      if (!menu.current?.contains(target) && !menuButton.current?.contains(target)) setMenuOpen(false);
    };
    const escape = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setMenuOpen(false);
        menuButton.current?.focus();
      }
    };
    const close = () => setMenuOpen(false);
    const desktop = window.matchMedia?.("(min-width: 821px)");
    desktop?.addEventListener("change", close);
    document.addEventListener("pointerdown", dismiss);
    document.addEventListener("focusin", dismiss);
    document.addEventListener("keydown", escape);
    return () => {
      desktop?.removeEventListener("change", close);
      document.removeEventListener("pointerdown", dismiss);
      document.removeEventListener("focusin", dismiss);
      document.removeEventListener("keydown", escape);
    };
  }, [menuOpen]);

  const [tab, setTab] = useState<Tab>("overview");
  const [health, setHealth] = useState<"checking" | "online" | "offline">("checking");
  const [dbHealth, setDbHealth] = useState<"checking" | "online" | "offline" | "unconfigured" | "auth-error">("checking");
  const [dbMessage, setDbMessage] = useState("");
  const [historyLoading, setHistoryLoading] = useState(true);
  const [historyError, setHistoryError] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const refreshHistory = useCallback(async (): Promise<AnalysisView[] | null> => {
    setHistoryLoading(true);
    try {
      const items = await getAnalyses(10);
      setHistory(items);
      setHistoryError("");
      return items;
    } catch (e) {
      setHistory([]);
      setHistoryError(e instanceof Error ? e.message : "Analysis history could not be loaded.");
      return null;
    } finally {
      setHistoryLoading(false);
    }
  }, []);

  const loadDetails = useCallback(async (id: string) => {
    const [nextFindings, nextEvidence, nextNetwork] = await Promise.all([
      getFindings(id), getEvidence(id), getNetwork(id),
    ]);
    setFindings(nextFindings);
    setEvidence(nextEvidence);
    setNetwork(nextNetwork);
  }, []);

  const selectAnalysis = useCallback(async (item: AnalysisView) => {
    setError("");
    setNotice("");
    try {
      const full = await getAnalysis(item.id);
      setAnalysis(full);
      setTab("overview");
      if (!activeStatuses.has(full.status)) await loadDetails(full.id);
      else {
        setFindings([]);
        setEvidence(null);
        setNetwork([]);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : "Analysis details could not be loaded.");
    }
  }, [loadDetails]);

  useEffect(() => {
    let cancelled = false;
    getHealth()
      .then(() => { if (!cancelled) setHealth("online"); })
      .catch(() => { if (!cancelled) setHealth("offline"); });
    getDatabaseHealth()
      .then(() => {
        if (!cancelled) {
          setDbHealth("online");
          setDbMessage("");
        }
      })
      .catch((e: Error) => {
        if (cancelled) return;
        const message = e.message || "Database status could not be retrieved.";
        const lower = message.toLowerCase();
        setDbMessage(message);
        if (lower.includes("api-key") || lower.includes("api anahtar") || lower.includes("geçersiz")) {
          setDbHealth("auth-error");
        } else if (lower.includes("not configured") || lower.includes("yapılandır") || lower.includes("tanımlı olmalı")) {
          setDbHealth("unconfigured");
        } else {
          setDbHealth("offline");
        }
      });

    const loadLatest = async () => {
      const items = await refreshHistory();
      if (cancelled || !items?.length) return;
      const latest = items[0];
      setAnalysis(latest);
      if (!activeStatuses.has(latest.status)) {
        try {
          const full = await getAnalysis(latest.id);
          if (cancelled) return;
          setAnalysis(full);
          await loadDetails(full.id);
        } catch (e) {
          if (!cancelled) setError(e instanceof Error ? e.message : "Latest analysis could not be loaded.");
        }
      }
    };
    void loadLatest();
    return () => { cancelled = true; };
  }, [loadDetails, refreshHistory]);

  useEffect(() => {
    if (!analysis || !activeStatuses.has(analysis.status)) return;
    let cancelled = false;
    const poll = async () => {
      try {
        const updated = await getAnalysis(analysis.id);
        if (cancelled) return;
        setAnalysis(updated);
        if (!activeStatuses.has(updated.status)) {
          try {
            await loadDetails(updated.id);
          } catch (e) {
            setError(e instanceof Error ? e.message : "Results could not be loaded.");
          }
          await refreshHistory();
        }
      } catch (e) {
        if (!cancelled) setError(e instanceof Error ? e.message : "Analysis status could not be retrieved.");
      }
    };
    const timer = window.setInterval(() => void poll(), 2500);
    void poll();
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [analysis?.id, analysis?.status, loadDetails, refreshHistory]);

  const onSubmit = async (event: FormEvent) => {
    event.preventDefault();
    const candidate = domain.trim().replace(/^https?:\/\//i, "").replace(/\/.*$/, "");
    if (!candidate) return;
    setBusy(true);
    setError("");
    setNotice("");
    setTab("overview");
    try {
      const accepted = await startAnalysis(candidate);
      setNotice(accepted.reused
        ? "An analysis for this domain is already running. Its existing result is being monitored."
        : "Analysis started. Results will appear here as they become available.");
      const current = await getAnalysis(accepted.analysis_id);
      setAnalysis(current);
      setFindings([]);
      setEvidence(null);
      setNetwork([]);
      await refreshHistory();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not start analysis.");
    } finally {
      setBusy(false);
    }
  };

  const statusText = (status: string) => ({
    pending: "Queued",
    running: "Analyzing",
    completed: "Completed",
    failed: "Could not complete",
  }[status] || status);

  const interpretation = analysis ? getAnalysisInterpretation(analysis, findings) : null;
  const riskScore = analysis?.risk.score ?? null;
  const confidenceScore = analysis?.confidence.score ?? null;
  const riskTone = riskScore == null ? "neutral" : riskScore >= 75 ? "danger" : riskScore >= 45 ? "warning" : "good";
  const infoCount = findings.filter((item) => item.severity === "info").length;
  const reviewCount = findings.length - infoCount;
  const uniqueAsns = new Set(network.map((item) => item.asn?.asn).filter((value): value is number => typeof value === "number"));
  const provider = network.find((item) => item.asn?.org_name || item.asn?.as_name);
  const registryCountry = network.find((item) => item.asn?.registry_country_code)?.asn?.registry_country_code;
  const domainHistory = useMemo(
    () => analysis
      ? history.filter((item) => item.domain.toLowerCase() === analysis.domain.toLowerCase() && item.risk.score != null).slice().reverse()
      : [],
    [history, analysis?.domain],
  );
  const trendPoints = domainHistory.map((item, index) => {
    const x = domainHistory.length < 2 ? 24 : 24 + (552 * index) / (domainHistory.length - 1);
    const y = 130 - ((item.risk.score ?? 0) / 100) * 104;
    return { x, y, score: item.risk.score ?? 0, date: item.created_at };
  });
  const trendPath = trendPoints.map((point) => point.x + "," + point.y).join(" ");

  const navigate = (destination: Tab) => {
    if (menuOpen) {
      setMenuOpen(false);
      menuButton.current?.focus();
    }
    setTab(destination);
    if (destination === "infrastructure") window.location.hash = "#/";
    if (destination === "overview") {
      setError("");
    }
  };

  return (
    <div data-theme={theme} className={"iti-shell" + (tab === "behavior" ? " behavior-active" : tab === "reputation" ? " rep-active" : tab === "assessment" ? " assessment-active" : tab === "infrastructure" ? " infrastructure-active" : tab === "domain" ? " domain-active" : "")}>
      <div className="cyber-atmosphere" aria-hidden="true">
        <svg className="cyber-network" viewBox="0 0 1600 1000" preserveAspectRatio="xMidYMid slice">
          <defs>
            <linearGradient id="cyberTrace" x1="0" y1="0" x2="1" y2="1">
              <stop offset="0" stopColor="#5de9df" stopOpacity="0" />
              <stop offset=".48" stopColor="#5de9df" stopOpacity=".72" />
              <stop offset="1" stopColor="#8f83ff" stopOpacity="0" />
            </linearGradient>
            <filter id="cyberGlow"><feGaussianBlur stdDeviation="3.5" result="blur" /><feMerge><feMergeNode in="blur" /><feMergeNode in="SourceGraphic" /></feMerge></filter>
          </defs>
          <g className="cyber-links">
            <path d="M-80 220 C170 70 310 430 520 285 S910 120 1115 320 S1450 510 1690 230" />
            <path d="M-100 770 C180 610 340 875 585 690 S930 525 1195 700 S1470 845 1700 620" />
            <path d="M180 -100 C245 125 410 175 510 380 S640 740 820 1100" />
            <path d="M1420 -100 C1320 130 1475 320 1290 505 S1110 795 1420 1100" />
            <path d="M-60 500 L260 500 L390 390 L610 390 L750 520 L990 520 L1130 400 L1380 400 L1660 540" />
            <path d="M160 930 L330 760 L520 760 L690 590 L900 590 L1060 750 L1280 750 L1460 560" />
          </g>
          <g className="cyber-nodes" filter="url(#cyberGlow)">
            <circle cx="260" cy="500" r="3.5" /><circle cx="390" cy="390" r="3" />
            <circle cx="610" cy="390" r="3.5" /><circle cx="750" cy="520" r="4" />
            <circle cx="990" cy="520" r="3" /><circle cx="1130" cy="400" r="3.5" />
            <circle cx="1380" cy="400" r="4" /><circle cx="330" cy="760" r="3" />
            <circle cx="520" cy="760" r="3.5" /><circle cx="690" cy="590" r="3" />
            <circle cx="1060" cy="750" r="3.5" /><circle cx="1280" cy="750" r="3" />
            <circle cx="1460" cy="560" r="4" />
          </g>
          <g className="cyber-rings">
            <circle cx="750" cy="520" r="13" /><circle cx="1130" cy="400" r="11" />
            <circle cx="1460" cy="560" r="15" /><circle cx="390" cy="390" r="10" />
          </g>
        </svg>
        <span className="cyber-scanline" />
      </div>
      <aside className="iti-sidebar">
        <a className="iti-brand" href="#top" aria-label="Internet Trust Intelligence ana sayfa">
          <span className="iti-brand-mark"><ShieldMark /></span>
          <span className="iti-brand-copy"><strong>INTERNET TRUST</strong><small>INTELLIGENCE PLATFORM</small></span>
        </a>

        <button type="button" className="iti-menu-toggle" ref={menuButton}
          aria-controls="iti-navigation" aria-expanded={menuOpen}
          aria-label={menuOpen ? "Close menu" : "Open menu"}
          onClick={() => setMenuOpen(open => !open)}>
          <span aria-hidden="true">{menuOpen ? "×" : "☰"}</span> Menu
        </button>
        <div id="iti-navigation" ref={menu} className={"iti-navigation" + (menuOpen ? " is-open" : "")}>
          <div className="sidebar-section-label">WORKSPACE</div>
          <nav className="iti-nav" aria-label="Main navigation">
            <button aria-current={tab === "overview" ? "page" : undefined} className={tab === "overview" ? "active" : ""} onClick={() => navigate("overview")}><NavIcon type="grid" /> Dashboard</button>
            <button aria-current={tab === "assessment" ? "page" : undefined} className={tab === "assessment" ? "active" : ""} onClick={() => navigate("assessment")}><NavIcon type="shield" /> Unified Assessment</button>
            <button aria-current={tab === "domain" ? "page" : undefined} className={tab === "domain" ? "active" : ""} onClick={() => navigate("domain")}><NavIcon type="globe" /> Domain Analysis</button>
            <button aria-current={tab === "behavior" ? "page" : undefined} className={tab === "behavior" ? "active" : ""} onClick={() => navigate("behavior")}><NavIcon type="radar" /> Behavior Analysis</button>
            <button aria-current={tab === "infrastructure" ? "page" : undefined} className={tab === "infrastructure" ? "active" : ""} onClick={() => navigate("infrastructure")}><NavIcon type="layers" /> Infrastructure Analysis</button>
            <button aria-current={tab === "reputation" ? "page" : undefined} className={tab === "reputation" ? "active" : ""} onClick={() => navigate("reputation")}><NavIcon type="shield" /> Reputation Analysis</button>
            <button aria-current={tab === "evidence" ? "page" : undefined} className={tab === "evidence" ? "active" : ""} onClick={() => navigate("evidence")}><NavIcon type="file" /> Evidence</button>
          </nav>

        </div>
        <div className="sidebar-bottom">
          <div className="sidebar-section-label">CONNECTION STATUS</div>
          <StatusLine title="Backend API" status={health} />
          <StatusLine title="Supabase" status={dbHealth} detail={dbMessage} />
          <div className="sidebar-version"><span className="status-pulse" /> LOCAL ENVIRONMENT <span>ITI / 0.1</span></div>
        </div>
      </aside>

      <main className={"iti-main" + (tab === "behavior" ? " behavior-mode" : tab === "reputation" ? " rep-mode" : tab === "assessment" ? " assessment-mode" : tab === "infrastructure" ? " infrastructure-mode" : tab === "domain" ? " domain-mode" : "")} id="top">
        <header className="topbar">
          <div className="breadcrumb"><span>INTELLIGENCE</span><i>/</i><strong>{tab === "behavior" ? "BEHAVIOR ANALYSIS" : tab === "reputation" ? "REPUTATION ANALYSIS" : tab === "assessment" ? "UNIFIED ASSESSMENT" : tab === "infrastructure" ? "INFRASTRUCTURE ANALYSIS" : "PLATFORM OVERVIEW"}</strong></div>
          <div className="topbar-right"><span className="topbar-secure"><span /> SECURE WORKSPACE</span><button type="button" className="theme-toggle" onClick={toggleTheme} aria-label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}><span aria-hidden="true">{theme === "dark" ? "☼" : "◐"}</span><span>{theme === "dark" ? "Light theme" : "Dark theme"}</span></button><div className="user-orbit">IT</div></div>
        </header>

        {tab === "reputation" && <ReputationWorkspace initialTarget={domain.trim() || analysis?.domain} />}
        {tab === "behavior" && <BehaviorWorkspace initialTarget={domain.trim() || analysis?.domain} />}
        {tab === "assessment" && <AssessmentWorkspace initialTarget={domain.trim() || analysis?.domain} onExit={() => setTab("overview")} />}
        {tab === "infrastructure" && <InfrastructureWorkspace onExit={() => setTab("overview")} />}
        {tab === "domain" && <DomainWorkspace onExit={() => setTab("overview")} theme={theme} />}
        {tab !== "assessment" && tab !== "infrastructure" && tab !== "reputation" && tab !== "behavior" && tab !== "domain" && (
          <>
        <section className="hero-intelligence">
          <div className="hero-copy">
            <div className="hero-kicker"><span className="kicker-line" /> INTERNET TRUST / PLATFORM OVERVIEW</div>
            <h1>Internet Trust <span>Intelligence</span></h1>
            <p className="hero-subtitle">Explore the infrastructure, trust signals, and changes behind every digital identity.</p>
            <form className="domain-search" onSubmit={onSubmit}>
              <div className="search-input-wrap">
                <span className="search-prefix"><NavIcon type="globe" /></span>
                <label>
                  <small>DOMAIN TO ANALYZE</small>
                  <input
                    value={domain}
                    onChange={(event) => setDomain(event.target.value)}
                    placeholder="example.com"
                    autoComplete="off"
                    spellCheck={false}
                    aria-label="Domain to analyze"
                  />
                </label>
                {domain && <button className="clear-domain" type="button" onClick={() => setDomain("")} aria-label="Clear domain">×</button>}
              </div>
              <button className="analyze-button" type="submit" disabled={busy || !domain.trim()}>
                {busy ? <><span className="button-spinner" /> ANALYZING</> : <>START ANALYSIS <span>↗</span></>}
              </button>
            </form>
            <div className="search-foot"><span><i /> REAL-TIME INFRASTRUCTURE ANALYSIS</span><span>EXAMPLE: <button type="button" onClick={() => setDomain("github.com")}>github.com</button></span></div>
            {error && <div className="inline-alert error"><strong>ACTION FAILED</strong><span>{error}</span><button onClick={() => setError("")} aria-label="Dismiss">×</button></div>}
            {notice && <div className="inline-alert success"><span>{notice}</span><button onClick={() => setNotice("")} aria-label="Dismiss">×</button></div>}
          </div>

          <div className="hero-visual" aria-label="Global visualization of digital network connections">
            <div className="visual-caption"><span className="visual-live-dot" /> GLOBAL NETWORK INTELLIGENCE</div>
            <div className="globe-aura" />
            <div className="globe-orbit orbit-one" />
            <div className="globe-orbit orbit-two" />
            <div className="globe-core">
              <div className="globe-grid" />
              <svg className="globe-map" viewBox="0 0 420 420" role="img" aria-label="Network connections across the globe">
                <defs>
                  <radialGradient id="planetFill" cx="34%" cy="27%" r="75%">
                    <stop offset="0%" stopColor="#1b658e" stopOpacity=".65" />
                    <stop offset="62%" stopColor="#112c55" stopOpacity=".9" />
                    <stop offset="100%" stopColor="#071323" />
                  </radialGradient>
                  <linearGradient id="planetStroke" x1="0%" y1="0%" x2="100%" y2="100%">
                    <stop offset="0%" stopColor="#4ce4e7" />
                    <stop offset="52%" stopColor="#567bff" />
                    <stop offset="100%" stopColor="#c25cff" />
                  </linearGradient>
                  <clipPath id="planetClip"><circle cx="210" cy="210" r="168" /></clipPath>
                </defs>
                <circle cx="210" cy="210" r="168" fill="url(#planetFill)" stroke="url(#planetStroke)" strokeWidth="1.4" />
                <g clipPath="url(#planetClip)" fill="none" stroke="#72c9e2" strokeOpacity=".23">
                  <ellipse cx="210" cy="210" rx="168" ry="59" />
                  <ellipse cx="210" cy="210" rx="168" ry="111" />
                  <ellipse cx="210" cy="210" rx="61" ry="168" />
                  <ellipse cx="210" cy="210" rx="116" ry="168" />
                  <path d="M35 210h350M48 145h324M48 275h324" />
                  <path d="M210 42c-48 45-76 104-76 168s28 123 76 168M210 42c48 45 76 104 76 168s-28 123-76 168" />
                </g>
                <g clipPath="url(#planetClip)" fill="none" stroke="url(#planetStroke)" strokeWidth="1.5" strokeOpacity=".9">
                  <path d="M95 165 Q155 75 220 160 T330 105" />
                  <path d="M70 250 Q155 170 240 245 T355 205" />
                  <path d="M120 320 Q185 255 270 300 T350 280" />
                  <path d="M110 112 Q165 210 275 155 T345 120" />
                </g>
                <g clipPath="url(#planetClip)" fill="#6af2e5">
                  <circle cx="95" cy="165" r="4" /><circle cx="220" cy="160" r="4.5" /><circle cx="330" cy="105" r="3.5" />
                  <circle cx="70" cy="250" r="3" /><circle cx="240" cy="245" r="4" /><circle cx="355" cy="205" r="3.5" />
                  <circle cx="120" cy="320" r="3" /><circle cx="270" cy="300" r="4" /><circle cx="345" cy="120" r="2.8" />
                </g>
              </svg>
              <div className="globe-center-mark"><ShieldMark /></div>
            </div>
            <div className="orbit-node node-top"><span /> DNS SIGNAL <b>LIVE</b></div>
            <div className="orbit-node node-side"><span /> NETWORK MAP <b>ASN</b></div>
            <div className="orbit-node node-bottom"><span /> TRUST ANALYSIS <b>ITI</b></div>
            <div className="visual-footnote">MAPPING DIGITAL INFRASTRUCTURE</div>
          </div>
        </section>

        {analysis ? (
          <section className="analysis-workspace" aria-live="polite">
            <div className="workspace-heading">
              <div><div className="section-overline">INTELLIGENCE REPORT / {analysis.status === "completed" ? "FINAL RESULT" : "LIVE ANALYSIS"}</div><h2>{analysis.domain}</h2><p>Domain analysis summary and verifiable infrastructure records.</p></div>
              <div className={"analysis-state " + analysis.status}><span /> {statusText(analysis.status)}</div>
            </div>

            {activeStatuses.has(analysis.status) ? (
              <div className="processing-panel">
                <div className="processing-orbit"><div /><span>ITI</span></div>
                <div><div className="section-overline">ANALYSIS ENGINE</div><h3>Collecting infrastructure signals</h3><p>DNS records and network provider information are being inspected. Results will update automatically.</p></div>
                <div className="processing-live"><i /> LIVE SCAN</div>
              </div>
            ) : (
              <>
                <div className="score-overview">
                  <div className="risk-visual">
                    <div className="section-overline">OBSERVED RISK / 01</div>
                    <div className="risk-ring-wrap">
                      <svg className="risk-ring" viewBox="0 0 220 220" role="img" aria-label={"Risk score " + (riskScore == null ? "not calculated" : Math.round(riskScore) + " / 100")}>
                        <defs><linearGradient id="riskGradient" x1="0%" y1="0%" x2="100%" y2="100%"><stop offset="0%" stopColor="#48e7db" /><stop offset="55%" stopColor="#4a8dff" /><stop offset="100%" stopColor="#b26aff" /></linearGradient></defs>
                        <circle className="ring-track" cx="110" cy="110" r="88" />
                        <circle className="ring-progress" cx="110" cy="110" r="88" strokeDasharray="552.92" strokeDashoffset={riskScore == null ? 552.92 : 552.92 * (1 - Math.max(0, Math.min(100, riskScore)) / 100)} />
                      </svg>
                      <div className="ring-label"><span>RISK SCORE</span><strong>{riskScore == null ? "—" : Math.round(riskScore)}</strong><small>/ 100</small></div>
                    </div>
                    <div className={"risk-status " + riskTone}>{riskScore == null ? "Not assessable" : riskScore < 25 ? "Low risk signal" : riskScore < 50 ? "Medium risk" : riskScore < 75 ? "High risk" : "Critical risk signal"}</div>
                    <p className="risk-disclaimer">This score reflects risk indicators found in the inspected infrastructure. It does not prove on its own that the site is safe or malicious.</p>
                  </div>

                  <div className="interpretation-panel">
                    <div className="interpretation-topline"><span className="section-overline">EXECUTIVE INTERPRETATION</span><span className={"interpretation-pill " + interpretation?.tone}>{interpretation?.tone === "good" ? "POSITIVE SIGNAL" : "ASSESSMENT"}</span></div>
                    <h3>{interpretation?.title}</h3>
                    <p className="interpretation-message">{interpretation?.message}</p>
                    <div className="next-step-line"><span className="next-step-icon">↗</span><div><strong>RECOMMENDED NEXT STEP</strong><p>{interpretation?.next}</p></div></div>
                    <div className="confidence-block">
                      <div className="confidence-heading"><span>ANALYSIS DATA CONFIDENCE</span><strong>{confidenceScore == null ? "—" : Math.round(confidenceScore) + "/100"}</strong></div>
                      <div className="confidence-track"><span style={{ width: Math.max(0, Math.min(100, confidenceScore ?? 0)) + "%" }} /></div>
                      <p>{confidenceExplanation(confidenceScore)}</p>
                    </div>
                  </div>

                  <div className="finding-totals">
                    <div className="section-overline">SIGNAL SUMMARY</div>
                    <div className="total-number">{findings.length.toString().padStart(2, "0")}</div>
                    <span>Total findings</span>
                    <div className="signal-bar"><i style={{ width: (findings.length ? infoCount / findings.length * 100 : 0) + "%" }} /><b style={{ width: (findings.length ? reviewCount / findings.length * 100 : 0) + "%" }} /></div>
                    <div className="signal-legend"><span><i className="legend-info" /> {infoCount} informational</span><span><i className="legend-review" /> {reviewCount} review</span></div>
                    <div className="scan-meta"><span>Analysis time</span><strong>{formatDate(analysis.completed_at || analysis.created_at)}</strong></div>
                  </div>
                </div>

                <div className="intelligence-tabs" role="tablist" aria-label="Analysis sections">
                  {([
                    ["overview", "Overview", "01"],
                    ["infrastructure", "Infrastructure", "02"],
                    ["findings", "Indicators", "03"],
                    ["evidence", "Evidence", "04"],
                  ] as [Tab, string, string][]).map(([key, title, number]) => (
                    <button key={key} role="tab" aria-selected={tab === key} className={tab === key ? "active" : ""} onClick={() => setTab(key)}>
                      <span>{number}</span>{title}
                    </button>
                  ))}
                  <span className="tabs-context">DOMAIN INTELLIGENCE / {analysis.domain.toUpperCase()}</span>
                </div>

                {tab === "overview" && (
                  <div className="intelligence-content overview-content">
                    <section className="overview-narrative">
                      <div className="section-overline">WHAT THIS MEANS</div>
                      <h3>What does this analysis tell us?</h3>
                      <p>{analysis.summary || interpretation?.message}</p>
                      <div className="meaning-points">
                        <div><span className="meaning-index">A</span><div><strong>Risk and confidence are different.</strong><p>The risk score reflects technical risk indicators, while the confidence score describes the quality of the data used in the assessment.</p></div></div>
                        <div><span className="meaning-index">B</span><div><strong>Informational findings are not threats.</strong><p>The absence of IPv6 or a historical scan does not indicate a security vulnerability by itself.</p></div></div>
                      </div>
                    </section>
                    <section className="trend-section">
                      <div className="trend-heading"><div><div className="section-overline">RISK EVOLUTION</div><h3>Risk trend</h3></div><span>{domainHistory.length} records</span></div>
                      {trendPoints.length > 1 ? (
                        <div className="trend-chart">
                          <div className="chart-scale"><span>100</span><span>50</span><span>0</span></div>
                          <svg viewBox="0 0 600 150" preserveAspectRatio="none" role="img" aria-label="Risk scores across previous analyses">
                            <defs><linearGradient id="trendFill" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#43d9dd" stopOpacity=".24" /><stop offset="100%" stopColor="#43d9dd" stopOpacity="0" /></linearGradient></defs>
                            <path className="chart-area" d={"M " + trendPath + " L 576 145 L 24 145 Z"} />
                            <polyline className="chart-line" points={trendPath} />
                            {trendPoints.map((point, index) => <circle key={index} className="chart-point" cx={point.x} cy={point.y} r="4" />)}
                          </svg>
                          <div className="chart-dates"><span>{formatDate(domainHistory[0]?.created_at)}</span><span>{formatDate(domainHistory[domainHistory.length - 1]?.created_at)}</span></div>
                        </div>
                      ) : (
                        <div className="trend-empty"><span className="trend-empty-mark">⌁</span><strong>More scans are needed for comparison</strong><p>Run another scan of the same domain later to see how its risk changes. A historical trend cannot be calculated yet.</p></div>
                      )}
                    </section>
                  </div>
                )}

                {tab === "findings" && (
                  <div className="intelligence-content">
                    <div className="technical-intro"><div><div className="section-overline">OBSERVED INDICATORS</div><h3>Analysis findings</h3></div><p>Each finding explains the result of a check. Records labeled Info describe infrastructure characteristics; they are not automatically threats or vulnerabilities.</p></div>
                    {findings.length ? (
                      <div className="finding-stream">
                        {findings.map((finding, index) => {
                          const guide = explainFinding(finding);
                          return (
                            <article className="finding-entry" key={finding.id}>
                              <div className="finding-index">{String(index + 1).padStart(2, "0")}</div>
                              <div className="finding-main">
                                <div className="finding-meta"><span className={"severity-tag " + finding.severity}>{severityLabel(finding.severity)}</span><span>{categoryLabel(finding.category)}</span><code>{finding.code}</code></div>
                                <h3>{guide.title}</h3>
                                <p className="finding-meaning">{guide.meaning}</p>
                                <div className="finding-explanations">
                                  <div><strong>Why am I seeing this result?</strong><p>{guide.why}</p></div>
                                  <div><strong>What should I do?</strong><p>{guide.next}</p></div>
                                </div>
                                <details className="technical-details"><summary>Technical details and raw rationale</summary><p>{finding.rationale}</p>{finding.affected.length > 0 && <p>Related records: {finding.affected.join(", ")}</p>}</details>
                              </div>
                            </article>
                          );
                        })}
                      </div>
                    ) : <EmptyMessage text="No findings were recorded for this analysis." />}
                  </div>
                )}

                {tab === "evidence" && (
                  <div className="intelligence-content">
                    <div className="technical-intro"><div><div className="section-overline">VERIFIABLE SOURCES</div><h3>Evidence and data sources</h3></div><p>These records show which real DNS and internet routing data support the analysis findings.</p></div>
                    {evidence?.source_summary?.length ? (
                      <div className="source-ribbon">
                        {evidence.source_summary.map((source) => (
                          <div key={source.source_code}><span>{sourceLabel(source.source_code)}</span><strong>{source.evidence_count}</strong><small>{source.entity_count} related records</small><p>{sourceExplanation(source.source_code)}</p></div>
                        ))}
                      </div>
                    ) : null}
                    {evidence?.items.length ? (
                      <div className="evidence-stream">
                        {evidence.items.map((item, index) => (
                          <article className="evidence-entry" key={item.id}>
                            <span className="evidence-number">{String(index + 1).padStart(2, "0")}</span>
                            <div><div className="finding-meta"><span className={"severity-tag " + item.severity}>{severityLabel(item.severity)}</span><code>{item.finding_code || "EVIDENCE"}</code></div><h4>{sourceLabel(item.source)}</h4><p>{sourceExplanation(item.source)}</p><div className="evidence-raw-summary">{item.description}</div><details className="technical-details"><summary>Show raw evidence record</summary><pre>{JSON.stringify(item.raw || {}, null, 2)}</pre></details></div>
                            <time>{formatDate(item.observed_at)}</time>
                          </article>
                        ))}
                      </div>
                    ) : <EmptyMessage text="No evidence was recorded for this analysis." />}
                  </div>
                )}
              </>
            )}
          </section>
        ) : (
          <section className="empty-workspace">
            <div className="empty-orbit"><div className="empty-orbit-inner"><ShieldMark /></div><span className="empty-orbit-point one" /><span className="empty-orbit-point two" /><span className="empty-orbit-point three" /></div>
            <div className="section-overline">YOUR INTELLIGENCE WORKSPACE</div>
            <h2>Every domain tells a story.</h2>
            <p>Enter a domain to explore infrastructure records, risk indicators, and verifiable evidence.</p>
            <div className="empty-workspace-steps"><span>01 <b>Enter a domain</b></span><i /><span>02 <b>Analyze real data</b></span><i /><span>03 <b>Explore the results</b></span></div>
          </section>
        )}

        <footer className="iti-footer"><span>INTERNET TRUST INTELLIGENCE</span><span>TRUST INTELLIGENCE PLATFORM <i /> BUILT FOR CLARITY</span></footer>
          </>
        )}
      </main>

      <aside className="history-rail">
        <div className="history-rail-heading"><div><span className="section-overline">RECENT ACTIVITY</span><h3>Analysis history</h3></div><button onClick={() => void refreshHistory()} aria-label="Refresh analysis history" title="Refresh">↻</button></div>
        {historyLoading ? <div className="rail-empty">Loading analysis history…</div> : history.length ? (
          <div className="rail-history-list">
            {history.map((item) => (
              <button key={item.id} className={"rail-history-item " + (analysis?.id === item.id ? "selected" : "")} onClick={() => void selectAnalysis(item)} aria-pressed={analysis?.id === item.id}>
                <span className={"history-indicator " + item.status} />
                <span className="rail-history-copy"><strong>{item.domain}</strong><small>{formatDate(item.created_at)}</small></span>
                <span className="rail-history-score">{item.risk.score == null ? "—" : Math.round(item.risk.score)}</span>
              </button>
            ))}
          </div>
        ) : historyError ? <div className="rail-error"><strong>History could not be loaded</strong><p>{historyError}</p></div> : <div className="rail-empty">No saved analyses yet.</div>}
        <div className="rail-history-foot">Showing the latest 10 analyses.</div>
        <div className="rail-methodology"><div className="section-overline">SCORING NOTE</div><p>The risk score describes infrastructure indicators, while the confidence score describes analysis data quality. These scores are not interchangeable.</p></div>
      </aside>
    </div>
  );
}

function ShieldMark() {
  return <svg viewBox="0 0 40 44" aria-hidden="true"><path d="M20 2 35 8v12c0 10-6 17-15 22C11 37 5 30 5 20V8L20 2Z" fill="none" stroke="currentColor" strokeWidth="2" /><path d="m13 22 5 5 10-12" fill="none" stroke="currentColor" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round" /></svg>;
}

function NavIcon({ type }: { type: string }) {
  const paths: Record<string, string> = {
    grid: "M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM14 14h6v6h-6z",
    globe: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18Zm-8 9h16M12 3c2.5 2.5 3.5 5.5 3.5 9S14.5 18.5 12 21c-2.5-2.5-3.5-5.5-3.5-9S9.5 5.5 12 3Z",
    network: "M12 5v5m0 4v5M5 12h14M12 12 5 5m7 7 7-7M12 12l7 7m-7-7-7 7",
    layers: "m12 3 9 5-9 5-9-5 9-5Zm-9 9 9 5 9-5M3 16l9 5 9-5",
    shield: "M12 3 3.8 6v5c0 4.6 3.8 8.2 8.2 10 4.4-1.8 8.2-5.4 8.2-10V6ZM9 12l2 2 4-4",
    radar: "M12 12 19 5M12 3v2m9 7h-2M12 21v-2M3 12h2M5.6 5.6 7 7m10 10 1.4 1.4M12 7a5 5 0 1 0 5 5",
    file: "M7 3h7l5 5v13H7zM14 3v5h5M10 13h6M10 17h6",
    chart: "M4 19V5m0 14h17M7 15l4-4 3 2 6-7",
    settings: "M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8Zm0-5v2m0 14v2M4.9 4.9l1.4 1.4m11.4 11.4 1.4 1.4M3 12h2m14 0h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4",
  };
  return <svg className="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d={paths[type] || paths.grid} /></svg>;
}

function StatusLine({ title, status, detail }: { title: string; status: string; detail?: string }) {
  const text = status === "online" ? "Connected" : status === "checking" ? "Checking" : status === "unconfigured" ? "Not configured" : status === "auth-error" ? "API key required" : "Disconnected";
  return <div className="connection-line" title={detail || text}><span className={"connection-dot " + status} /><span>{title}</span><small>{text}</small></div>;
}

function EmptyMessage({ text }: { text: string }) {
  return <div className="content-empty"><span>⌁</span><p>{text}</p></div>;
}
