import { useState } from "react";
import { DomainForm } from "../components/DomainForm.tsx";
import { ErrorNotice } from "../components/ErrorNotice.tsx";
import { HistoryTable } from "../components/HistoryTable.tsx";
import { useAsync } from "../hooks/useAsync.ts";
import { routeToHash } from "../lib/route.ts";
import { api } from "../services/api.ts";

export function HomePage() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const history = useAsync((signal) => api.listAnalyses({ limit: 20, signal }), []);

  const start = async (domain: string) => {
    setBusy(true);
    setError(null);
    try {
      const result = await api.analyze(domain);
      window.location.hash = routeToHash({ name: "analysis", id: result.analysis_id });
    } catch (cause) {
      setError(cause);
      setBusy(false);
    }
  };

  return (
    <>
      <section className="welcome-hero infra-welcome-hero" aria-labelledby="welcome-title">
        <div className="infra-hero-layout">
          <div className="infra-hero-copy">
            <div className="infra-live-label"><span /> INFRASTRUCTURE INTELLIGENCE</div>
            <h1 id="welcome-title">Explore internet infrastructure <span>in one place</span> in one view.</h1>
            <p className="welcome-copy">
              Inspect a domain's DNS records, IP addresses, and the network organizations announcing those addresses.
            </p>
            <div className="infra-signal-chips" aria-label="Infrastructure signals examined">
              <span><i className="signal-dot signal-cyan" /> DNS</span>
              <span><i className="signal-dot signal-blue" /> IPv4 / IPv6</span>
              <span><i className="signal-dot signal-violet" /> ASN / BGP</span>
            </div>
          </div>

          <div className="infra-network-art" aria-hidden="true">
            <div className="infra-art-orbit orbit-a" />
            <div className="infra-art-orbit orbit-b" />
            <div className="infra-art-orbit orbit-c" />
            <svg viewBox="0 0 420 340" role="presentation">
              <defs>
                <linearGradient id="infraNetworkStroke" x1="0%" y1="0%" x2="100%" y2="100%">
                  <stop offset="0%" stopColor="#5ce5df" />
                  <stop offset="54%" stopColor="#5a9cff" />
                  <stop offset="100%" stopColor="#a783ff" />
                </linearGradient>
                <radialGradient id="infraNetworkGlow">
                  <stop offset="0%" stopColor="#35c8e0" stopOpacity=".24" />
                  <stop offset="100%" stopColor="#35c8e0" stopOpacity="0" />
                </radialGradient>
              </defs>
              <circle cx="210" cy="170" r="132" fill="url(#infraNetworkGlow)" />
              <g fill="none" stroke="url(#infraNetworkStroke)" strokeOpacity=".7" strokeWidth="1.4">
                <path d="M86 115 164 67 254 92 334 54" />
                <path d="M55 201 139 151 227 184 314 142 368 206" />
                <path d="M96 270 174 230 253 267 330 245" />
                <path d="M164 67 139 151 174 230" />
                <path d="M254 92 227 184 253 267" />
                <path d="M334 54 314 142 330 245" />
                <path d="M86 115 55 201 96 270" />
                <path d="M86 115 Q205 14 314 142 T330 245" strokeOpacity=".35" />
              </g>
              <g fill="#71eee4">
                <circle cx="86" cy="115" r="4" /><circle cx="164" cy="67" r="4.5" />
                <circle cx="254" cy="92" r="4" /><circle cx="334" cy="54" r="3.5" />
                <circle cx="55" cy="201" r="3.5" /><circle cx="139" cy="151" r="5" />
                <circle cx="227" cy="184" r="4.5" /><circle cx="314" cy="142" r="5" />
                <circle cx="368" cy="206" r="3.5" /><circle cx="96" cy="270" r="3.5" />
                <circle cx="174" cy="230" r="4" /><circle cx="253" cy="267" r="4.5" />
                <circle cx="330" cy="245" r="3.5" />
              </g>
              <g fill="#09172a" stroke="url(#infraNetworkStroke)" strokeWidth="1.4">
                <circle cx="210" cy="170" r="36" />
                <circle cx="210" cy="170" r="24" fill="#0d2941" />
              </g>
              <path d="m198 171 8 8 17-20" fill="none" stroke="#8ef5e9" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
            <span className="infra-art-tag tag-dns">DNS SIGNAL</span>
            <span className="infra-art-tag tag-ip">IP NETWORK</span>
            <span className="infra-art-tag tag-asn">ASN ROUTING</span>
            <span className="infra-art-caption">NETWORK TOPOLOGY / LIVE VIEW</span>
          </div>
        </div>

        <div className="infra-capability-grid">
          <article>
            <span className="infra-capability-number">01</span>
            <div><strong>DNS and IP addresses</strong><p>View the domain's IPv4 and IPv6 records.</p></div>
            <span className="infra-capability-mark">↗</span>
          </article>
          <article>
            <span className="infra-capability-number">02</span>
            <div><strong>ASN and network provider</strong><p>Inspect the network organizations announcing the IP addresses.</p></div>
            <span className="infra-capability-mark">↗</span>
          </article>
          <article>
            <span className="infra-capability-number">03</span>
            <div><strong>Prefixes and changes</strong><p>Review network prefixes and changes over time.</p></div>
            <span className="infra-capability-mark">↗</span>
          </article>
        </div>

        <div className="scope-note">
          <strong>Bu kontrol neyi kapsamaz?</strong>
          <p>This module does not scan webpage content, files, malware, or application vulnerabilities. The result is not a definitive statement that the site is completely safe or malicious.</p>
        </div>
      </section>

      <section className="panel start-panel infra-start-panel" aria-labelledby="start-h">
        <div className="infra-start-heading">
          <span className="infra-start-icon" aria-hidden="true">01</span>
          <div className="panel-intro">
            <p className="eyebrow">NEW INFRASTRUCTURE ANALYSIS</p>
            <h2 id="start-h">Which domain should we inspect?</h2>
            <p>Enter a domain name only. DNS, IP, and ASN information will be collected from real sources.</p>
          </div>
        </div>
        <DomainForm onSubmit={start} busy={busy} />
        {error !== null && <ErrorNotice error={error} />}
      </section>

      <section className="panel history-panel infra-history-panel" aria-labelledby="history-h">
        <div className="panel-head">
          <div><p className="eyebrow">SAVED ANALYSES</p><h2 id="history-h">Infrastructure analysis history</h2></div>
          <button type="button" className="secondary" onClick={history.reload} disabled={history.loading}>Refresh</button>
        </div>
        {history.loading && history.data === null && <p className="muted" role="status">Loading history…</p>}
        {history.error !== null && <ErrorNotice error={history.error} onRetry={history.reload} />}
        {history.data !== null && <HistoryTable items={history.data} />}
      </section>
    </>
  );
}
