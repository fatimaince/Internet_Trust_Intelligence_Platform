
import { useState, type FormEvent } from "react";
import { domainApi } from "../services/api";
import { getErrorMessage } from "../lib/errors";
import { isValidDomain, normalizeDomain } from "../lib/domain";

import DomainHero from "../components/DomainHero";
import DomainSearch from "../components/DomainSearch";
import DomainCapabilities from "../components/DomainCapabilities";

interface HomePageProps {
  onAnalysisStarted?: (analysisId: string) => void;
}

export default function HomePage({
  onAnalysisStarted,
}: HomePageProps) {
  const [domain, setDomain] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();

    const normalizedDomain = normalizeDomain(domain);

    if (!normalizedDomain || !isValidDomain(normalizedDomain)) {
      setError("Please enter a valid domain name. Example: example.com");
      return;
    }

    setLoading(true);
    setError("");

    try {
      const result = await domainApi.analyze(normalizedDomain);
      onAnalysisStarted?.(result.analysis_id);
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }

  return (
    <section className="domain-home" aria-label="Domain analysis introduction">
      <DomainHero>
        <DomainSearch
          domain={domain}
          loading={loading}
          error={error}
          onDomainChange={(value) => {
            setDomain(value);
            setError("");
          }}
          onSubmit={handleSubmit}
        />
      </DomainHero>

      <DomainCapabilities />

      <footer className="domain-home-footer">
        <span>INTERNET TRUST INTELLIGENCE PLATFORM</span>
      </footer>
    </section>
  );
}
