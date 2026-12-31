
import { useState, type FormEvent } from "react";
import { domainApi } from "../services/api";
import { getErrorMessage } from "../lib/errors";
import { isValidDomain, normalizeDomain } from "../lib/domain";

interface HomePageProps {
  onAnalysisStarted?: (analysisId: string) => void;
}

export default function HomePage({ onAnalysisStarted }: HomePageProps) {
  const [domain, setDomain] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();

    const normalizedDomain = normalizeDomain(domain);

    if (!normalizedDomain || !isValidDomain(normalizedDomain)) {
      setError("Lütfen geçerli bir alan adı girin. Örnek: example.com");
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
    <section className="domain-home">
      <p className="domain-eyebrow">DOMAIN INTELLIGENCE PLATFORM</p>

      <h1>
        Understand the trust
        <br />
        behind every domain.
      </h1>

      <p className="domain-description">
        Alan adlarının teknik altyapısını, güven sinyallerini ve olası risklerini
        tek bir analiz ekranında keşfedin.
      </p>

      <form className="domain-search" onSubmit={handleSubmit}>
        <input
          type="text"
          value={domain}
          onChange={(event) => setDomain(event.target.value)}
          placeholder="example.com"
          aria-label="Analiz edilecek alan adı"
          disabled={loading}
        />

        <button type="submit" disabled={loading}>
          {loading ? "Analiz başlatılıyor..." : "Analyze domain →"}
        </button>
      </form>

      {error && (
        <p className="domain-error" role="alert">
          {error}
        </p>
      )}

      <div className="domain-capabilities">
        <span>DNS INTELLIGENCE</span>
        <span>RDAP LOOKUP</span>
        <span>TLS ANALYSIS</span>
        <span>CERTIFICATE TRANSPARENCY</span>
      </div>
    </section>
  );
}
