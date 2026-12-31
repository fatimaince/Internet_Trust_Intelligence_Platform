
interface DomainSearchProps {
  domain: string;
  loading: boolean;
  error: string | null;
  onDomainChange: (value: string) => void;
  onSubmit: (event: React.FormEvent<HTMLFormElement>) => void;
}

export default function DomainSearch({
  domain,
  loading,
  error,
  onDomainChange,
  onSubmit,
}: DomainSearchProps) {
  return (
    <>
      <form className="domain-search" onSubmit={onSubmit}>
        <div className="domain-search-input">
          <span className="domain-search-icon">⌕</span>

          <label>
            <span>DOMAIN TO ANALYZE</span>
            <input
              type="text"
              value={domain}
              onChange={(event) => onDomainChange(event.target.value)}
              placeholder="example.com"
              disabled={loading}
            />
          </label>

          {domain && (
            <button
              type="button"
              className="domain-clear"
              onClick={() => onDomainChange("")}
              aria-label="Clear domain"
              disabled={loading}
            >
              ×
            </button>
          )}
        </div>

        <button
          type="submit"
          className="domain-submit"
          disabled={loading}
        >
          {loading ? "Starting analysis..." : "Analyze Domain"}
          <span>→</span>
        </button>
      </form>

      {error && (
        <div className="domain-error" role="alert">
          <span>!</span>
          {error}
        </div>
      )}

      <div className="domain-search-meta">
        <span>Domain intelligence workspace</span>
        <span>
          TRY AN EXAMPLE:{" "}
          <button
            type="button"
            onClick={() => onDomainChange("github.com")}
            disabled={loading}
          >
            github.com
          </button>
        </span>
      </div>
    </>
  );
}
