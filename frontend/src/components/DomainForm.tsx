import { useState } from "react";
import type { ChangeEvent, FormEvent } from "react";
import { suggestDomain, validateDomainInput } from "../lib/domain.ts";

export function DomainForm({ onSubmit, busy }: { onSubmit: (domain: string) => void; busy: boolean }) {
  const [value, setValue] = useState("");
  const [error, setError] = useState<string | null>(null);
  const suggestion = suggestDomain(value);

  const handleSubmit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const err = validateDomainInput(value);
    if (err) { setError(err); return; }
    setError(null);
    onSubmit(value.trim());
  };
  const handleChange = (e: ChangeEvent<HTMLInputElement>) => {
    setValue(e.target.value);
    if (error) setError(null);
  };

  return (
    <form className="domain-form" onSubmit={handleSubmit} noValidate>
      <label htmlFor="domain-input">Alan adı</label>
      <div className="row">
        <input
          id="domain-input" name="domain" type="text" inputMode="url" autoComplete="off" autoCapitalize="none" spellCheck={false}
          placeholder="example.com" value={value} onChange={handleChange} disabled={busy}
          aria-invalid={error ? true : undefined} aria-describedby={error ? "domain-help domain-error" : "domain-help"}
        />
        <button type="submit" disabled={busy}>{busy ? "Başlatılıyor…" : "Analiz et"}</button>
      </div>
      <p id="domain-help" className="help">Yalnızca alan adı girin (URL, yol veya IP adresi değil). Analiz DNS ve IP/ASN altyapısını inceler.</p>
      {error && <p id="domain-error" className="field-error" role="alert">{error}</p>}
      {suggestion && (
        <button type="button" className="link" onClick={() => { setValue(suggestion); setError(null); }}>
          “{suggestion}” olarak kullan
        </button>
      )}
    </form>
  );
}
