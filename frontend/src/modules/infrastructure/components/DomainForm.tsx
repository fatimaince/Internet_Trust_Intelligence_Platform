import { useState } from "react";
import type { ChangeEvent, FormEvent } from "react";
import { suggestDomain, validateDomainInput } from "../lib/domain.ts";

export function DomainForm({ onSubmit, busy }: { onSubmit: (domain: string) => void; busy: boolean }) {
  const [value, setValue] = useState("");
  const [error, setError] = useState<string | null>(null);
  const suggestion = suggestDomain(value);

  const handleSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const message = validateDomainInput(value);
    if (message) { setError(message); return; }
    setError(null);
    onSubmit(value.trim());
  };

  const handleChange = (event: ChangeEvent<HTMLInputElement>) => {
    setValue(event.target.value);
    if (error) setError(null);
  };

  return (
    <form className="domain-form friendly-domain-form" onSubmit={handleSubmit} noValidate>
      <label htmlFor="domain-input">İncelemek istediğiniz alan adı</label>
      <div className="row">
        <input
          id="domain-input" name="domain" type="text" inputMode="url" autoComplete="off" autoCapitalize="none" spellCheck={false}
          aria-describedby="domain-help" aria-invalid={!!error}
          placeholder="ornek.com" value={value} onChange={handleChange}
        />
        <button type="submit" disabled={busy}>{busy ? "Kontrol başlatılıyor…" : "Altyapıyı incele"}</button>
      </div>
      <p id="domain-help" className="help">Örneğin <strong>ornek.com</strong>. Tam bağlantı, sayfa yolu veya IP adresi yerine alan adını girin.</p>
      {error && <p id="domain-error" className="field-error" role="alert">{error}</p>}
      {suggestion && (
        <button type="button" className="link" onClick={() => { setValue(suggestion); setError(null); }}>
          “{suggestion}” olarak kullan
        </button>
      )}
    </form>
  );
}
