/** İstemci tarafı ön doğrulama: yalnızca kullanıcıya hızlı geri bildirim. Yetkili doğrulama backend'dedir. */
const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;
const LABEL = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/i;

/** URL/yol/port içeren girdiden alan adını çıkarır; zaten düz alan adıysa null döner. */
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
  if (!v) return "Bir alan adı girin (ör. example.com).";
  if (/\s/.test(v)) return "Alan adı boşluk içeremez.";
  if (suggestDomain(v)) return "URL, yol veya port değil, yalnızca alan adı girin.";
  if (IPV4.test(v) || v.includes(":")) return "IP adresi değil, alan adı girin.";
  const d = v.replace(/\.$/, "");
  if (d.length > 253) return "Alan adı 253 karakterden uzun olamaz.";
  const labels = d.split(".");
  if (labels.length < 2) return "Alan adı en az iki bölümden oluşmalıdır (ör. example.com).";
  // IDN (ASCII dışı) etiketler backend'de punycode'a çevrilir; burada yalnızca ASCII etiketler denetlenir.
  const bad = labels.find((l) => /^[\x00-\x7f]*$/.test(l) && !LABEL.test(l));
  if (bad !== undefined) return `Geçersiz bölüm: “${bad}”.`;
  return null;
}
