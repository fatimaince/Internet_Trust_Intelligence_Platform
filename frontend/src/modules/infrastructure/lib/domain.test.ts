import { suggestDomain, validateDomainInput } from "./domain.ts";

describe("domain", () => {
  it("geçerli alan adları", () => {
    for (const d of ["example.com", "Sub.Example.co.uk", "my-app.example.com", "example.com.", "bücher.de"]) {
      expect(validateDomainInput(d)).toBeNull();
    }
  });
  it("geçersiz girdiler Türkçe mesaj verir", () => {
    expect(validateDomainInput("")).toMatch(/alan adı girin/);
    expect(validateDomainInput("a b.com")).toMatch(/boşluk/);
    expect(validateDomainInput("localhost")).toMatch(/iki bölüm/);
    expect(validateDomainInput("1.2.3.4")).toMatch(/IP adresi/);
    expect(validateDomainInput("::1")).toMatch(/IP adresi|URL/);
    expect(validateDomainInput("-bad.com")).toMatch(/Geçersiz bölüm/);
    expect(validateDomainInput("exa_mple.com")).toMatch(/Geçersiz bölüm/);
    expect(validateDomainInput("a".repeat(254))).toMatch(/253/);
  });
  it("URL girilirse alan adı önerilir", () => {
    expect(validateDomainInput("https://example.com/path")).toMatch(/URL/);
    expect(suggestDomain("https://Example.com/path?q=1")).toBe("example.com");
    expect(suggestDomain("example.com:8080/x")).toBe("example.com");
    expect(suggestDomain("example.com/yol")).toBe("example.com");
    expect(suggestDomain("example.com")).toBeNull();
    expect(suggestDomain("")).toBeNull();
  });
});
