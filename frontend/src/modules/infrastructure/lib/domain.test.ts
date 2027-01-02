import { suggestDomain, validateDomainInput } from "./domain.ts";

describe("domain", () => {
  it("accepts valid domain names", () => {
    for (const d of ["example.com", "Sub.Example.co.uk", "my-app.example.com", "example.com.", "bücher.de"]) {
      expect(validateDomainInput(d)).toBeNull();
    }
  });
  it("returns English validation messages for invalid input", () => {
    expect(validateDomainInput("")).toMatch(/Enter a domain/);
    expect(validateDomainInput("a b.com")).toMatch(/spaces/);
    expect(validateDomainInput("localhost")).toMatch(/at least two labels/);
    expect(validateDomainInput("1.2.3.4")).toMatch(/IP address/);
    expect(validateDomainInput("::1")).toMatch(/IP adresi|URL/);
    expect(validateDomainInput("-bad.com")).toMatch(/Invalid domain label/);
    expect(validateDomainInput("exa_mple.com")).toMatch(/Invalid domain label/);
    expect(validateDomainInput("a".repeat(254))).toMatch(/253/);
  });
  it("suggests the domain when a URL is entered", () => {
    expect(validateDomainInput("https://example.com/path")).toMatch(/URL/);
    expect(suggestDomain("https://Example.com/path?q=1")).toBe("example.com");
    expect(suggestDomain("example.com:8080/x")).toBe("example.com");
    expect(suggestDomain("example.com/yol")).toBe("example.com");
    expect(suggestDomain("example.com")).toBeNull();
    expect(suggestDomain("")).toBeNull();
  });
});
