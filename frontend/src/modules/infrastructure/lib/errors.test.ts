import { ApiError } from "./apiClient.ts";
import { describeError } from "./errors.ts";
import { PollTimeoutError } from "./poll.ts";
import { componentLabel, qualityLabel } from "./format.ts";

describe("describeError", () => {
  it("ağ hatası backend'i başlatmayı önerir", () => {
    const d = describeError(new ApiError(0, "network_error", "x"));
    expect(d.title).toBe("Sunucuya ulaşılamıyor");
    expect(d.hint).toMatch(/uvicorn/);
  });
  it("kimlik hataları frontend/.env'e yönlendirir", () => {
    for (const code of ["missing_api_key", "invalid_api_key"]) {
      const d = describeError(new ApiError(401, code, "Geçersiz API anahtarı."));
      expect(d.hint).toMatch(/frontend\/\.env/);
    }
  });
  it("yoğunluk hatası Retry-After'ı kullanır", () => {
    expect(describeError(new ApiError(429, "too_many_active_analyses", "m", undefined, 30)).hint).toBe("30 saniye sonra tekrar deneyin.");
    expect(describeError(new ApiError(429, "too_many_active_analyses", "m")).hint).toMatch(/Biraz sonra/);
  });
  it("diğer durumlar", () => {
    expect(describeError(new ApiError(422, "invalid_domain", "Geçersiz")).title).toBe("Geçersiz giriş");
    expect(describeError(new ApiError(404, "analysis_not_found", "x")).title).toBe("Analiz bulunamadı");
    expect(describeError(new ApiError(500, "internal_error", "x")).title).toBe("Sunucu hatası");
    expect(describeError(new ApiError(400, "zzz", "x")).title).toBe("İstek başarısız");
    expect(describeError(new PollTimeoutError()).title).toMatch(/uzun sürdü/);
    expect(describeError(new Error("boom")).message).toBe("boom");
    expect(describeError("garip").title).toBe("Beklenmeyen hata");
  });
  it("etiket yardımcıları", () => {
    expect(componentLabel("asn_coverage")).toBe("Ağ sağlayıcısı bilgilerinin bulunması");
    expect(qualityLabel("ips_valid")).toBe("Geçerli IP");
    expect(qualityLabel("yeni_alan")).toBe("yeni_alan");
  });
});
