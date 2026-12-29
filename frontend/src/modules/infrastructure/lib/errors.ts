import { ApiError } from "./apiClient.ts";

export interface ErrorDescription { title: string; message: string; hint: string | null }

export function describeError(e: unknown): ErrorDescription {
  if ((e as { name?: string } | null)?.name === "PollTimeoutError") {
    return { title: "Analiz beklenenden uzun sürdü", message: "Sonuç hâlâ hazırlanıyor olabilir.", hint: "Sayfayı yenileyerek durumu tekrar kontrol edin." };
  }
  if (!(e instanceof ApiError)) {
    return { title: "Beklenmeyen hata", message: e instanceof Error ? e.message : "Bilinmeyen bir hata oluştu.", hint: null };
  }
  switch (e.code) {
    case "network_error":
      return { title: "Sunucuya ulaşılamıyor", message: e.message, hint: "Backend'in çalıştığından emin olun (uvicorn app.main:app --port 8000)." };
    case "missing_api_key":
    case "invalid_api_key":
      return { title: "Kimlik doğrulama hatası", message: e.message,
        hint: "frontend/.env içindeki API_KEY değerinin backend/.env ile aynı olduğundan emin olun ve Vite'ı yeniden başlatın." };
    case "authentication_not_configured":
      return { title: "Sunucuda API anahtarı tanımlı değil", message: e.message, hint: "backend/.env içine API_KEY ekleyip backend'i yeniden başlatın." };
    case "database_not_configured":
    case "database_unhealthy":
      return { title: "Veritabanı hazır değil", message: e.message, hint: "python -m scripts.verify_setup komutuyla kurulumu doğrulayın." };
    case "invalid_domain":
    case "validation_error":
      return { title: "Geçersiz giriş", message: e.message, hint: null };
    case "too_many_active_analyses":
      return { title: "Sistem şu anda yoğun", message: e.message,
        hint: e.retryAfterSeconds ? `${e.retryAfterSeconds} saniye sonra tekrar deneyin.` : "Biraz sonra tekrar deneyin." };
    case "analysis_not_found":
      return { title: "Analiz bulunamadı", message: e.message, hint: "Bağlantı hatalı veya analiz silinmiş olabilir." };
    case "analysis_not_ready":
      return { title: "Analiz henüz tamamlanmadı", message: e.message, hint: null };
    default:
      return { title: e.status >= 500 ? "Sunucu hatası" : "İstek başarısız", message: e.message, hint: null };
  }
}
