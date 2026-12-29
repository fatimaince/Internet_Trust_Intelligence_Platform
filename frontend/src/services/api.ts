import { ApiClient } from "../lib/apiClient.ts";

// Varsayılan: aynı kaynak ("/api/..."); geliştirmede Vite proxy'si API anahtarını sunucu tarafında ekler.
export const api = new ApiClient(import.meta.env.VITE_API_BASE_URL ?? "");
