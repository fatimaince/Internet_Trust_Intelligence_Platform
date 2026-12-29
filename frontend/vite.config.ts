/// <reference types="vitest" />
import { defineConfig, loadEnv } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig(({ mode }) => {
  // VITE_ ile BAŞLAMAYAN değişkenler yalnızca bu dosyada (Node tarafında) okunur ve tarayıcı paketine ASLA girmez.
  const env = loadEnv(mode, process.cwd(), "");
  const target = env.BACKEND_URL || "http://localhost:8000";
  if (!env.API_KEY) console.warn("[vite] UYARI: frontend/.env içinde API_KEY yok; backend istekleri 401 döner.");
  // API anahtarını tarayıcı yerine proxy ekler (geliştirme/demo). Üretimde kullanıcı girişi veya BFF gerekir (docs/api.md).
  const proxy = { "/api": { target, changeOrigin: true, headers: env.API_KEY ? { "X-API-Key": env.API_KEY } : {} } };
  return {
    plugins: [react()],
    server: { port: 5173, proxy },
    preview: { port: 4173, proxy },
    test: { environment: "jsdom", globals: true, environmentMatchGlobs: [["src/lib/**", "node"]] },
  };
});
