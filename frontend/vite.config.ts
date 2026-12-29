/// <reference types="vitest" />
import { defineConfig, loadEnv } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig(({ mode }) => {
  // API anahtarı yalnızca Vite sunucusunda tutulur; tarayıcı paketine aktarılmaz.
  const env = loadEnv(mode, ".", "");
  const apiKey = env.API_KEY || env.ITI_API_KEY;
  const target = env.BACKEND_URL || "http://localhost:8000";
  const authProxy = {
    target,
    changeOrigin: true,
    configure: (proxy: any) => {
      proxy.on("proxyReq", (proxyReq: any) => {
        if (apiKey) proxyReq.setHeader("X-API-Key", apiKey);
      });
    },
  };

  return {
    plugins: [react()],
    server: {
      port: 5173,
      proxy: {
        "/api": authProxy,
        "/health/db": authProxy,
        "/health": { target, changeOrigin: true },
      },
    },
    preview: { port: 4173, proxy: { "/api": authProxy, "/health/db": authProxy, "/health": { target, changeOrigin: true } } },
    test: {
      environment: "jsdom",
      globals: true,
      environmentMatchGlobs: [["src/modules/infrastructure/lib/**", "node"]],
    },
  };
});
