/// <reference types="vitest" />
import { defineConfig, loadEnv } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig(({ mode }) => {
  // ITI_API_KEY yalnızca Vite geliştirme sunucusunda okunur; tarayıcı bundle'ına eklenmez.
  const env = loadEnv(mode, ".", "");
  const apiKey = env.ITI_API_KEY;

  return {
    plugins: [react()],
    server: {
      port: 5173,
      proxy: {
        "/api": { target: "http://localhost:8000", changeOrigin: true, configure: (proxy) => { proxy.on("proxyReq", (proxyReq) => { if (apiKey) proxyReq.setHeader("X-API-Key", apiKey); }); } },
        "/health/db": { target: "http://localhost:8000", changeOrigin: true, configure: (proxy) => { proxy.on("proxyReq", (proxyReq) => { if (apiKey) proxyReq.setHeader("X-API-Key", apiKey); }); } },
        "/health": { target: "http://localhost:8000", changeOrigin: true },
      },
    },
    test: { environment: "jsdom", globals: true },
  };
});
