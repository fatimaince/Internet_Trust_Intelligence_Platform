import { useEffect, useState } from "react";
import { getHealth } from "./services/api";

export default function App() {
  const [status, setStatus] = useState("kontrol ediliyor...");

  useEffect(() => {
    getHealth()
      .then((h) => setStatus(`Backend: ${h.status} (Supabase yapılandırıldı: ${h.supabase_configured ? "evet" : "hayır"})`))
      .catch(() => setStatus("Backend'e ulaşılamıyor"));
  }, []);

  return (
    <main style={{ fontFamily: "system-ui", padding: 24 }}>
      <h1>Internet Trust Intelligence</h1>
      <h2>Infrastructure Analysis</h2>
      <p>{status}</p>
    </main>
  );
}
