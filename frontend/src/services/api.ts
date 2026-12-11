const BASE = import.meta.env.VITE_API_BASE_URL ?? "";

export async function getHealth(): Promise<{ status: string; supabase_configured: boolean }> {
  const res = await fetch(`${BASE}/health`);
  if (!res.ok) throw new Error(`Sağlık kontrolü başarısız: ${res.status}`);
  return res.json();
}
