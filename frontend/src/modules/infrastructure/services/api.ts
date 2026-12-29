import { ApiClient } from "../lib/apiClient.ts";

/** Infrastructure modülünün kendi API istemcisi. Diğer modüllerin servisiyle karışmaz. */
export const api = new ApiClient(import.meta.env.VITE_API_BASE_URL ?? "");
