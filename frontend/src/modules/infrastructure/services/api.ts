import { ApiClient } from "../lib/apiClient.ts";

/** The Infrastructure module's API client is kept separate from other module services. */
export const api = new ApiClient(import.meta.env.VITE_API_BASE_URL ?? "");
