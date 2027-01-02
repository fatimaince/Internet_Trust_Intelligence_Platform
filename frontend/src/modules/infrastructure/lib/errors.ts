import { ApiError } from "./apiClient.ts";

export interface ErrorDescription { title: string; message: string; hint: string | null }

export function describeError(e: unknown): ErrorDescription {
  if ((e as { name?: string } | null)?.name === "PollTimeoutError") {
    return { title: "Analysis is taking longer than expected", message: "The result may still be processing.", hint: "Refresh the page to check the status again." };
  }
  if (!(e instanceof ApiError)) {
    return { title: "Unexpected error", message: e instanceof Error ? e.message : "An unknown error occurred.", hint: null };
  }
  switch (e.code) {
    case "network_error":
      return { title: "Server is unreachable", message: e.message, hint: "Make sure the backend is running (uvicorn app.main:app --port 8000)." };
    case "missing_api_key":
    case "invalid_api_key":
      return { title: "Authentication error", message: e.message,
        hint: "frontend/.env in API_KEY matches the value in backend/.env, then restart Vite." };
    case "authentication_not_configured":
      return { title: "API key is not configured on the server", message: e.message, hint: "Add API_KEY to backend/.env and restart the backend." };
    case "database_not_configured":
    case "database_unhealthy":
      return { title: "Database is not ready", message: e.message, hint: "python -m scripts.verify_setup to verify the setup." };
    case "invalid_domain":
    case "validation_error":
      return { title: "Invalid input", message: e.message, hint: null };
    case "too_many_active_analyses":
      return { title: "System is currently busy", message: e.message,
        hint: e.retryAfterSeconds ? `${e.retryAfterSeconds} saniye sonra tekrar deneyin.` : "Biraz sonra tekrar deneyin." };
    case "analysis_not_found":
      return { title: "Analysis not found", message: e.message, hint: "The link may be incorrect, or the analysis may have been deleted." };
    case "analysis_not_ready":
      return { title: "Analysis is not complete yet", message: e.message, hint: null };
    default:
      return { title: e.status >= 500 ? "Server error" : "Request failed", message: e.message, hint: null };
  }
}
