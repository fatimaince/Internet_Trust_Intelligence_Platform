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
      return { title: "Server is unreachable", message: "The frontend could not reach the backend API.", hint: "Make sure the backend is running (uvicorn app.main:app --port 8000)." };
    case "missing_api_key":
    case "invalid_api_key":
      return { title: "Authentication error", message: "The API key was not accepted. Check the frontend and backend environment settings.",
        hint: "Set API_KEY in frontend/.env to match the value in backend/.env, then restart Vite." };
    case "authentication_not_configured":
      return { title: "API key is not configured on the server", message: "The backend does not have an API key configured.", hint: "Add API_KEY to backend/.env and restart the backend." };
    case "database_not_configured":
    case "database_unhealthy":
      return { title: "Database is not ready", message: "The database is not configured or is currently unavailable.", hint: "Run python -m scripts.verify_setup to verify the setup." };
    case "invalid_domain":
    case "validation_error":
      return { title: "Invalid input", message: "The target could not be validated. Enter a supported public domain or web address.", hint: null };
    case "too_many_active_analyses":
      return { title: "System is currently busy", message: "The analysis service has reached its current capacity.",
        hint: e.retryAfterSeconds ? `Try again in ${e.retryAfterSeconds} seconds.` : "Please try again shortly." };
    case "analysis_not_found":
      return { title: "Analysis not found", message: "The requested analysis could not be found.", hint: "The link may be incorrect, or the analysis may have been deleted." };
    case "analysis_not_ready":
      return { title: "Analysis is not complete yet", message: "The requested analysis is still running.", hint: null };
    default:
      return { title: e.status >= 500 ? "Server error" : "Request failed", message: e.status >= 500 ? "The server could not complete the request." : "The request could not be completed.", hint: null };
  }
}
