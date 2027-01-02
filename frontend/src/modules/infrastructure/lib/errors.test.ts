import { ApiError } from "./apiClient.ts";
import { describeError } from "./errors.ts";
import { PollTimeoutError } from "./poll.ts";
import { componentLabel, qualityLabel } from "./format.ts";

describe("describeError", () => {
  it("suggests how to start the backend when the network is unavailable", () => {
    const d = describeError(new ApiError(0, "network_error", "x"));
    expect(d.title).toBe("Server is unreachable");
    expect(d.hint).toMatch(/uvicorn/);
  });
  it("directs authentication errors to frontend/.env", () => {
    for (const code of ["missing_api_key", "invalid_api_key"]) {
      const d = describeError(new ApiError(401, code, "Invalid API key."));
      expect(d.hint).toMatch(/frontend\/\.env/);
    }
  });
  it("uses Retry-After for capacity errors", () => {
    expect(describeError(new ApiError(429, "too_many_active_analyses", "m", undefined, 30)).hint).toBe("Try again in 30 seconds.");
    expect(describeError(new ApiError(429, "too_many_active_analyses", "m")).hint).toMatch(/Please try again shortly/);
  });
  it("handles other error states", () => {
    expect(describeError(new ApiError(422, "invalid_domain", "Invalid target")).title).toBe("Invalid input");
    expect(describeError(new ApiError(404, "analysis_not_found", "x")).title).toBe("Analysis not found");
    expect(describeError(new ApiError(500, "internal_error", "x")).title).toBe("Server error");
    expect(describeError(new ApiError(400, "zzz", "x")).title).toBe("Request failed");
    expect(describeError(new PollTimeoutError()).title).toMatch(/longer than expected/);
    expect(describeError(new Error("boom")).message).toBe("boom");
    expect(describeError("unexpected").title).toBe("Unexpected error");
  });
  it("label helpers", () => {
    expect(componentLabel("asn_coverage")).toBe("Availability of network provider information");
    expect(qualityLabel("ips_valid")).toBe("Valid IP addresses");
    expect(qualityLabel("yeni_alan")).toBe("yeni_alan");
  });
});
