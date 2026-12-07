import { describe, expect, it } from "vitest";
import { isRetryableLinkError } from "../../src/react/index.js";

describe("isRetryableLinkError", () => {
  it.each(["rate_limited", "network_error", "internal_error", "unexpected_response"] as const)(
    "lets %s pass on a second try",
    (code) => {
      expect(isRetryableLinkError(code)).toBe(true);
    },
  );

  it.each(["invalid_link", "invalid_request", "not_found", "invalid_origin"] as const)(
    "treats %s as final",
    (code) => {
      expect(isRetryableLinkError(code)).toBe(false);
    },
  );

  it("takes only error codes of the hooks", () => {
    // @ts-expect-error A misspelt code does not typecheck.
    expect(isRetryableLinkError("network_eror")).toBe(false);
  });
});
