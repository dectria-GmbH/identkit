import { renderHook } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { useLinkToken } from "@/lib/identkit/use-link-token";

describe("useLinkToken", () => {
  afterEach(() => {
    window.history.replaceState(null, "", "/");
  });

  it("returns the token and removes only it from the address bar", () => {
    window.history.replaceState({ page: 1 }, "", "/de/link?token=x&a=1#top");
    const { result } = renderHook(() => useLinkToken());
    expect(result.current).toBe("x");
    expect(window.location.pathname).toBe("/de/link");
    expect(window.location.search).toBe("?a=1");
    expect(window.location.hash).toBe("#top");
    expect(window.history.state).toEqual({ page: 1 });
  });

  it("returns null and leaves the address as it is without a token", () => {
    window.history.replaceState({ page: 2 }, "", "/de/link?a=1");
    const { result } = renderHook(() => useLinkToken());
    expect(result.current).toBeNull();
    expect(window.location.search).toBe("?a=1");
    expect(window.history.state).toEqual({ page: 2 });
  });

  it("reads a token under another parameter name", () => {
    window.history.replaceState(null, "", "/link?t=y&token=other");
    const { result } = renderHook(() => useLinkToken("t"));
    expect(result.current).toBe("y");
    expect(window.location.search).toBe("?token=other");
  });
});
