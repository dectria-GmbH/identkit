import { describe, expect, it } from "vitest";
import { resolveOptions, type AuthHandlerOptions } from "../../src/web/options.js";

const valid: AuthHandlerOptions = {
  allowedOrigins: ["https://app.example"],
  clientKey: () => "198.51.100.7",
};

const oidcWith = (field: "signedInUrl" | "secondFactorUrl" | "errorUrl", value: unknown) =>
  ({
    ...valid,
    oidc: { signedInUrl: "/", secondFactorUrl: "/second", errorUrl: "/error", [field]: value },
  }) as AuthHandlerOptions;

describe("resolveOptions", () => {
  it("accepts a minimal set of options and plain local paths", () => {
    expect(() => resolveOptions(valid)).not.toThrow();
    expect(() =>
      resolveOptions({
        ...valid,
        allowedOrigins: ["https://app.example", "http://localhost:3000", "http://127.0.0.1:8787"],
        oidc: { signedInUrl: "/", secondFactorUrl: "/sign-in/2fa", errorUrl: "/sign-in?x=1#top" },
      }),
    ).not.toThrow();
  });

  describe("refuses a cookie name", () => {
    it.each([
      ["without the __Host- prefix", { session: "identkit-session" }],
      ["with the __Secure- prefix", { flow: "__Secure-flow" }],
      ["with a lower case prefix", { pending: "__host-pending" }],
      ["with only the prefix", { oidc: "__Host-" }],
      ["with a space", { session: "__Host-a b" }],
      ["with a semicolon", { session: "__Host-a;b" }],
      ["with an equals sign", { session: "__Host-a=b" }],
      ["that is not a string", { session: 42 }],
      ["that is undefined", { session: undefined }],
    ])("%s", (_label, cookieNames) => {
      const options = { ...valid, cookieNames } as AuthHandlerOptions;
      expect(() => resolveOptions(options)).toThrow(TypeError);
    });

    it("that is used twice", () => {
      const options = { ...valid, cookieNames: { flow: "__Host-identkit-session" } };
      expect(() => resolveOptions(options)).toThrow("cookie names must differ");
    });
  });

  describe("refuses an allowed origin", () => {
    it.each([
      ["http on a public host", "http://app.example"],
      ["with a path", "https://app.example/app"],
      ["with a trailing slash", "https://app.example/"],
      ["with a query", "https://app.example?x=1"],
      ["with user information", "https://user@app.example"],
      ["with a tab", "https://app.example\t"],
      ["that is not a URL", "app.example"],
      ["that is empty", ""],
      ["that is not a string", 42],
    ])("%s", (_label, origin) => {
      const options = { ...valid, allowedOrigins: [origin] } as unknown as AuthHandlerOptions;
      expect(() => resolveOptions(options)).toThrow(TypeError);
    });

    it("when the list is empty or no list", () => {
      expect(() => resolveOptions({ ...valid, allowedOrigins: [] })).toThrow(TypeError);
      const options = { ...valid, allowedOrigins: "https://app.example" };
      expect(() => resolveOptions(options as unknown as AuthHandlerOptions)).toThrow(TypeError);
    });
  });

  describe.each(["signedInUrl", "secondFactorUrl", "errorUrl"] as const)("oidc.%s", (field) => {
    it.each([
      ["a path without a slash", "sign-in"],
      ["an absolute URL", "https://evil.example/"],
      ["a protocol-relative URL", "//evil.example"],
      ["a backslash after the slash", "/\\evil.example"],
      ["a backslash inside", "/a\\b"],
      ["a tab before the second slash", "/\t/evil.example"],
      ["a line break before the second slash", "/\n/evil.example"],
      ["a carriage return", "/\r/evil.example"],
      ["a null character", "/a\u0000b"],
      ["a delete character", "/a\u007fb"],
      ["a dot segment that leaves the path", "/a/../b"],
      ["a space", "/a b"],
      ["not a string", 42],
      ["empty", ""],
    ])("refuses %s", (_label, value) => {
      expect(() => resolveOptions(oidcWith(field, value))).toThrow(TypeError);
    });
  });

  it("names the control character when only that guard can see it", () => {
    expect(() => resolveOptions(oidcWith("errorUrl", "/a\tb"))).toThrow("control character");
  });

  it("refuses an invalid base path, body limit and retry step", () => {
    for (const basePath of ["api", "/api/", "/a b", "/a?x"]) {
      expect(() => resolveOptions({ ...valid, basePath })).toThrow(TypeError);
    }
    for (const maxBodyBytes of [0, -1, 1.5, 1_048_577, Number.NaN]) {
      expect(() => resolveOptions({ ...valid, maxBodyBytes })).toThrow(TypeError);
    }
    expect(() => resolveOptions({ ...valid, limitedRetryAfterSeconds: 0 })).toThrow(TypeError);
    const noKey = { allowedOrigins: valid.allowedOrigins } as unknown as AuthHandlerOptions;
    expect(() => resolveOptions(noKey)).toThrow("clientKey is required");
  });
});
