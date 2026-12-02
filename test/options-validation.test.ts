import { describe, expect, it } from "vitest";
import {
  deviceOptionsSchema,
  InvalidEmailError,
  normalizeEmail,
  oauthOptionsSchema,
  sendLimitOptionsSchema,
} from "../src/index.js";
import { baseOAuthOptions } from "./oauth-helpers.js";

describe("e-mail address validation", () => {
  it.each([
    ["a@b.co", "a@b.co"],
    ["A.B+Tag@Sub.Example.COM", "a.b+tag@sub.example.com"],
    ["  user@example.com  ", "user@example.com"],
    ["o'brien@example.ie", "o'brien@example.ie"],
    ["a_b-c@example-host.org", "a_b-c@example-host.org"],
    ["a@xn--bcher-kva.de", "a@xn--bcher-kva.de"],
    ["a@example.com\n", "a@example.com"],
  ])("accepts %s", (input, expected) => {
    expect(normalizeEmail(input)).toBe(expected);
  });

  it.each([
    "a@b",
    "a@b.c",
    "a b@example.com",
    '"a b"@example.com',
    "a@[192.0.2.1]",
    "a@192.0.2.1",
    "a..b@example.com",
    ".a@example.com",
    "a.@example.com",
    "a@-b.com",
    "a@b..com",
    "a@@example.com",
    "@example.com",
    "a@",
    "ab",
    "user@localhost",
    `${"x".repeat(250)}@b.co`,
  ])("refuses %j", (input) => {
    expect(() => normalizeEmail(input)).toThrow(InvalidEmailError);
  });

  it("refuses an input that is not a string", () => {
    for (const input of [undefined, null, 1, {}, ["a@b.co"]]) {
      expect(() => normalizeEmail(input)).toThrow(InvalidEmailError);
    }
  });
});

describe("defaults of nested option objects", () => {
  it("fills every value of an absent nested object", () => {
    expect(deviceOptionsSchema.parse({}).refresh).toEqual({
      enabled: false,
      maxChainSeconds: 2_592_000,
    });
  });

  it("fills the missing values of a partial nested object", () => {
    expect(deviceOptionsSchema.parse({ refresh: { enabled: true } }).refresh).toEqual({
      enabled: true,
      maxChainSeconds: 2_592_000,
    });
  });

  it("still checks an absent nested object against the cross-field rules", () => {
    const result = deviceOptionsSchema.safeParse({ lifetimeSeconds: 2_592_000 + 1 });
    expect(result.success).toBe(false);
    const own = deviceOptionsSchema.safeParse({ lifetimeSeconds: 2_592_000 });
    expect(own.success).toBe(true);
  });

  it("refuses an unknown key in a nested object", () => {
    expect(deviceOptionsSchema.safeParse({ refresh: { enabled: true, other: 1 } }).success).toBe(
      false,
    );
  });

  it("fills the nested objects of the OAuth options", () => {
    const settings = oauthOptionsSchema.parse(baseOAuthOptions);
    expect(settings.registration.maxRedirectUris).toBe(5);
    expect(settings.redirectUris).toEqual({
      allowIpv6Loopback: false,
      allowPrivateUseSchemes: false,
    });
    expect(settings.clientRetention).toEqual({ unusedDays: 30, idleDays: 180 });
    expect(settings.endpoints.token).toBe("/oauth/token");
    expect(settings.prefixes.clientId).toBe("ikc_");
  });

  it("keeps null as an explicit off value and fills only an absent limit", () => {
    const settings = sendLimitOptionsSchema.parse({ perClient: null });
    expect(settings.perClient).toBeNull();
    expect(settings.invitationsPerLimitKey).toEqual({ max: 50, windowSeconds: 3600 });
    expect(settings.invitationsCap).toBeNull();
  });
});

describe("number validation", () => {
  it.each([Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, 1.5, 2 ** 53])(
    "refuses %s as a duration",
    (value) => {
      expect(deviceOptionsSchema.safeParse({ lifetimeSeconds: value }).success).toBe(false);
    },
  );

  it("accepts the bounds of a duration", () => {
    expect(deviceOptionsSchema.safeParse({ lifetimeSeconds: 3600 }).success).toBe(true);
    expect(deviceOptionsSchema.safeParse({ lifetimeSeconds: 3599 }).success).toBe(false);
  });
});
