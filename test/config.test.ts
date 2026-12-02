import { describe, expect, it } from "vitest";
import {
  createHmacHasher,
  identkitConfigSchema,
  parseConfig,
  signInPolicySchema,
} from "../src/index.js";
import { testConfig } from "./helpers.js";

describe("configuration", () => {
  it("accepts the example configuration", () => {
    expect(() => parseConfig(testConfig)).not.toThrow();
  });

  it("has no hidden defaults: every time and limit value is required", () => {
    const paths: [string, string][] = [
      ["emailOtp", "code"],
      ["emailOtp", "codeTtlSeconds"],
      ["emailOtp", "maxAttemptsPerCode"],
      ["emailOtp", "resendCooldownSeconds"],
      ["emailOtp", "addressLockout"],
      ["sessions", "idleTimeoutSeconds"],
      ["sessions", "absoluteTimeoutSeconds"],
      ["sessions", "pendingTimeoutSeconds"],
      ["stepUp", "validitySeconds"],
      ["webauthn", "challengeTtlSeconds"],
      ["identityVerification", "timeoutSeconds"],
      ["enrollment", "tokenTtlSeconds"],
      ["totp", "issuer"],
      ["totp", "algorithm"],
      ["totp", "digits"],
      ["totp", "driftSteps"],
      ["totp", "enrolmentTtlSeconds"],
      ["totp", "approvalTtlSeconds"],
      ["totp", "lockout"],
    ];
    for (const [section, key] of paths) {
      const copy = structuredClone(testConfig) as Record<string, Record<string, unknown>>;
      delete copy[section]?.[key];
      expect(() => parseConfig(copy), `${section}.${key}`).toThrow();
    }
  });

  it("requires the consecutive-failure limit: at most 100, at least the window limit", () => {
    for (const section of ["addressLockout", "lockout"] as const) {
      const missing = structuredClone(testConfig);
      const rules = section === "lockout" ? missing.totp.lockout : missing.emailOtp.addressLockout;
      delete (rules as Partial<typeof rules>).maxConsecutiveFailures;
      expect(() => parseConfig(missing), `${section} missing`).toThrow();
      for (const value of [101, 9, 0]) {
        const config = structuredClone(testConfig);
        const target = section === "lockout" ? config.totp.lockout : config.emailOtp.addressLockout;
        target.maxConsecutiveFailures = value;
        expect(() => parseConfig(config), `${section}=${value}`).toThrow();
      }
    }
  });

  it("refuses a code lifetime above 10 minutes", () => {
    const config = structuredClone(testConfig);
    config.emailOtp.codeTtlSeconds = 601;
    expect(() => parseConfig(config)).toThrow();
  });

  it("refuses an absolute timeout below the idle timeout", () => {
    const config = structuredClone(testConfig);
    config.sessions.absoluteTimeoutSeconds = 60;
    expect(() => parseConfig(config)).toThrow();
  });

  it("refuses origins with a path, plain http outside localhost, and unknown keys", () => {
    for (const origins of [
      ["https://portal.example/app"],
      ["http://portal.example"],
      ["https://portal.example/"],
    ]) {
      const config = structuredClone(testConfig);
      config.webauthn.origins = origins;
      expect(() => parseConfig(config), origins[0]).toThrow();
    }
    expect(() => parseConfig({ ...testConfig, extra: 1 })).toThrow();
  });

  it.each([
    " https://portal.example",
    "https://portal.example ",
    "\thttps://portal.example",
    "https://portal.example\n",
    "not a url",
    "",
  ])("refuses the origin %j with the origin message", (origin) => {
    const result = identkitConfigSchema.safeParse({
      ...testConfig,
      webauthn: { ...testConfig.webauthn, origins: [origin] },
    });
    expect(result.success).toBe(false);
    expect(result.error?.issues.map((issue) => issue.message)).toContain(
      "origin must be an https origin (http only for localhost) without path",
    );
  });

  it("bounds the TOTP settings: drift window, digits, algorithm, issuer", () => {
    const variants: [string, unknown][] = [
      ["driftSteps", 2],
      ["driftSteps", -1],
      ["digits", 7],
      ["algorithm", "MD5"],
      ["issuer", "a:b"],
      ["issuer", ""],
      ["enrolmentTtlSeconds", 901],
      ["approvalTtlSeconds", 601],
    ];
    for (const [key, value] of variants) {
      const config = structuredClone(testConfig) as unknown as { totp: Record<string, unknown> };
      config.totp[key] = value;
      expect(() => parseConfig(config), `${key}=${String(value)}`).toThrow();
    }
    const lockout = structuredClone(testConfig);
    lockout.totp.lockout.maxFailures = 101;
    expect(() => parseConfig(lockout)).toThrow();
  });

  it("the policy requires second-factor methods and the approval proof level", () => {
    const base = {
      signInMethods: ["email_otp"],
      secondFactor: "if_enrolled",
      secondFactorMethods: ["totp"],
      stepUpMethods: ["totp"],
      approvalEvidenceLevels: ["signature"],
      createAccountOnFirstSignIn: true,
    };
    expect(() => signInPolicySchema.parse(base)).not.toThrow();
    for (const key of ["secondFactorMethods", "approvalEvidenceLevels"]) {
      const copy: Record<string, unknown> = { ...base };
      delete copy[key];
      expect(() => signInPolicySchema.parse(copy), key).toThrow();
    }
    expect(() => signInPolicySchema.parse({ ...base, secondFactorMethods: [] })).toThrow();
    expect(() =>
      signInPolicySchema.parse({ ...base, secondFactor: "passkey_if_enrolled" }),
    ).toThrow();
    expect(() => signInPolicySchema.parse({ ...base, approvalEvidenceLevels: ["none"] })).toThrow();
    expect(() => signInPolicySchema.parse({ ...base, approvalEvidenceLevels: [] })).toThrow();
  });

  it("refuses a hash key shorter than 32 bytes", () => {
    expect(() => createHmacHasher(new Uint8Array(31))).toThrow(RangeError);
  });

  it("refuses an empty method list in the policy", () => {
    expect(() =>
      signInPolicySchema.parse({
        signInMethods: [],
        secondFactor: "none",
        stepUpMethods: ["passkey"],
        secondFactorMethods: ["passkey"],
        approvalEvidenceLevels: ["signature"],
        createAccountOnFirstSignIn: true,
      }),
    ).toThrow();
  });
});
