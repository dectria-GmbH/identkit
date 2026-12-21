import { describe, expect, it } from "vitest";
import {
  createHmacHasher,
  identkitConfigSchema,
  MAX_TOTP_LOCK_SECONDS,
  parseConfig,
  signInPolicySchema,
} from "../src/index.js";
import { budgetConfig, setup, testConfig, testRecoveryCodeConfig } from "./helpers.js";

const DAY = 86_400;

/** The example configuration with recovery codes and these `maxLockSeconds` per lockout. */
function withMaxLock(lock: { emailOtp?: number; totp?: number; recoveryCodes?: number }) {
  const config = structuredClone({ ...testConfig, recoveryCodes: testRecoveryCodeConfig });
  if (lock.emailOtp !== undefined) config.emailOtp.lockout.maxLockSeconds = lock.emailOtp;
  if (lock.totp !== undefined) config.totp.lockout.maxLockSeconds = lock.totp;
  if (lock.recoveryCodes !== undefined) {
    config.recoveryCodes.lockout.maxLockSeconds = lock.recoveryCodes;
  }
  return config;
}

/** The paths of the config issues with this address attempt budget, or null if it parses. */
function budgetIssuePaths(addressAttempts: object): string | null {
  const config = structuredClone(testConfig);
  const parsed = identkitConfigSchema.safeParse({
    ...config,
    emailOtp: { ...config.emailOtp, addressAttempts },
  });
  return parsed.success ? null : parsed.error.issues.map((i) => i.path.join(".")).join(",");
}

/** The README budget config with `lockout` members replaced and a daily budget of `max`. */
const parseWithLockout = (lockout: object, max: number) =>
  identkitConfigSchema.safeParse({
    ...budgetConfig,
    emailOtp: {
      ...budgetConfig.emailOtp,
      lockout: { ...budgetConfig.emailOtp.lockout, ...lockout },
      addressAttempts: { max, windowSeconds: 86_400 },
    },
  });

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
      ["emailOtp", "lockout"],
      ["emailOtp", "addressAttempts"],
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
    for (const section of ["emailOtp", "totp"] as const) {
      const missing = structuredClone(testConfig);
      const rules = missing[section].lockout;
      delete (rules as Partial<typeof rules>).maxConsecutiveFailures;
      expect(() => parseConfig(missing), `${section} missing`).toThrow();
      for (const value of [101, 9, 0]) {
        const config = structuredClone(testConfig);
        const target = config[section].lockout;
        target.maxConsecutiveFailures = value;
        expect(() => parseConfig(config), `${section}=${value}`).toThrow();
      }
    }
  });

  it("error: refuses an address attempt budget outside its bounds and names the key", () => {
    for (const [value, path] of [
      [{ max: 0, windowSeconds: 86_400 }, "emailOtp.addressAttempts.max"],
      [{ max: 1001, windowSeconds: 86_400 }, "emailOtp.addressAttempts.max"],
      [{ max: 20.5, windowSeconds: 86_400 }, "emailOtp.addressAttempts.max"],
      [{ max: 200, windowSeconds: 3599 }, "emailOtp.addressAttempts.windowSeconds"],
      [{ max: 200, windowSeconds: 86_401 }, "emailOtp.addressAttempts.windowSeconds"],
      [{ max: 200, windowSeconds: 86_400, extra: 1 }, "emailOtp.addressAttempts"],
    ] as const) {
      expect(budgetIssuePaths(value), JSON.stringify(value)).toBe(path);
    }
    expect(budgetIssuePaths({ max: 1000, windowSeconds: 3600 })).toBeNull();
  });

  it("error: refuses a budget that one client can reach in its window and names both keys", () => {
    // The README values: 10 consecutive, then the ends of locks of 900, 1800, ... 28,800 s: 16.
    expect(parseWithLockout({}, 20).success).toBe(true);
    expect(parseWithLockout({}, 17).success).toBe(true);
    // Locks up to an hour: 10, then 3 lock ends, then one per hour: 35 in a day.
    for (const [lockout, max] of [
      [{}, 16],
      [{ maxLockSeconds: 3600 }, 20],
      [{ maxLockSeconds: 3600 }, 35],
      [{ lockSeconds: 60, maxLockSeconds: 60 }, 1000],
    ] as const) {
      const parsed = parseWithLockout(lockout, max);
      const label = `${JSON.stringify(lockout)} max ${max}`;
      expect(parsed.success, label).toBe(false);
      expect(parsed.error?.issues, label).toHaveLength(1);
      expect(parsed.error?.issues[0]?.path).toEqual(["emailOtp", "addressAttempts", "max"]);
      expect(parsed.error?.issues[0]?.message).toContain("emailOtp.lockout");
      expect(parsed.error?.issues[0]?.message).toContain("emailOtp.addressAttempts.max");
    }
    expect(parseWithLockout({ maxLockSeconds: 3600 }, 36).success).toBe(true);
  });

  it("error: refuses a TOTP lock above one day, also at createIdentkit", () => {
    expect(MAX_TOTP_LOCK_SECONDS).toBe(DAY);
    expect(() => parseConfig(withMaxLock({ totp: DAY }))).not.toThrow();
    const parsed = identkitConfigSchema.safeParse(withMaxLock({ totp: DAY + 1 }));
    expect(parsed.error?.issues.map((issue) => issue.path.join("."))).toEqual([
      "totp.lockout.maxLockSeconds",
    ]);
    expect(() => setup({ config: withMaxLock({ totp: DAY + 1 }) })).toThrow(
      /totp.*lockout.*maxLockSeconds/s,
    );
  });

  it("keeps up to 30 days for the e-mail code and recovery code locks", () => {
    expect(() =>
      parseConfig(withMaxLock({ emailOtp: 30 * DAY, recoveryCodes: 30 * DAY })),
    ).not.toThrow();
    expect(() => parseConfig(withMaxLock({ emailOtp: 30 * DAY + 1 }))).toThrow();
    expect(() => parseConfig(withMaxLock({ recoveryCodes: 30 * DAY + 1 }))).toThrow();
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
