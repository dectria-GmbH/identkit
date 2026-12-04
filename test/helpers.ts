import { randomBytes } from "node:crypto";
import {
  createHmacHasher,
  createIdentkit,
  createMemoryStore,
  type AgentOptions,
  type AllSessionsRevokedHook,
  type ApiTokenOptions,
  type DeviceOptions,
  type InvitationOptions,
  type SignInLinkOptions,
  type JwtOptions,
  type OAuthOptions,
  type OidcOptions,
  type RecoveryCodeOptions,
  type SecretHasher,
  type SendLimitOptions,
  type SignInPolicy,
} from "../src/index.js";
import type { CodeFormat } from "../src/otp-code.js";
import type { SecretSealer } from "../src/sealer.js";
import type { IdentkitStore } from "../src/storage/types.js";
import {
  createFakeClock,
  createFakeIdentityVerificationAdapter,
  createTestSealer,
  generateTotpCode,
  createRecordingAuditSink,
  createRecordingMailSender,
  createSoftwareAuthenticator,
  type FakeIdentityVerificationOptions,
} from "../src/testing/index.js";

/** The `clientKey` of the test calls that request a sign-in mail. */
export const CLIENT = "198.51.100.7";
export const ORIGIN = "https://portal.example";
export const RP_ID = "portal.example";

/** Example values for tests. See the README for which values are assumptions. */
export const testConfig = {
  emailOtp: {
    code: { alphabet: "digits", length: 8 } as CodeFormat,
    codeTtlSeconds: 600,
    maxAttemptsPerCode: 5,
    resendCooldownSeconds: 30,
    lockout: {
      maxFailures: 10,
      windowSeconds: 900,
      maxConsecutiveFailures: 100,
      lockSeconds: 900,
      maxLockSeconds: 86_400,
    },
    // High, so the tests of the other rules never reach it; `budgetConfig` has the README values.
    addressAttempts: { max: 1000, windowSeconds: 86_400 },
  },
  sessions: { idleTimeoutSeconds: 900, absoluteTimeoutSeconds: 43_200, pendingTimeoutSeconds: 300 },
  stepUp: { validitySeconds: 300 },
  webauthn: { rpId: RP_ID, rpName: "Example portal", origins: [ORIGIN], challengeTtlSeconds: 300 },
  identityVerification: { timeoutSeconds: 1800 },
  enrollment: { tokenTtlSeconds: 86_400 },
  totp: {
    issuer: "Example portal",
    algorithm: "SHA1" as "SHA1" | "SHA256" | "SHA512",
    digits: 6 as 6 | 8,
    driftSteps: 1,
    enrolmentTtlSeconds: 600,
    approvalTtlSeconds: 300,
    lockout: {
      maxFailures: 10,
      windowSeconds: 900,
      maxConsecutiveFailures: 100,
      lockSeconds: 900,
      maxLockSeconds: 86_400,
    },
  },
};

/**
 * The README example values of the e-mail code rules: client lockout 5 per 15 minutes, 10 in a
 * row, then escalating locks; 20 code checks per address and day.
 */
export const budgetConfig = {
  ...testConfig,
  emailOtp: {
    ...testConfig.emailOtp,
    lockout: {
      maxFailures: 5,
      windowSeconds: 900,
      maxConsecutiveFailures: 10,
      lockSeconds: 900,
      maxLockSeconds: 86_400,
    },
    addressAttempts: { max: 20, windowSeconds: 86_400 },
  },
};

/** Example values for the optional OIDC section. Assumptions, like the values above. */
export const testOidcConfig = {
  transactionTtlSeconds: 600,
  clockSkewSeconds: 60,
  jwksCacheSeconds: 3600,
  jwksRefetchIntervalSeconds: 60,
  httpTimeoutSeconds: 10,
};

/** Example values for the optional recovery code section. Assumptions, like the values above. */
export const testRecoveryCodeConfig = {
  count: 10,
  length: 24,
  enrollmentTtlSeconds: 600,
  lockout: {
    maxFailures: 10,
    windowSeconds: 900,
    maxConsecutiveFailures: 100,
    lockSeconds: 900,
    maxLockSeconds: 86_400,
  },
};

export const emailFirstPolicy: SignInPolicy = {
  signInMethods: ["email_otp", "passkey"],
  secondFactor: "none",
  secondFactorMethods: ["passkey", "totp"],
  stepUpMethods: ["passkey", "email_otp", "totp"],
  approvalEvidenceLevels: ["signature"],
  createAccountOnFirstSignIn: true,
};

export interface SetupOptions {
  policy?: SignInPolicy;
  store?: IdentkitStore;
  idv?: FakeIdentityVerificationOptions;
  counterStep?: number;
  /** Accounts the consumer marks as privileged, by e-mail address. */
  privilegedEmails?: string[];
  config?: object;
  sealer?: SecretSealer;
  onAllSessionsRevoked?: AllSessionsRevokedHook;
  oidc?: OidcOptions;
  apiTokens?: ApiTokenOptions;
  oauth?: OAuthOptions;
  jwt?: JwtOptions;
  devices?: DeviceOptions;
  agents?: AgentOptions;
  sendLimits?: SendLimitOptions;
  invitations?: InvitationOptions;
  signInLinks?: SignInLinkOptions;
  recoveryCodes?: RecoveryCodeOptions;
  /** Give the recording mail sender a `defer` that collects tasks. */
  deferMail?: boolean;
  /** Wraps the hasher, for example to record what it digests. */
  wrapHasher?: (hasher: SecretHasher) => SecretHasher;
  /** The key of the hasher; default 32 random bytes. Pass one to share digests between setups. */
  hashKey?: Uint8Array;
}

export function setup(options: SetupOptions = {}) {
  const clock = createFakeClock();
  const mail = createRecordingMailSender({ defer: options.deferMail === true });
  const audit = createRecordingAuditSink();
  const store = options.store ?? createMemoryStore();
  const policy = { current: options.policy ?? emailFirstPolicy };
  const idv = createFakeIdentityVerificationAdapter(options.idv ?? { outcome: "succeed" });
  const baseHasher = createHmacHasher(options.hashKey ?? randomBytes(32));
  const hasher = options.wrapHasher ? options.wrapHasher(baseHasher) : baseHasher;
  const testSealer = createTestSealer();
  const sealer = options.sealer ?? testSealer;
  const privileged = new Set(options.privilegedEmails ?? []);
  const ik = createIdentkit({
    config: options.config ?? testConfig,
    sealer,
    isPrivilegedAccount: (account) => privileged.has(account.email),
    store,
    hasher,
    mail,
    audit,
    clock,
    policy: () => policy.current,
    identityVerification: idv,
    ...(options.onAllSessionsRevoked ? { onAllSessionsRevoked: options.onAllSessionsRevoked } : {}),
    ...(options.oidc ? { oidc: options.oidc } : {}),
    ...(options.apiTokens ? { apiTokens: options.apiTokens } : {}),
    ...(options.oauth ? { oauth: options.oauth } : {}),
    ...(options.jwt ? { jwt: options.jwt } : {}),
    ...(options.devices ? { devices: options.devices } : {}),
    ...(options.agents ? { agents: options.agents } : {}),
    // The address mail caps are off unless a test turns them on: the tests of the other rules
    // request more mails per address than the caps allow.
    sendLimits: { perAddress: null, perAddressClient: null, ...options.sendLimits },
    ...(options.invitations ? { invitations: options.invitations } : {}),
    ...(options.signInLinks ? { signInLinks: options.signInLinks } : {}),
    ...(options.recoveryCodes ? { recoveryCodes: options.recoveryCodes } : {}),
  });
  const authenticator = createSoftwareAuthenticator({
    origin: ORIGIN,
    ...(options.counterStep !== undefined ? { counterStep: options.counterStep } : {}),
  });

  async function codeFor(email: string, clientKey = CLIENT) {
    const requested = await ik.emailSignIn.requestCode({ email, clientKey });
    if (requested.status !== "sent") throw new Error(`code not sent: ${requested.status}`);
    const code = mail.last()?.code;
    if (!code) throw new Error("no mail");
    return { flowId: requested.flowId, code };
  }

  async function signIn(email: string) {
    const { flowId, code } = await codeFor(email);
    const result = await ik.emailSignIn.verifyCode({ flowId, code });
    if (result.status !== "signed_in") throw new Error(`sign-in failed: ${result.status}`);
    return result;
  }

  async function registerPasskey(token: string) {
    const start = await ik.passkeys.startRegistration({ sessionToken: token });
    if (start.status !== "ok") throw new Error(`registration denied: ${start.reason}`);
    const response = authenticator.register(start.options);
    const finish = await ik.passkeys.finishRegistration({ sessionToken: token }, response);
    if (finish.status !== "registered") throw new Error(`registration failed: ${finish.status}`);
    return finish.credentialId;
  }

  /** The code an authenticator app shows for `secret`, `offsetSeconds` from now. */
  function totpCode(secret: string, offsetSeconds = 0) {
    const at = new Date(clock.now().getTime() + offsetSeconds * 1000);
    return generateTotpCode({ secret, at });
  }

  /** Enrols and confirms TOTP for the session's account. The confirming step is consumed. */
  async function enrolTotp(token: string) {
    const start = await ik.totp.startEnrolment(token);
    if (start.status !== "ok") throw new Error(`enrolment denied: ${start.reason}`);
    const confirmed = await ik.totp.confirmEnrolment(token, {
      factorId: start.factorId,
      code: totpCode(start.secret),
    });
    if (confirmed.status !== "enrolled") throw new Error(`enrolment failed: ${confirmed.status}`);
    return { factorId: start.factorId, secret: start.secret, start };
  }

  /** Signs in by e-mail and registers one passkey. Returns a session with a fresh step-up. */
  async function userWithPasskey(email: string) {
    const session = await signIn(email);
    const credentialId = await registerPasskey(session.token);
    return { ...session, credentialId };
  }

  return {
    ik,
    clock,
    mail,
    audit,
    store,
    policy,
    idv,
    hasher,
    sealer,
    testSealer,
    privileged,
    totpCode,
    enrolTotp,
    authenticator,
    codeFor,
    signIn,
    registerPasskey,
    userWithPasskey,
  };
}

/** A code of the same length and alphabet that differs from `code`. */
export function otherCode(code: string): string {
  const zeros = "0".repeat(code.length);
  return code === zeros ? `${zeros.slice(1)}1` : zeros;
}

/** E-mail code first, then a second factor (passkey or TOTP) if the account has one. */
export const mfaPolicy: SignInPolicy = {
  signInMethods: ["email_otp", "passkey"],
  secondFactor: "if_enrolled",
  secondFactorMethods: ["passkey", "totp"],
  stepUpMethods: ["passkey", "email_otp", "totp"],
  approvalEvidenceLevels: ["signature"],
  createAccountOnFirstSignIn: true,
};

/** Seconds per TOTP time step. */
export const STEP = 30;

/** A memory store with hooks that run a concurrent change at the exact point it would hurt. */
export function hookedTotpStore() {
  const inner = createMemoryStore();
  const hooks: {
    afterRecordStep: (() => Promise<void>) | null;
    beforeActivate: (() => Promise<void>) | null;
    /** Number of further revokeAllForAccount calls that throw. */
    failRevokeAll: number;
    /** Number of further throttle resets that throw. */
    failThrottleReset: number;
    /** Number of further TOTP deletes (single and per account) that throw. */
    failTotpDelete: number;
    /** Number of further account status writes that throw. */
    failSetStatus: number;
    /** If set, the next activation commits and then throws, as a lost reply would. */
    activateThrowsAfterCommit: boolean;
  } = {
    failSetStatus: 0,
    activateThrowsAfterCommit: false,
    afterRecordStep: null,
    beforeActivate: null,
    failRevokeAll: 0,
    failThrottleReset: 0,
    failTotpDelete: 0,
  };
  const store: IdentkitStore = {
    ...inner,
    accounts: {
      ...inner.accounts,
      setStatus: async (...args) => {
        if (hooks.failSetStatus > 0) {
          hooks.failSetStatus -= 1;
          throw new Error("store unavailable");
        }
        return inner.accounts.setStatus(...args);
      },
    },
    throttle: {
      ...inner.throttle,
      reset: async (key) => {
        if (hooks.failThrottleReset > 0) {
          hooks.failThrottleReset -= 1;
          throw new Error("store unavailable");
        }
        return inner.throttle.reset(key);
      },
    },
    sessions: {
      ...inner.sessions,
      revokeAllForAccount: async (...args) => {
        if (hooks.failRevokeAll > 0) {
          hooks.failRevokeAll -= 1;
          throw new Error("store unavailable");
        }
        return inner.sessions.revokeAllForAccount(...args);
      },
    },
    totp: {
      ...inner.totp,
      recordStep: async (...args) => {
        const result = await inner.totp.recordStep(...args);
        const hook = hooks.afterRecordStep;
        hooks.afterRecordStep = null;
        if (hook) await hook();
        return result;
      },
      delete: async (...args) => {
        if (hooks.failTotpDelete > 0) {
          hooks.failTotpDelete -= 1;
          throw new Error("store unavailable");
        }
        return inner.totp.delete(...args);
      },
      deleteAllForAccount: async (accountId) => {
        if (hooks.failTotpDelete > 0) {
          hooks.failTotpDelete -= 1;
          throw new Error("store unavailable");
        }
        return inner.totp.deleteAllForAccount(accountId);
      },
      activate: async (...args) => {
        const hook = hooks.beforeActivate;
        hooks.beforeActivate = null;
        if (hook) await hook();
        const result = await inner.totp.activate(...args);
        if (hooks.activateThrowsAfterCommit) {
          hooks.activateThrowsAfterCommit = false;
          throw new Error("connection lost");
        }
        return result;
      },
    },
  };
  return { inner, store, hooks };
}

/** A memory store that records every store method a call reaches, in order, with its arguments. */
export function tracingStore() {
  const inner = createMemoryStore();
  const calls: string[] = [];
  const log: { call: string; args: unknown[] }[] = [];
  const wrap = <T extends object>(name: string, part: T): T =>
    new Proxy(part, {
      get(target, prop, receiver) {
        const value: unknown = Reflect.get(target, prop, receiver);
        if (typeof value !== "function") return value;
        return (...args: unknown[]) => {
          calls.push(`${name}.${String(prop)}`);
          log.push({ call: `${name}.${String(prop)}`, args });
          return (value as (...a: unknown[]) => unknown).apply(target, args);
        };
      },
    });
  const store = Object.fromEntries(
    Object.entries(inner).map(([name, part]) => [name, wrap(name, part as object)]),
  ) as unknown as IdentkitStore;
  return { store, calls, log };
}
