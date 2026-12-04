import "server-only";
import { randomBytes } from "node:crypto";
import { createAuthHandler } from "@identkit/web";
import {
  createAesGcmSealer,
  createHmacHasher,
  createIdentkit,
  createMemoryStore,
  type AuditSink,
  type MailSender,
} from "identkit";
import { routing } from "@/i18n/routing";

// The whole server side of the example: identkit with an in-memory store, mounted as one
// route handler. Everything lives in this process and is gone after a restart. A real app
// takes a database store, a mail provider, its own rate limit and keys from a secret store.

/** The origin of the app. `http` works for `localhost` only. */
const ORIGIN = process.env["EXAMPLE_ORIGIN"] ?? "http://localhost:3000";

/** A mail that the example "sent": it goes to the server log and stays here for the tests. */
export interface OutboxMail {
  to: string;
  code?: string;
  link?: string;
}

function createLogMail(outbox: OutboxMail[]): MailSender {
  return {
    async sendCode({ to, code }) {
      outbox.push({ to, code });
      console.info(`[identkit example] code for ${to}: ${code}`);
    },
    async sendSignInLink({ to, token }) {
      // The final path of the page: a locale redirect would carry the token a second time.
      const path = `/${routing.defaultLocale}/link`;
      const link = `${ORIGIN}${path}?token=${encodeURIComponent(token)}`;
      outbox.push({ to, link });
      console.info(`[identkit example] sign-in link for ${to}: ${link}`);
    },
  };
}

/** A real app writes the audit trail to durable storage. */
const logAudit: AuditSink = {
  emit(event) {
    console.info(`[identkit example] audit ${event.type}`);
  },
};

const minutes = (n: number) => n * 60;
const lockout = {
  maxFailures: 10,
  windowSeconds: minutes(15),
  maxConsecutiveFailures: 100,
  lockSeconds: minutes(15),
  maxLockSeconds: minutes(60 * 24),
};

function createExample() {
  const outbox: OutboxMail[] = [];
  const identkit = createIdentkit({
    config: {
      emailOtp: {
        code: { alphabet: "digits", length: 8 },
        codeTtlSeconds: minutes(10),
        maxAttemptsPerCode: 5,
        resendCooldownSeconds: 30,
        lockout,
        addressAttempts: { max: 1000, windowSeconds: minutes(60 * 24) },
      },
      sessions: {
        idleTimeoutSeconds: minutes(15),
        absoluteTimeoutSeconds: minutes(60 * 12),
        pendingTimeoutSeconds: minutes(5),
      },
      stepUp: { validitySeconds: minutes(5) },
      webauthn: {
        rpId: new URL(ORIGIN).hostname,
        rpName: "identkit example",
        origins: [ORIGIN],
        challengeTtlSeconds: minutes(5),
      },
      identityVerification: { timeoutSeconds: minutes(30) },
      enrollment: { tokenTtlSeconds: minutes(60 * 24) },
      totp: {
        issuer: "identkit example",
        algorithm: "SHA1",
        digits: 6,
        driftSteps: 1,
        enrolmentTtlSeconds: minutes(10),
        approvalTtlSeconds: minutes(5),
        lockout,
      },
      oidc: {
        transactionTtlSeconds: minutes(10),
        clockSkewSeconds: 60,
        jwksCacheSeconds: minutes(60),
        jwksRefetchIntervalSeconds: 60,
        httpTimeoutSeconds: 10,
      },
    },
    policy: {
      signInMethods: ["email_otp", "passkey"],
      secondFactor: "if_enrolled",
      secondFactorMethods: ["passkey", "totp"],
      stepUpMethods: ["passkey", "email_otp", "totp"],
      approvalEvidenceLevels: ["signature"],
      createAccountOnFirstSignIn: true,
    },
    isPrivilegedAccount: () => false,
    store: createMemoryStore(),
    hasher: createHmacHasher(randomBytes(32)),
    sealer: createAesGcmSealer({ keys: { example: randomBytes(32) }, activeKeyId: "example" }),
    mail: createLogMail(outbox),
    audit: logAudit,
    signInLinks: { ttlSeconds: minutes(10) },
  });
  const handler = createAuthHandler(identkit, {
    allowedOrigins: [ORIGIN],
    // One machine, one client. Behind a proxy, take the address from its trusted header.
    clientKey: () => "example-client",
    // The example has no limiter of its own; identkit's send limits and lockouts still apply.
    rateLimit: () => null,
    onError: (error, { method, path }) => {
      console.error(`[identkit example] ${method} ${path}`, error);
    },
  });
  return { handler, outbox };
}

// One instance per server process, also when Next.js loads this module again in development.
const global = globalThis as typeof globalThis & {
  identkitExample?: ReturnType<typeof createExample>;
};
export const example = (global.identkitExample ??= createExample());
