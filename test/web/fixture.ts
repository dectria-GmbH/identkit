import { randomBytes } from "node:crypto";
import {
  createHmacHasher,
  createIdentkit,
  createMemoryStore,
  googleProvider,
  type Identkit,
  type PasskeyCreationOptions,
  type SendLimitOptions,
  type SignInPolicy,
} from "../../src/index.js";
import {
  createFakeClock,
  createFakeOidcProvider,
  createRecordingAuditSink,
  createRecordingMailSender,
  createSoftwareAuthenticator,
  createTestSealer,
  generateTotpCode,
} from "../../src/testing/index.js";
import { createAuthHandler, type AuthHandlerOptions } from "../../src/web/index.js";

export const ORIGIN = "https://portal.example";
export const BASE = `${ORIGIN}/api/auth`;
export const CLIENT_IP = "198.51.100.7";
const GOOGLE = { clientId: "google-client-id", clientSecret: "google-client-secret" };

/** Example values, as in identkit's own tests. */
const config = {
  emailOtp: {
    code: { alphabet: "digits" as const, length: 8 },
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
    addressAttempts: { max: 1000, windowSeconds: 86_400 },
  },
  sessions: { idleTimeoutSeconds: 900, absoluteTimeoutSeconds: 43_200, pendingTimeoutSeconds: 300 },
  stepUp: { validitySeconds: 300 },
  webauthn: {
    rpId: "portal.example",
    rpName: "Example portal",
    origins: [ORIGIN],
    challengeTtlSeconds: 300,
  },
  identityVerification: { timeoutSeconds: 1800 },
  enrollment: { tokenTtlSeconds: 86_400 },
  totp: {
    issuer: "Example portal",
    algorithm: "SHA1" as const,
    digits: 6 as const,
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
  oidc: {
    transactionTtlSeconds: 600,
    clockSkewSeconds: 60,
    jwksCacheSeconds: 3600,
    jwksRefetchIntervalSeconds: 60,
    httpTimeoutSeconds: 10,
  },
};

export const basePolicy: SignInPolicy = {
  signInMethods: ["email_otp", "passkey", "oidc"],
  secondFactor: "if_enrolled",
  secondFactorMethods: ["passkey", "totp"],
  stepUpMethods: ["passkey", "email_otp", "totp"],
  approvalEvidenceLevels: ["signature"],
  createAccountOnFirstSignIn: true,
};

/** A response as the test sees it: status, headers, parsed body and the raw text. */
export interface Seen {
  status: number;
  headers: Headers;
  setCookies: string[];
  text: string;
  body: unknown;
}

/**
 * A browser with a cookie jar for one origin. It sends the jar's cookies, stores `Set-Cookie`
 * and logs every response, so a test can scan all of them.
 */
export class Browser {
  readonly jar = new Map<string, string>();

  constructor(
    private readonly handler: (request: Request) => Promise<Response>,
    private readonly log: Seen[],
    private readonly errors: unknown[] = [],
  ) {}

  async send(
    method: string,
    path: string,
    init: { body?: unknown; origin?: string | null; headers?: Record<string, string> } = {},
  ): Promise<Seen> {
    const headers = new Headers(init.headers);
    const origin = init.origin === undefined ? ORIGIN : init.origin;
    if (origin !== null) headers.set("origin", origin);
    if (this.jar.size > 0) {
      headers.set("cookie", [...this.jar].map(([name, value]) => `${name}=${value}`).join("; "));
    }
    let body: string | undefined;
    if (init.body !== undefined) {
      body = typeof init.body === "string" ? init.body : JSON.stringify(init.body);
      if (!headers.has("content-type")) headers.set("content-type", "application/json");
    }
    const url = path.startsWith("http") ? path : `${BASE}${path}`;
    const request = new Request(url, { method, headers, ...(body === undefined ? {} : { body }) });
    const response = await this.handler(request);
    // An error that reaches `onError` fails the test, unless the test collects errors itself.
    if (this.errors.length > 0) throw this.errors[0];
    const text = await response.text();
    const setCookies = response.headers.getSetCookie();
    for (const cookie of setCookies) {
      const [pair = ""] = cookie.split(";");
      const name = pair.slice(0, pair.indexOf("="));
      const value = pair.slice(pair.indexOf("=") + 1);
      if (/Max-Age=0(;|$)/.test(cookie)) this.jar.delete(name);
      else this.jar.set(name, value);
    }
    const seen: Seen = {
      status: response.status,
      headers: response.headers,
      setCookies,
      text,
      body: text === "" ? null : JSON.parse(text),
    };
    this.log.push(seen);
    return seen;
  }

  post(path: string, body?: unknown, init: { origin?: string | null } = {}) {
    return this.send("POST", path, { ...init, ...(body === undefined ? {} : { body }) });
  }

  get(path: string) {
    return this.send("GET", path);
  }
}

export interface FixtureOptions {
  policy?: SignInPolicy;
  handler?: Partial<AuthHandlerOptions>;
  signInLinks?: boolean;
  sendLimits?: SendLimitOptions;
  /** False: the host does not turn on the OIDC routes. Default true. */
  oidcRoutes?: boolean;
  /** Wraps identkit before the handler gets it, for example to record calls. */
  wrap?: (identkit: Identkit) => Identkit;
}

export async function fixture(options: FixtureOptions = {}) {
  const clock = createFakeClock();
  const mail = createRecordingMailSender();
  const audit = createRecordingAuditSink();
  const policy = { current: options.policy ?? basePolicy };
  const google = await createFakeOidcProvider({ kind: "google", ...GOOGLE, clock });
  const identkit = createIdentkit({
    config,
    policy: () => policy.current,
    isPrivilegedAccount: () => false,
    store: createMemoryStore(),
    hasher: createHmacHasher(randomBytes(32)),
    sealer: createTestSealer(),
    mail,
    audit,
    clock,
    sendLimits: options.sendLimits ?? { perAddress: null, perAddressClient: null },
    ...(options.signInLinks === false ? {} : { signInLinks: { ttlSeconds: 600 } }),
    oidc: {
      providers: [googleProvider({ ...GOOGLE, redirectUri: `${BASE}/oidc/callback` })],
      fetch: google.fetch,
    },
  });
  const errors: unknown[] = [];
  const handler = createAuthHandler(options.wrap ? options.wrap(identkit) : identkit, {
    allowedOrigins: [ORIGIN],
    clientKey: () => CLIENT_IP,
    rateLimit: () => null,
    clock,
    ...(options.oidcRoutes === false
      ? {}
      : {
          oidc: {
            signedInUrl: "/",
            secondFactorUrl: "/sign-in/second-factor",
            errorUrl: "/sign-in",
          },
        }),
    onError: (error) => {
      errors.push(error);
    },
    ...options.handler,
  });
  const authenticator = createSoftwareAuthenticator({ origin: ORIGIN });
  /** Every response of every browser of this fixture, oldest first. */
  const seen: Seen[] = [];
  const browser = () => new Browser(handler, seen, errors);

  /** The last code mailed to `email`. */
  function codeFor(email: string): string {
    const message = mail.sent.findLast((sent) => sent.to === email);
    if (!message) throw new Error(`no code mailed to ${email}`);
    return message.code;
  }

  /** A browser signed in by e-mail code. */
  async function signedIn(email: string): Promise<Browser> {
    const b = browser();
    await b.post("/email/request", { email });
    const verified = await b.post("/email/verify", { code: codeFor(email) });
    if (verified.status !== 200) throw new Error(`sign-in failed: ${verified.text}`);
    return b;
  }

  /** Registers a passkey through the handler for a signed-in browser. */
  async function registerPasskey(b: Browser): Promise<void> {
    const start = await b.post("/passkey/register/options", {});
    const { options: creation } = start.body as { options: PasskeyCreationOptions };
    const done = await b.post("/passkey/register/verify", {
      response: authenticator.register(creation),
    });
    if (done.status !== 200) throw new Error(`registration failed: ${done.text}`);
  }

  const totpCode = (secret: string) => generateTotpCode({ secret, at: clock.now() });

  return {
    identkit,
    handler,
    clock,
    mail,
    audit,
    policy,
    google,
    authenticator,
    browser,
    seen,
    errors,
    codeFor,
    signedIn,
    registerPasskey,
    totpCode,
  };
}

export type Fixture = Awaited<ReturnType<typeof fixture>>;
