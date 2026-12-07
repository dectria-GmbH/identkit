import { randomBytes } from "node:crypto";
import {
  createAuthHandler,
  DEFAULT_COOKIE_NAMES,
  type AuthHandlerOptions,
} from "../../src/web/index.js";
import {
  createHmacHasher,
  createIdentkit,
  createMemoryStore,
  googleProvider,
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
  type RecordingMailSender,
  type SoftwareAuthenticator,
} from "../../src/testing/index.js";
import { createElement, type ReactNode } from "react";
import { AuthClientProvider, createAuthClient, type AuthClient } from "../../src/react/index.js";

/** The origin of the page in the tests. vitest.config.ts sets the same URL for jsdom. */
export const ORIGIN = "https://portal.example";
const BASE = `${ORIGIN}/api/auth`;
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

/** One request as the fake browser saw it. */
export interface SentRequest {
  url: string;
  init: RequestInit;
}

/**
 * The browser's network layer for one page on `ORIGIN`, in process: it resolves the URL
 * against the page, adds `Origin` and `Sec-Fetch-Site` as a browser does, sends and stores
 * cookies by the `credentials` mode, and calls the real handler. It refuses another origin,
 * as CORS would for a handler without CORS headers.
 */
export class FakeBrowser {
  readonly jar = new Map<string, string>();
  readonly requests: SentRequest[] = [];
  /** Every cookie value that the handler ever set: tokens, flow ids, the OIDC transaction. */
  readonly cookieValues = new Set<string>();
  private readonly holds: { path: string; reach: () => void; released: Promise<void> }[] = [];

  constructor(private readonly handler: (request: Request) => Promise<Response>) {}

  /**
   * Holds the next request to `route` (a path of `AUTH_ROUTES`) before the handler sees it,
   * so a test can look at the state while it waits.
   */
  hold(route: string): { reached: Promise<void>; release: () => void } {
    let reach = () => {};
    let release = () => {};
    const reached = new Promise<void>((resolve) => {
      reach = resolve;
    });
    const released = new Promise<void>((resolve) => {
      release = resolve;
    });
    this.holds.push({ path: `/api/auth${route}`, reach, released });
    return { reached, release };
  }

  readonly fetch = async (input: RequestInfo | URL, init: RequestInit = {}): Promise<Response> => {
    const href = input instanceof Request ? input.url : input instanceof URL ? input.href : input;
    this.requests.push({ url: href, init });
    const url = new URL(href, `${ORIGIN}/sign-in`);
    if (url.origin !== ORIGIN) throw new TypeError("Failed to fetch");
    if (init.signal?.aborted === true) throw new DOMException("aborted", "AbortError");
    const held = this.holds.findIndex((h) => h.path === url.pathname);
    if (held !== -1) {
      const [entry] = this.holds.splice(held, 1);
      entry?.reach();
      await entry?.released;
    }
    const method = (init.method ?? "GET").toUpperCase();
    const headers = new Headers(init.headers);
    if (method !== "GET" && method !== "HEAD") headers.set("origin", ORIGIN);
    headers.set("sec-fetch-site", "same-origin");
    // `same-origin` and `include` both send cookies to the own origin; `omit` sends none.
    const withCookies = init.credentials !== "omit";
    if (withCookies && this.jar.size > 0) {
      headers.set("cookie", [...this.jar].map(([name, value]) => `${name}=${value}`).join("; "));
    }
    const request = new Request(url, {
      method,
      headers,
      ...(init.body === undefined || init.body === null ? {} : { body: init.body }),
    });
    const response = await this.handler(request);
    if (withCookies) {
      for (const cookie of response.headers.getSetCookie()) {
        const [pair = ""] = cookie.split(";");
        const name = pair.slice(0, pair.indexOf("="));
        const value = pair.slice(pair.indexOf("=") + 1);
        if (/Max-Age=0(;|$)/.test(cookie)) {
          this.jar.delete(name);
        } else {
          this.jar.set(name, value);
          this.cookieValues.add(value);
        }
      }
    }
    if (init.signal?.aborted) throw new DOMException("aborted", "AbortError");
    return response;
  };
}

export interface Fixture {
  identkit: ReturnType<typeof createIdentkit>;
  clock: ReturnType<typeof createFakeClock>;
  mail: RecordingMailSender;
  policy: { current: SignInPolicy };
  google: Awaited<ReturnType<typeof createFakeOidcProvider>>;
  authenticator: SoftwareAuthenticator;
  errors: unknown[];
  page(): Page;
  codeFor(email: string): string;
  signedInPage(email: string): Promise<Page>;
  enrolTotp(page: Page): Promise<string>;
  totpCode(secret: string): string;
  pages: Page[];
  extraSecrets: { substrings: string[]; values: string[] };
}

export interface FixtureOptions {
  policy?: SignInPolicy;
  handler?: Partial<AuthHandlerOptions>;
  /** Changes each response of the handler before the browser sees it. */
  tamper?: (response: Response, request: Request) => Promise<Response>;
}

export async function fixture(options: FixtureOptions = {}): Promise<Fixture> {
  const clock = createFakeClock();
  const mail = createRecordingMailSender();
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
    audit: createRecordingAuditSink(),
    clock,
    sendLimits: { perAddress: null, perAddressClient: null },
    signInLinks: { ttlSeconds: 600 },
    oidc: {
      providers: [googleProvider({ ...GOOGLE, redirectUri: `${BASE}/oidc/callback` })],
      fetch: google.fetch,
    },
  });
  const errors: unknown[] = [];
  const handle = createAuthHandler(identkit, {
    allowedOrigins: [ORIGIN],
    clientKey: () => "198.51.100.7",
    rateLimit: () => null,
    clock,
    oidc: { signedInUrl: "/", secondFactorUrl: "/sign-in/second-factor", errorUrl: "/sign-in" },
    onError: (error) => {
      errors.push(error);
    },
    ...options.handler,
  });
  const handler = async (request: Request): Promise<Response> => {
    const response = await handle(request);
    return options.tamper ? options.tamper(response, request) : response;
  };
  const authenticator = createSoftwareAuthenticator({ origin: ORIGIN });
  const pages: Page[] = [];
  /** Secrets that the test knows of: long ones match anywhere, short codes as JSON values. */
  const extraSecrets = { substrings: [] as string[], values: [] as string[] };

  /** A page with its own cookie jar and a client whose clock is the server's clock. */
  function page(): Page {
    const browser = new FakeBrowser(handler);
    const client = createAuthClient({ fetch: browser.fetch, now: () => clock.now().getTime() });
    const wrapper = ({ children }: { children: ReactNode }) =>
      createElement(AuthClientProvider, { client }, children);
    const created = { browser, client, wrapper };
    pages.push(created);
    return created;
  }

  /** The last code mailed to `email`. */
  function codeFor(email: string): string {
    const message = mail.sent.findLast((sent) => sent.to === email);
    if (!message) throw new Error(`no code mailed to ${email}`);
    return message.code;
  }

  /** A page signed in by e-mail code through the client. */
  async function signedInPage(email: string): Promise<Page> {
    const p = page();
    await p.client.emailRequest({ email });
    const verified = await p.client.emailVerify({ code: codeFor(email) });
    if (!verified.ok || verified.data.status !== "signed_in") throw new Error("sign-in failed");
    return p;
  }

  /** Enrols TOTP for the account of the page and answers its secret. */
  async function enrolTotp(p: Page): Promise<string> {
    const token = p.browser.jar.get(DEFAULT_COOKIE_NAMES.session) ?? "";
    const started = await identkit.totp.startEnrolment(token);
    if (started.status !== "ok") throw new Error(`enrolment: ${started.status}`);
    const confirmed = await identkit.totp.confirmEnrolment(token, {
      factorId: started.factorId,
      code: generateTotpCode({ secret: started.secret, at: clock.now() }),
    });
    if (confirmed.status !== "enrolled") throw new Error(`enrolment: ${confirmed.status}`);
    extraSecrets.substrings.push(started.secret);
    return started.secret;
  }

  const totpCode = (secret: string) => {
    const code = generateTotpCode({ secret, at: clock.now() });
    extraSecrets.values.push(code);
    return code;
  };

  const created: Fixture = {
    identkit,
    clock,
    mail,
    policy,
    google,
    authenticator,
    errors,
    page,
    codeFor,
    signedInPage,
    enrolTotp,
    totpCode,
    pages,
    extraSecrets,
  };
  liveFixtures.push(created);
  return created;
}

/** The fixtures of the running test, for the secret scan after it. */
export const liveFixtures: Fixture[] = [];

/**
 * Every secret that the fixture handed out: cookie values (tokens, flow ids, the OIDC
 * transaction), mailed codes, link tokens and the values a test adds to `extraSecrets`.
 */
export function secretsOf(f: Fixture): { substrings: string[]; values: string[] } {
  const substrings = [
    ...f.pages.flatMap((p) => [...p.browser.cookieValues]),
    ...f.mail.links.map((link) => link.token),
    ...f.extraSecrets.substrings,
  ];
  const values = [...f.mail.sent.map((sent) => sent.code), ...f.extraSecrets.values];
  return { substrings, values };
}
export interface Page {
  browser: FakeBrowser;
  client: AuthClient;
  wrapper: (props: { children: ReactNode }) => ReactNode;
}
export type { AuthClient };
