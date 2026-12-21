import type { AuthRouteName } from "./contract.js";
import type { Clock } from "./port.js";

/** A refusal by the host's own rate limit. */
export interface RateLimitRefusal {
  retryAfterSeconds: number;
}

export interface CookieNames {
  /** The session token. Read it in your own routes with this name. */
  session: string;
  /** The flow id of a sign-in code. */
  flow: string;
  /** The flow id of a step-up code. */
  stepUpFlow: string;
  /** The pending token of a sign-in that waits for its second factor. */
  pending: string;
  /** The sealed OpenID Connect transaction between begin and callback. */
  oidc: string;
}

export const DEFAULT_COOKIE_NAMES: CookieNames = {
  session: "__Host-identkit-session",
  flow: "__Host-identkit-flow",
  stepUpFlow: "__Host-identkit-step-up-flow",
  pending: "__Host-identkit-pending",
  oidc: "__Host-identkit-oidc",
};

/** Where the OpenID Connect callback sends the browser. Paths on your own origin. */
export interface OidcRedirects {
  signedInUrl: string;
  secondFactorUrl: string;
  /** Gets `?error=<code>` with an `OidcCallbackError`. */
  errorUrl: string;
}

export interface AuthHandlerOptions {
  /** Path prefix of the routes. Default `/api/auth`. */
  basePath?: string;
  /**
   * Full origins (`https://app.example`) that may send state-changing requests. Every request
   * that is not a GET must carry one of them in its `Origin` header.
   */
  allowedOrigins: readonly string[];
  /**
   * The client key for identkit's send limits and code lockout, usually the client IP from a
   * header that your own proxy sets (the IPv6 /64, not the full address). 1 to 256 characters.
   */
  clientKey: (request: Request) => string | Promise<string>;
  /** The `context` that identkit passes to the mail sender, for example tenant and language. */
  mailContext?: (request: Request) => unknown;
  /**
   * Your own limit per route, called before every route that is not a GET and before the code
   * exchange of `oidcCallback`. Return a refusal to answer 429; on `oidcCallback` a refusal
   * redirects to `errorUrl?error=oidc_failed`. identkit asks for a limit on every route that
   * takes a guess or starts a ceremony: `emailVerify`, `linkRedeem`, `oidcCallback`,
   * `passkeySignInOptions`, `passkeySignInVerify`,
   * `secondFactorPasskeyOptions`, `secondFactorPasskeyVerify`, `secondFactorTotp`,
   * `stepUpEmailVerify`, `stepUpPasskeyVerify` and `stepUpTotp`. If a limit lives elsewhere
   * (an edge rule), pass `() => null`. Without this option, `onError` gets one warning.
   */
  rateLimit?: (input: {
    request: Request;
    route: AuthRouteName;
  }) => RateLimitRefusal | null | Promise<RateLimitRefusal | null>;
  /** Cookie names. Each must start with `__Host-`. */
  cookieNames?: Partial<CookieNames>;
  /** Largest accepted request body in bytes. Default 16384, at most 1048576. */
  maxBodyBytes?: number;
  /**
   * `retryAfter` for limits that have no end time (a locked address, a mail cap). Default 300.
   * An assumption: identkit does not tell when such a limit ends.
   */
  limitedRetryAfterSeconds?: number;
  /** Turns on the OpenID Connect routes. */
  oidc?: OidcRedirects;
  /** Default: the system clock. Pass identkit's clock in tests. */
  clock?: Clock;
  /**
   * Receives every unexpected error, and the warning that `rateLimit` is not set. The response
   * never contains it. The second argument holds only the method and path of the request, not
   * its headers, so a log line cannot leak a cookie. An error that `onError` throws, or rejects
   * with, is dropped.
   */
  onError?: (error: unknown, request: ErrorRequest) => void | Promise<void>;
}

/** What `onError` learns about the request: no headers, no query, no body. */
export interface ErrorRequest {
  method: string;
  path: string;
}

export interface ResolvedOptions {
  basePath: string;
  allowedOrigins: ReadonlySet<string>;
  clientKey: (request: Request) => string | Promise<string>;
  mailContext: ((request: Request) => unknown) | null;
  rateLimit: AuthHandlerOptions["rateLimit"] | null;
  cookies: CookieNames;
  maxBodyBytes: number;
  limitedRetryAfterSeconds: number;
  oidc: OidcRedirects | null;
  clock: Clock;
  onError: (error: unknown, request: ErrorRequest) => void | Promise<void>;
}

/** Hands an error to the host's `onError`. A throwing `onError` must not change the answer. */
export function reportError(options: ResolvedOptions, error: unknown, request: Request): void {
  try {
    const result: unknown = options.onError(error, {
      method: request.method,
      path: new URL(request.url).pathname,
    });
    // An async `onError` that rejects must not become an unhandled rejection.
    if (isThenable(result)) Promise.resolve(result).catch(() => {});
  } catch {
    // The host's logging failed. The handler still answers.
  }
}

function isThenable(value: unknown): value is PromiseLike<unknown> {
  return (
    typeof value === "object" &&
    value !== null &&
    typeof (value as { then?: unknown }).then === "function"
  );
}

const COOKIE_NAME = /^__Host-[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const MAX_BODY_LIMIT = 1_048_576;
const PLACEHOLDER_ORIGIN = "https://x.invalid";

function hasControlCharacter(text: string): boolean {
  for (let index = 0; index < text.length; index += 1) {
    const code = text.charCodeAt(index);
    if (code <= 0x1f || code === 0x7f) return true;
  }
  return false;
}

function fail(message: string): never {
  throw new TypeError(`createAuthHandler: ${message}`);
}

function originOf(value: unknown): string {
  if (typeof value !== "string") fail("allowedOrigins must hold strings");
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    fail(`allowed origin is not a URL: ${value}`);
  }
  const local = url.hostname === "localhost" || url.hostname === "127.0.0.1";
  if (url.protocol !== "https:" && !(url.protocol === "http:" && local)) {
    fail(`allowed origin must be https (http only for localhost): ${value}`);
  }
  if (url.origin !== value) fail(`allowed origin must be an origin without a path: ${value}`);
  return url.origin;
}

/** A path on the own origin: starts with one slash, so it cannot name another host. */
function localPath(name: string, value: unknown): string {
  if (typeof value !== "string" || !value.startsWith("/") || value.startsWith("//")) {
    fail(`${name} must be a path that starts with a single "/"`);
  }
  if (value.includes("\\")) fail(`${name} must not contain a backslash`);
  if (hasControlCharacter(value)) fail(`${name} must not contain a control character`);
  // A URL parser drops tabs and line breaks and normalises dots, so the parsed result must
  // equal the input: the browser then goes where the host wrote.
  const parsed = new URL(value, PLACEHOLDER_ORIGIN);
  const serialised = `${parsed.pathname}${parsed.search}${parsed.hash}`;
  if (parsed.origin !== PLACEHOLDER_ORIGIN || serialised !== value) {
    fail(`${name} must be a plain path on the own origin: ${JSON.stringify(value)}`);
  }
  return value;
}

function positiveInteger(name: string, value: unknown, fallback: number, max: number): number {
  if (value === undefined) return fallback;
  if (typeof value !== "number" || !Number.isInteger(value) || value < 1 || value > max) {
    fail(`${name} must be an integer from 1 to ${max}`);
  }
  return value;
}

export function resolveOptions(options: AuthHandlerOptions): ResolvedOptions {
  const basePath = options.basePath ?? "/api/auth";
  if (!/^\/[A-Za-z0-9._~\-/[\]]*$/.test(basePath) || basePath.endsWith("/")) {
    fail('basePath must start with "/" and must not end with "/"');
  }
  if (!Array.isArray(options.allowedOrigins) || options.allowedOrigins.length === 0) {
    fail("allowedOrigins must list at least one origin");
  }
  if (typeof options.clientKey !== "function") fail("clientKey is required");

  const cookies = { ...DEFAULT_COOKIE_NAMES, ...options.cookieNames };
  for (const name of Object.values(cookies)) {
    if (typeof name !== "string" || !COOKIE_NAME.test(name)) {
      fail(`cookie name must start with "__Host-": ${JSON.stringify(name)}`);
    }
  }
  if (new Set(Object.values(cookies)).size !== Object.keys(cookies).length) {
    fail("cookie names must differ");
  }

  const oidc = options.oidc
    ? {
        signedInUrl: localPath("oidc.signedInUrl", options.oidc.signedInUrl),
        secondFactorUrl: localPath("oidc.secondFactorUrl", options.oidc.secondFactorUrl),
        errorUrl: localPath("oidc.errorUrl", options.oidc.errorUrl),
      }
    : null;

  return {
    basePath,
    allowedOrigins: new Set(options.allowedOrigins.map(originOf)),
    clientKey: options.clientKey,
    mailContext: options.mailContext ?? null,
    rateLimit: options.rateLimit ?? null,
    cookies,
    maxBodyBytes: positiveInteger("maxBodyBytes", options.maxBodyBytes, 16_384, MAX_BODY_LIMIT),
    limitedRetryAfterSeconds: positiveInteger(
      "limitedRetryAfterSeconds",
      options.limitedRetryAfterSeconds,
      300,
      86_400,
    ),
    oidc,
    clock: options.clock ?? { now: () => new Date() },
    onError: options.onError ?? (() => {}),
  };
}
