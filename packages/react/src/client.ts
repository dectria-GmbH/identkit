import {
  AUTH_ROUTES,
  type CodeBody,
  type EmailRequestBody,
  type LinkInspectResponse,
  type LinkTokenBody,
  type MailSentResponse,
  type OidcBeginBody,
  type OidcBeginResponse,
  type PasskeyAssertionBody,
  type PasskeyCreationOptionsResponse,
  type PasskeyRegisteredResponse,
  type PasskeyRegistrationBody,
  type PasskeyRegistrationOptionsBody,
  type PasskeyRequestOptionsResponse,
  type SessionResponse,
  type SignedOutResponse,
  type SignInResponse,
  type StepUpGrantedResponse,
} from "@identkit/web/contract";
import {
  readCreationOptionsResponse,
  readErrorCode,
  readFlowEnded,
  readLinkInspect,
  readMailSent,
  readOidcBegin,
  readRegistered,
  readRequestOptionsResponse,
  readRetryAfter,
  readSession,
  readSignedOut,
  readSignIn,
  readStepUpGranted,
  type Reader,
} from "./parse.js";
import type { AuthResult } from "./types.js";

/** The largest clock offset that the client takes from a `Date` header: 24 hours. */
const MAX_OFFSET_MS = 24 * 60 * 60 * 1000;

const readCodeSent = readMailSent("code_sent");
const readLinkSent = readMailSent("link_sent");

export interface CallOptions {
  /** Aborts the request. The call then answers `{ ok: false, error: { code: "aborted" } }`. */
  signal?: AbortSignal;
}

type Call<Body, Response> = (body: Body, options?: CallOptions) => Promise<AuthResult<Response>>;
type EmptyCall<Response> = (options?: CallOptions) => Promise<AuthResult<Response>>;

/**
 * One method per route of `@identkit/web` that a browser calls. The OpenID Connect callback is
 * not one: the provider sends the browser there.
 */
export interface AuthClient {
  /** The clock of the hooks for cooldowns, in milliseconds since the epoch. */
  readonly now: () => number;
  /**
   * A time of the handler (an ISO string) on the clock of `now`, or null if it does not
   * parse. The `Date` header of the last answer gives the offset between the two clocks, so
   * a page clock that is off does not shorten or lengthen a cooldown. An answer without the
   * header, or with one more than 24 hours off, keeps the last offset (0 at the start).
   */
  readonly clientTime: (iso: string) => number | null;
  session: EmptyCall<SessionResponse>;
  emailRequest: Call<EmailRequestBody, MailSentResponse>;
  emailVerify: Call<CodeBody, SignInResponse>;
  linkRequest: Call<EmailRequestBody, MailSentResponse>;
  linkInspect: Call<LinkTokenBody, LinkInspectResponse>;
  linkRedeem: Call<LinkTokenBody, SignInResponse>;
  passkeySignInOptions: EmptyCall<PasskeyRequestOptionsResponse>;
  passkeySignInVerify: Call<PasskeyAssertionBody, SignInResponse>;
  secondFactorPasskeyOptions: EmptyCall<PasskeyRequestOptionsResponse>;
  secondFactorPasskeyVerify: Call<PasskeyAssertionBody, SignInResponse>;
  secondFactorTotp: Call<CodeBody, SignInResponse>;
  passkeyRegisterOptions: Call<PasskeyRegistrationOptionsBody, PasskeyCreationOptionsResponse>;
  passkeyRegisterVerify: Call<PasskeyRegistrationBody, PasskeyRegisteredResponse>;
  stepUpEmailRequest: EmptyCall<MailSentResponse>;
  stepUpEmailVerify: Call<CodeBody, StepUpGrantedResponse>;
  stepUpPasskeyOptions: EmptyCall<PasskeyRequestOptionsResponse>;
  stepUpPasskeyVerify: Call<PasskeyAssertionBody, StepUpGrantedResponse>;
  stepUpTotp: Call<CodeBody, StepUpGrantedResponse>;
  oidcBegin: Call<OidcBeginBody, OidcBeginResponse>;
  signOut: EmptyCall<SignedOutResponse>;
}

export interface AuthClientOptions {
  /**
   * The path where the handler is mounted (default `/api/auth`). An absolute URL must have
   * the origin of the page: the handler's cookies are `__Host-` cookies of that origin.
   */
  baseUrl?: string;
  /** Default `globalThis.fetch`. */
  fetch?: typeof globalThis.fetch;
  /** Default `Date.now`. Tests pass the clock of the server. */
  now?: () => number;
}

/** The origin of the page, or null outside a browser. */
function pageOrigin(): string | null {
  const origin: unknown = globalThis.location?.origin;
  return typeof origin === "string" && origin !== "null" ? origin : null;
}

/**
 * The base URL without a trailing slash, absolute on the page origin. A URL on another
 * origin is refused: the browser would not send the `__Host-` cookies there, and a typo or an
 * injected `<base href>` must not post codes or link tokens to another site.
 */
function resolveBaseUrl(baseUrl: string): string {
  // A URL parser reads `\` as `/` and drops tabs and newlines, so `/\evil.example` would
  // leave the origin. A query or fragment would break the route paths.
  // oxlint-disable-next-line no-control-regex
  if (/[\\\u0000-\u001f\u007f?#]/.test(baseUrl)) {
    throw new TypeError("baseUrl must not contain a backslash, a control character, ? or #");
  }
  const trimmed = baseUrl.replace(/\/+$/, "");
  const origin = pageOrigin();
  const absolute = /^[a-z][a-z\d+.-]*:/i.test(trimmed) || trimmed.startsWith("//");
  if (!absolute && !baseUrl.startsWith("/")) {
    throw new TypeError("baseUrl must start with a slash");
  }
  if (absolute && origin === null) {
    throw new TypeError("baseUrl must be a path outside a browser page");
  }
  if (origin === null) {
    // A page with an opaque origin (a sandboxed frame, file:) has no `__Host-` cookies, and a
    // relative URL there would follow a `<base href>`.
    if (typeof globalThis.location?.origin === "string") {
      throw new TypeError("createAuthClient needs a page with an origin");
    }
    return trimmed;
  }
  const url = new URL(trimmed === "" ? "/" : trimmed, origin);
  // `blob:https://host/x` has the origin of the page but sends to the host `hostx`.
  const web = url.protocol === "https:" || url.protocol === "http:";
  if (!web || !url.pathname.startsWith("/")) {
    throw new TypeError("baseUrl must be a path or an http(s) URL on the origin of the page");
  }
  if (url.origin !== origin || url.username !== "" || url.password !== "") {
    throw new TypeError("baseUrl must be a path or a URL on the origin of the page");
  }
  // Absolute, so that `fetch` cannot resolve it against a `<base href>` on another origin.
  return `${origin}${url.pathname.replace(/\/+$/, "")}`;
}

function isAbort(error: unknown, signal: AbortSignal | undefined): boolean {
  if (signal?.aborted === true) return true;
  return typeof error === "object" && error !== null && "name" in error
    ? error.name === "AbortError"
    : false;
}

/**
 * A client for the routes of `@identkit/web`. It sends cookies only to its own origin
 * (`credentials: "same-origin"`) and never reads or sends a token: the handler keeps the
 * session, the flow ids and the pending sign-in in `HttpOnly` cookies.
 */
export function createAuthClient(options: AuthClientOptions = {}): AuthClient {
  const base = resolveBaseUrl(options.baseUrl ?? "/api/auth");
  const doFetch = options.fetch ?? ((input, init) => globalThis.fetch(input, init));
  const now = options.now ?? (() => Date.now());
  // Page clock minus handler clock, in milliseconds, from the `Date` header of the last answer.
  let offset = 0;

  function readOffset(response: Response): void {
    const date = response.headers.get("date");
    const server = date === null ? Number.NaN : Date.parse(date);
    const next = now() - server;
    // A header that far off is a broken proxy or clock, not a skew to correct.
    if (Math.abs(next) <= MAX_OFFSET_MS) offset = next;
  }

  function clientTime(iso: string): number | null {
    const time = Date.parse(iso);
    return Number.isNaN(time) ? null : time + offset;
  }

  async function send<T>(
    path: string,
    init: RequestInit,
    read: Reader<T>,
    signal: AbortSignal | undefined,
  ): Promise<AuthResult<T>> {
    let response: Response;
    try {
      response = await doFetch(`${base}${path}`, {
        ...init,
        credentials: "same-origin",
        cache: "no-store",
        redirect: "error",
        ...(signal === undefined ? {} : { signal }),
      });
    } catch (error) {
      return { ok: false, error: { code: isAbort(error, signal) ? "aborted" : "network_error" } };
    }
    readOffset(response);
    let json: unknown = null;
    try {
      json = await response.json();
    } catch (error) {
      if (isAbort(error, signal)) return { ok: false, error: { code: "aborted" } };
    }
    const { status } = response;
    if (response.ok) {
      const data = read(json);
      return data === null
        ? { ok: false, error: { code: "unexpected_response", status } }
        : { ok: true, data };
    }
    const code = readErrorCode(json);
    if (code === "rate_limited" || (code === null && status === 429)) {
      const retryAfter = readRetryAfter(json, response.headers.get("retry-after"));
      const limited = { code: "rate_limited", status: 429, retryAfter } as const;
      const ended = status === 429 && code === "rate_limited" && readFlowEnded(json);
      return { ok: false, error: ended ? { ...limited, flowEnded: true } : limited };
    }
    return code === null
      ? { ok: false, error: { code: "unexpected_response", status } }
      : { ok: false, error: { code, status } };
  }

  const post = <T>(path: string, body: object, read: Reader<T>, call?: CallOptions) =>
    send(
      path,
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      },
      read,
      call?.signal,
    );

  // Each body names its fields, so an object with more fields sends only the contract's.
  const enrollment = (token: string | undefined) =>
    token === undefined || token === "" ? {} : { enrollmentToken: token };

  return {
    now,
    clientTime,
    session: (call) => send(AUTH_ROUTES.session, { method: "GET" }, readSession, call?.signal),
    emailRequest: (body, call) =>
      post(AUTH_ROUTES.emailRequest, { email: body.email }, readCodeSent, call),
    emailVerify: (body, call) =>
      post(AUTH_ROUTES.emailVerify, { code: body.code }, readSignIn, call),
    linkRequest: (body, call) =>
      post(AUTH_ROUTES.linkRequest, { email: body.email }, readLinkSent, call),
    linkInspect: (body, call) =>
      post(AUTH_ROUTES.linkInspect, { token: body.token }, readLinkInspect, call),
    linkRedeem: (body, call) =>
      post(AUTH_ROUTES.linkRedeem, { token: body.token }, readSignIn, call),
    passkeySignInOptions: (call) =>
      post(AUTH_ROUTES.passkeySignInOptions, {}, readRequestOptionsResponse, call),
    passkeySignInVerify: (body, call) =>
      post(AUTH_ROUTES.passkeySignInVerify, { response: body.response }, readSignIn, call),
    secondFactorPasskeyOptions: (call) =>
      post(AUTH_ROUTES.secondFactorPasskeyOptions, {}, readRequestOptionsResponse, call),
    secondFactorPasskeyVerify: (body, call) =>
      post(AUTH_ROUTES.secondFactorPasskeyVerify, { response: body.response }, readSignIn, call),
    secondFactorTotp: (body, call) =>
      post(AUTH_ROUTES.secondFactorTotp, { code: body.code }, readSignIn, call),
    passkeyRegisterOptions: (body, call) =>
      post(
        AUTH_ROUTES.passkeyRegisterOptions,
        enrollment(body.enrollmentToken),
        readCreationOptionsResponse,
        call,
      ),
    passkeyRegisterVerify: (body, call) =>
      post(
        AUTH_ROUTES.passkeyRegisterVerify,
        { response: body.response, ...enrollment(body.enrollmentToken) },
        readRegistered,
        call,
      ),
    stepUpEmailRequest: (call) => post(AUTH_ROUTES.stepUpEmailRequest, {}, readCodeSent, call),
    stepUpEmailVerify: (body, call) =>
      post(AUTH_ROUTES.stepUpEmailVerify, { code: body.code }, readStepUpGranted, call),
    stepUpPasskeyOptions: (call) =>
      post(AUTH_ROUTES.stepUpPasskeyOptions, {}, readRequestOptionsResponse, call),
    stepUpPasskeyVerify: (body, call) =>
      post(AUTH_ROUTES.stepUpPasskeyVerify, { response: body.response }, readStepUpGranted, call),
    stepUpTotp: (body, call) =>
      post(AUTH_ROUTES.stepUpTotp, { code: body.code }, readStepUpGranted, call),
    oidcBegin: (body, call) =>
      post(
        AUTH_ROUTES.oidcBegin,
        {
          provider: body.provider,
          ...(body.loginHint === undefined || body.loginHint === ""
            ? {}
            : { loginHint: body.loginHint }),
        },
        readOidcBegin,
        call,
      ),
    signOut: (call) => post(AUTH_ROUTES.signOut, {}, readSignedOut, call),
  };
}
