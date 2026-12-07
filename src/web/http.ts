import type { z } from "zod";
import type { AuthErrorBody, AuthErrorCode } from "./contract.js";

/** A response under construction: status, JSON body and the cookies to set. */
export interface Reply {
  status: number;
  body: unknown;
  cookies: string[];
  /** Only for redirects. */
  location?: string;
  /** Only for 429: the `Retry-After` header. */
  retryAfter?: number;
}

const STATUS: Record<AuthErrorCode, number> = {
  invalid_request: 400,
  invalid_origin: 403,
  unsupported_media_type: 415,
  payload_too_large: 413,
  not_found: 404,
  method_not_allowed: 405,
  rate_limited: 429,
  invalid_code: 400,
  expired: 400,
  invalid_link: 400,
  invalid_credential: 400,
  invalid_token: 400,
  no_session: 401,
  step_up_required: 403,
  no_passkey: 409,
  not_allowed: 403,
  internal_error: 500,
};

export function ok(body: unknown, cookies: string[] = []): Reply {
  return { status: 200, body, cookies };
}

export function failure(error: AuthErrorCode, cookies: string[] = []): Reply {
  const body: AuthErrorBody = { error };
  return { status: STATUS[error], body, cookies };
}

/** 429 with the same shape for every limit, so the client cannot tell which limit fired. */
export function rateLimited(retryAfterSeconds: number): Reply {
  const retryAfter = Math.max(1, Math.ceil(retryAfterSeconds));
  const body: AuthErrorBody = { error: "rate_limited", retryAfter };
  return { status: 429, body, cookies: [], retryAfter };
}

/** The `retryAfter` values of limits that identkit enforces. */
export const RETRY_AFTER_STEPS: readonly number[] = [300, 900, 3600, 86_400];
const LONGEST_RETRY_AFTER = 86_400;

/**
 * 429 for a limit of identkit. A cooldown ends in seconds, a lockout has no known end, and a
 * send limit ends with its window. The exact value would tell which limit fired, so the answer
 * rounds up to a fixed step. A resend cooldown is also in the `resendAfter` of the last answer.
 */
export function identkitLimited(retryAfterSeconds: number): Reply {
  return rateLimited(retryAfterStep(retryAfterSeconds));
}

/**
 * 429 for a code lock that ended the caller's flow: it clears the flow cookie, and the body
 * says so with `flowEnded`, so a client knows that a new code starts a new flow. A limit that
 * leaves the flow open never carries it.
 */
export function flowLocked(retryAfterSeconds: number, cookies: string[]): Reply {
  const retryAfter = retryAfterStep(retryAfterSeconds);
  const body: AuthErrorBody = { error: "rate_limited", retryAfter, flowEnded: true };
  return { status: 429, body, cookies, retryAfter };
}

function retryAfterStep(retryAfterSeconds: number): number {
  return RETRY_AFTER_STEPS.find((step) => step >= retryAfterSeconds) ?? LONGEST_RETRY_AFTER;
}

export function redirect(location: string, cookies: string[]): Reply {
  return { status: 303, body: null, cookies, location };
}

export function toResponse(reply: Reply): Response {
  const headers = new Headers({
    "cache-control": "no-store",
    "referrer-policy": "no-referrer",
    "x-content-type-options": "nosniff",
  });
  for (const cookie of reply.cookies) headers.append("set-cookie", cookie);
  if (reply.location !== undefined) {
    headers.set("location", reply.location);
    return new Response(null, { status: reply.status, headers });
  }
  headers.set("content-type", "application/json; charset=utf-8");
  if (reply.retryAfter !== undefined) headers.set("retry-after", String(reply.retryAfter));
  return new Response(JSON.stringify(reply.body), { status: reply.status, headers });
}

/** The request may change state only from an allowed origin. A missing header is refused. */
export function originAllowed(request: Request, allowed: ReadonlySet<string>): boolean {
  const origin = request.headers.get("origin");
  return origin !== null && allowed.has(origin);
}

/**
 * A GET that has an effect (it extends the idle time of a session) must come from the own
 * origin. `Sec-Fetch-Site` decides if the browser sends it. Else a present `Origin` must be
 * allowed. A browser that sends neither (before 2023) cannot be told apart from a non-browser
 * client, so the request passes. In such a browser, a cross-site top-level navigation to this
 * route carries the `SameSite=Lax` cookie and can extend the idle time, but the other site
 * cannot read the answer.
 */
export function sameOriginRead(request: Request, allowed: ReadonlySet<string>): boolean {
  const site = request.headers.get("sec-fetch-site");
  if (site !== null) return site === "same-origin";
  const origin = request.headers.get("origin");
  return origin === null || allowed.has(origin);
}

export type BodyResult<T> = { ok: true; value: T } | { ok: false; reply: Reply };

/**
 * Reads at most `maxBytes` of the body, stops reading past the limit, and validates the JSON
 * with `schema`. An empty body counts as `{}`, so routes without fields accept no body.
 */
export async function readBody<T>(
  request: Request,
  schema: z.ZodType<T>,
  maxBytes: number,
): Promise<BodyResult<T>> {
  const declared = request.headers.get("content-length");
  if (declared !== null && Number(declared) > maxBytes) {
    return { ok: false, reply: failure("payload_too_large") };
  }
  const bytes = await readCapped(request, maxBytes);
  if (bytes === null) return { ok: false, reply: failure("payload_too_large") };

  let json: unknown = {};
  if (bytes.byteLength > 0) {
    const type = request.headers.get("content-type") ?? "";
    if (!/^application\/json\s*(;|$)/i.test(type)) {
      return { ok: false, reply: failure("unsupported_media_type") };
    }
    try {
      json = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    } catch {
      return { ok: false, reply: failure("invalid_request") };
    }
  }
  const parsed = schema.safeParse(json);
  return parsed.success
    ? { ok: true, value: parsed.data }
    : { ok: false, reply: failure("invalid_request") };
}

/** The body bytes, or null as soon as they pass `maxBytes`. */
async function readCapped(request: Request, maxBytes: number): Promise<Uint8Array | null> {
  if (request.body === null) return new Uint8Array(0);
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return bytes;
}
