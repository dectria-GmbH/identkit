import { readSessionToken } from "../index.js";

/**
 * Every cookie of the handler has the same attributes: `__Host-` names need `Secure`, `Path=/`
 * and no `Domain`. `HttpOnly` keeps tokens away from scripts. `SameSite=Lax` lets the OpenID
 * Connect callback, a top-level GET from the provider, carry its transaction cookie.
 */
const ATTRIBUTES = "Path=/; Secure; HttpOnly; SameSite=Lax";

/** A cookie that lives `maxAgeSeconds` (at least 1), or for the browser session if null. */
export function setCookie(name: string, value: string, maxAgeSeconds: number | null): string {
  const maxAge = maxAgeSeconds === null ? "" : `; Max-Age=${Math.max(1, maxAgeSeconds)}`;
  return `${name}=${value}; ${ATTRIBUTES}${maxAge}`;
}

export function clearCookie(name: string): string {
  return `${name}=; ${ATTRIBUTES}; Max-Age=0`;
}

/** Seconds from `now` until `expiresAt`, rounded up. */
export function secondsUntil(expiresAt: Date, now: Date): number {
  return Math.ceil((expiresAt.getTime() - now.getTime()) / 1000);
}

/** A session token or a pending second-factor token: read with identkit's own reader. */
export function readToken(headers: Headers, cookieName: string): string | null {
  return readSessionToken(headers, { cookieName });
}

const isBlank = (char: string | undefined) => char === " " || char === "\t";

function stripWhitespace(text: string): string {
  let start = 0;
  let end = text.length;
  while (start < end && isBlank(text[start])) start += 1;
  while (end > start && isBlank(text[end - 1])) end -= 1;
  return text.slice(start, end);
}

/**
 * A cookie that holds no token (a flow id, a sealed transaction), with the same parsing rules
 * as identkit's `readSessionToken`: split on `;` only, strip only spaces and tabs, and answer
 * null if the name occurs more than once or the value does not match `shape`.
 */
export function readValue(headers: Headers, cookieName: string, shape: RegExp): string | null {
  const header = headers.get("cookie");
  if (header === null) return null;
  const values: string[] = [];
  for (const pair of header.split(";")) {
    const separator = pair.indexOf("=");
    if (separator === -1 || stripWhitespace(pair.slice(0, separator)) !== cookieName) continue;
    values.push(stripWhitespace(pair.slice(separator + 1)));
  }
  const [value] = values;
  return values.length === 1 && value !== undefined && shape.test(value) ? value : null;
}

/** identkit flow ids: 16 random bytes in base64url. The pattern allows identkit's full range. */
export const FLOW_ID_SHAPE = /^[A-Za-z0-9_-]{1,64}$/;
/**
 * identkit's sealed OIDC transaction, at most 4096 characters. Its own sealer writes base64url
 * parts joined by dots; a custom sealer may write any cookie-octet of RFC 6265.
 */
export const TRANSACTION_SHAPE = /^[\x21\x23-\x2B\x2D-\x3A\x3C-\x5B\x5D-\x7E]{1,4096}$/;
