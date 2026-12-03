import { isTokenShaped } from "./crypto.js";
import { InvalidArgumentError } from "./errors.js";

/** The part of a request's headers that `readSessionToken` reads, as the Fetch `Headers` has it. */
export interface CookieHeaderSource {
  get(name: string): string | null;
}

export interface ReadSessionTokenOptions {
  /** The cookie's name, for example `__Host-session`. Matched exactly, case included. */
  cookieName: string;
}

/** The token characters of RFC 9110, section 5.6.2: what a cookie name may contain. */
const COOKIE_NAME_PATTERN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

/**
 * The session token from the `Cookie` header, or null if the cookie is missing or its value does
 * not have the shape of a token. It splits the header on `;` only, never on `,`: a comma may be
 * part of another cookie's value, so splitting on it would let that value add a cookie with the
 * session cookie's name. If the name occurs more than once, the first one counts: browsers
 * usually send the cookie with the longest path first (RFC 6265bis, section 5.8.3), and a
 * `__Host-` name has only one per host. It only reads; `sessions.validate` decides whether the
 * token belongs to a live session.
 */
export function readSessionToken(
  headers: CookieHeaderSource,
  options: ReadSessionTokenOptions,
): string | null {
  const cookieName = (options as Partial<ReadSessionTokenOptions> | undefined)?.cookieName;
  if (typeof cookieName !== "string" || !COOKIE_NAME_PATTERN.test(cookieName)) {
    throw new InvalidArgumentError("cookieName must be a cookie name of RFC 9110 token characters");
  }
  const header = headers.get("cookie");
  if (header === null) return null;
  for (const pair of header.split(";")) {
    const separator = pair.indexOf("=");
    if (separator === -1 || pair.slice(0, separator).trim() !== cookieName) continue;
    const value = pair.slice(separator + 1).trim();
    return isTokenShaped(value) ? value : null;
  }
  return null;
}
