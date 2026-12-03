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

/** Strips only space and horizontal tab, as RFC 6265bis parsing does; `trim()` strips more. */
const isBlank = (char: string | undefined) => char === " " || char === "\t";

function stripWhitespace(text: string): string {
  let start = 0;
  let end = text.length;
  while (start < end && isBlank(text[start])) start += 1;
  while (end > start && isBlank(text[end - 1])) end -= 1;
  return text.slice(start, end);
}

/**
 * The session token from the `Cookie` header, or null if the cookie is missing, occurs more than
 * once, or its value does not have the shape of a token. It splits the header on `;` only, never
 * on `,`: a comma may be part of another cookie's value, so splitting on it would let that value
 * add a cookie with the session cookie's name. It strips only spaces and tabs around names and
 * values, so a look-alike name with a Unicode space is another cookie. If the name occurs more
 * than once, it answers null: a sibling subdomain can plant a second cookie of the same name
 * (a `__Host-` name stops that), and refusing both lets it block a sign-in but never replace
 * the token. It only reads; `sessions.validate` decides whether the token belongs to a live
 * session.
 */
export function readSessionToken(
  headers: CookieHeaderSource,
  options: ReadSessionTokenOptions,
): string | null {
  const cookieName = (options as Partial<ReadSessionTokenOptions> | undefined)?.cookieName;
  if (typeof cookieName !== "string" || !COOKIE_NAME_PATTERN.test(cookieName)) {
    throw new InvalidArgumentError("cookieName must be a cookie name of RFC 9110 token characters");
  }
  const header: unknown = headers.get("cookie");
  if (typeof header !== "string") return null;
  const values: string[] = [];
  for (const pair of header.split(";")) {
    const separator = pair.indexOf("=");
    if (separator === -1 || stripWhitespace(pair.slice(0, separator)) !== cookieName) continue;
    values.push(stripWhitespace(pair.slice(separator + 1)));
  }
  const [value] = values;
  return values.length === 1 && value !== undefined && isTokenShaped(value) ? value : null;
}
