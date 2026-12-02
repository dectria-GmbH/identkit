/**
 * Parts shared by the prefixed opaque tokens of identkit: personal API tokens and delegated
 * agents. Token shape, name and scope rules, the keyed and legacy digest lookup, and the best
 * effort "used" event.
 */
import { z } from "zod";
import type { AuditEvent } from "./audit.js";
import { sha256, toHex, utf8 } from "./bytes.js";
import type { Context } from "./context.js";
import { digestsEqual } from "./crypto.js";
import { InvalidArgumentError } from "./errors.js";

/** Characters after the prefix: base64url of 32 random bytes. */
const TOKEN_BODY = /^[A-Za-z0-9_-]{43}$/;
const TOKEN_BODY_LENGTH = 43;
/** Lowercase hex of a SHA-256 digest. */
export const SHA256_HEX = /^[0-9a-f]{64}$/;
/**
 * At most 64 characters. None of them is a control character, a format character (Cf: bidi
 * controls such as U+202E, zero-width characters), a lone surrogate, or a line or paragraph
 * separator: an admin UI must show the name as it reads.
 */
const NAME = /^[^\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]{1,64}$/u;
/**
 * Characters that show nothing: white space and space separators (U+00A0 among them), the
 * combining grapheme joiner U+034F, the Hangul fillers U+115F, U+1160, U+3164 and U+FFA0, and
 * the blank braille pattern U+2800. A name needs at least one character outside this set.
 */
const BLANK = /[\p{White_Space}\p{Z}\u034F\u115F\u1160\u2800\u3164\uFFA0]/gu;

export const unique = (values: readonly unknown[]) => new Set(values).size === values.length;

/**
 * A token prefix: a letter, then letters, digits or `_`, at most 32 characters. A distinct
 * prefix lets secret scanners find leaked tokens.
 */
export const tokenPrefixSchema = z
  .string()
  .regex(/^[A-Za-z][A-Za-z0-9_]{0,31}$/, "prefix must be a letter, then [A-Za-z0-9_]");

/**
 * The scopes a token may carry. Opaque strings for identkit: 1 to 128 visible ASCII characters,
 * no space.
 */
export const allowedScopesSchema = z
  .array(z.string().regex(/^[\x21-\x7e]{1,128}$/, "scope must be visible ASCII, no space"))
  .min(1)
  .refine(unique, { message: "allowedScopes must not repeat a scope" });

/** True if `value` is `prefix` followed by 43 base64url characters. */
export function isPrefixedToken(prefix: string, value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length === prefix.length + TOKEN_BODY_LENGTH &&
    value.startsWith(prefix) &&
    TOKEN_BODY.test(value.slice(prefix.length))
  );
}

export function requireId(value: unknown, what: string): string {
  if (typeof value !== "string" || value === "") {
    throw new InvalidArgumentError(`${what} must be a non-empty string`);
  }
  return value;
}

/** `value`, or `fallback` if it is undefined. Throws unless it is an integer from 1 to `max`. */
export function boundedLimit(value: unknown, fallback: number, max: number): number {
  if (value === undefined) return fallback;
  if (typeof value !== "number" || !Number.isInteger(value) || value < 1 || value > max) {
    throw new InvalidArgumentError(`limit must be an integer from 1 to ${max}`);
  }
  return value;
}

export function requireDate(value: unknown, what: string): Date {
  if (!(value instanceof Date) || !Number.isFinite(value.getTime())) {
    throw new InvalidArgumentError(`${what} must be a valid Date`);
  }
  return value;
}

/** A token name: see `NAME` and `BLANK`. Throws `InvalidArgumentError` otherwise. */
export function checkTokenName(value: unknown): string {
  if (typeof value !== "string" || !NAME.test(value) || value.replace(BLANK, "") === "") {
    throw new InvalidArgumentError(
      "name must have 1 to 64 characters, not all blank, and no control, format or separator characters",
    );
  }
  return value;
}

/** A non-empty list of distinct scopes, each in `allowed`. Throws `InvalidArgumentError`. */
export function checkTokenScopes(value: unknown, allowed: ReadonlySet<string>): string[] {
  if (!Array.isArray(value) || value.length === 0) {
    throw new InvalidArgumentError("scopes must be a non-empty array");
  }
  const scopes: string[] = [];
  for (const scope of value) {
    if (typeof scope !== "string" || !allowed.has(scope)) {
      throw new InvalidArgumentError("scopes must come from allowedScopes");
    }
    scopes.push(scope);
  }
  if (!unique(scopes)) throw new InvalidArgumentError("scopes must not repeat a scope");
  return scopes;
}

/** The legacy digest: unkeyed SHA-256 hex of the whole token. */
export async function legacyDigest(token: string): Promise<string> {
  return toHex(await sha256(utf8(token)));
}

/** A stored token row as the digest lookup sees it. */
interface DigestRow {
  digest: string;
  digestAlgorithm: "hmac-sha256" | "sha256";
}

/**
 * The one stored row that a token matches, from the rows a store found by its keyed and its
 * legacy digest. The store matched by digest; this compares again in constant time, each row
 * against the digest of its own algorithm, so a row can match only the way it was stored.
 * `ambiguous`: one token stored twice (a legacy and a keyed import); the rows can differ in
 * account, scopes and state, and a store returns them in no defined order, so it fails closed.
 */
export function matchStoredToken<L extends { record: DigestRow }>(
  found: readonly L[],
  keyed: string,
  legacy: string,
): { status: "match"; lookup: L } | { status: "unknown" } | { status: "ambiguous" } {
  const matches = found.filter(({ record }) =>
    record.digestAlgorithm === "hmac-sha256"
      ? digestsEqual(record.digest, keyed)
      : digestsEqual(record.digest, legacy),
  );
  const [match, ...others] = matches;
  if (!match) return { status: "unknown" };
  if (others.length > 0) return { status: "ambiguous" };
  return { status: "match", lookup: match };
}

/** A handler for a refused best-effort audit event. */
export type BestEffortAuditHandler = (error: unknown, event: AuditEvent) => void | Promise<void>;

/**
 * Records a "used" event best effort: a refusal goes to `onAuditError` and is dropped. The
 * authentication decision does not depend on the event, and the last-use time is written
 * already; a refusal must not fail every request that a token authenticates while the sink is
 * down.
 */
export async function emitBestEffort(
  ctx: Context,
  event: AuditEvent,
  onAuditError: BestEffortAuditHandler | undefined,
): Promise<void> {
  try {
    await ctx.emit(event);
  } catch (error) {
    try {
      await onAuditError?.(error, event);
    } catch {
      // Dropped: the handler is a report channel, not a gate.
    }
  }
}
