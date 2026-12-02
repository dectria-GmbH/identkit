import { randomId, randomToken } from "./crypto.js";

/**
 * The wire format of tokens that point to one row: `<id>.<secret>`. The id (22 base64url
 * characters) finds the row by its primary key; the secret (43 base64url characters, 256 bits)
 * proves the token. Ids are not secret: a caller compares the secret before it uses the row.
 */
const ID_TOKEN = /^([A-Za-z0-9_-]{22})\.([A-Za-z0-9_-]{43})$/;

export interface IdToken {
  id: string;
  secret: string;
  /** What the mail carries. */
  token: string;
}

/** A new token for the row `id` (default: a new id). */
export function newIdToken(id: string = randomId()): IdToken {
  const secret = randomToken();
  return { id, secret, token: `${id}.${secret}` };
}

/** The id and the secret of a token in the wire format, or null for any other value. */
export function parseIdToken(value: unknown): { id: string; secret: string } | null {
  if (typeof value !== "string") return null;
  const match = ID_TOKEN.exec(value);
  const [, id, secret] = match ?? [];
  return id !== undefined && secret !== undefined ? { id, secret } : null;
}
