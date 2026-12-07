/**
 * An e-mail address as the handler compares it: Unicode NFC, trimmed, lowercase. This
 * mirrors `normalizeEmail` of identkit without its validation, so the browser bundle does not
 * pull in the server code.
 */
export function normalizeAddress(email: string): string {
  return email.normalize("NFC").trim().toLowerCase();
}

/** True if the handler treats `a` and `b` as the same address. */
export function sameAddress(a: string, b: string): boolean {
  return normalizeAddress(a) === normalizeAddress(b);
}
