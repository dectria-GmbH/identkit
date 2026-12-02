import { z } from "zod";
import { randomInt } from "./bytes.js";

const DIGITS = "0123456789";
/** Crockford base32: the digits and the letters without I, L, O and U. */
const BASE32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/** Longer input is never a code; checked before any work on it. */
const MAX_INPUT_LENGTH = 64;

/**
 * The format of e-mail codes (sign-in and step-up). `base32` is Crockford base32: a typed code
 * may use lower case, spaces and `-`, and `O`, `I` and `L` count as `0`, `1` and `1`.
 */
export const codeFormatSchema = z.discriminatedUnion("alphabet", [
  z.object({ alphabet: z.literal("digits"), length: z.number().int().min(6).max(10) }).strict(),
  z.object({ alphabet: z.literal("base32"), length: z.number().int().min(6).max(12) }).strict(),
]);

export type CodeFormat = z.infer<typeof codeFormatSchema>;

const alphabetOf = (format: CodeFormat) => (format.alphabet === "digits" ? DIGITS : BASE32);

/** A code of the format; each position is drawn uniformly from the alphabet. */
export function randomCode(format: CodeFormat): string {
  const alphabet = alphabetOf(format);
  let code = "";
  for (let i = 0; i < format.length; i += 1) code += alphabet.charAt(randomInt(0, alphabet.length));
  return code;
}

/** A code checker for one format: the form the digest covers, or null for a malformed input. */
export function codeNormalizer(format: CodeFormat): (input: unknown) => string | null {
  const pattern = new RegExp(`^[${alphabetOf(format)}]{${format.length}}$`);
  const canonical =
    format.alphabet === "digits"
      ? (input: string) => input
      : (input: string) =>
          input.toUpperCase().replace(/[\s-]/g, "").replace(/O/g, "0").replace(/[IL]/g, "1");
  return (input) => {
    if (typeof input !== "string" || input.length > MAX_INPUT_LENGTH) return null;
    const code = canonical(input);
    return pattern.test(code) ? code : null;
  };
}
