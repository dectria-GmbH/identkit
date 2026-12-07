import { normalizeEmail } from "../../src/index.js";
import { describe, expect, it } from "vitest";
import { normalizeAddress, sameAddress } from "../../src/react/address.js";

// "e" plus a combining acute accent, and the same letter as one code point.
const DECOMPOSED = "résumé@example.com";
const COMPOSED = "résumé@example.com";

describe("normalizeAddress", () => {
  it.each([
    "person@example.com",
    " Person@Example.COM ",
    "\tPERSON@EXAMPLE.COM\n",
    "First.Last+Tag@Sub.Example.ORG",
  ])("matches the normalization of identkit for %j", (input) => {
    expect(normalizeAddress(input)).toBe(normalizeEmail(input));
  });

  // identkit refuses a non-ASCII address, so this case has no identkit value to compare.
  it("treats spellings that differ only in Unicode form and case as one address", () => {
    expect(sameAddress(DECOMPOSED, ` ${COMPOSED.toUpperCase()}`)).toBe(true);
    expect(sameAddress("person@example.com", "other@example.com")).toBe(false);
  });
});
