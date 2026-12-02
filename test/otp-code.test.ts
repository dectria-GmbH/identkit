import { describe, expect, it } from "vitest";
import { parseConfig } from "../src/index.js";
import { randomCode, type CodeFormat } from "../src/otp-code.js";
import { setup, testConfig } from "./helpers.js";

const BASE32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

function withCode(code: CodeFormat) {
  return { ...testConfig, emailOtp: { ...testConfig.emailOtp, code } };
}

/** The path of the first issue that `parseConfig` reports, joined with dots. */
function firstIssuePath(config: unknown): string {
  try {
    parseConfig(config);
  } catch (error) {
    const issues = (error as { issues?: { path: PropertyKey[] }[] }).issues ?? [];
    return issues[0]?.path.map(String).join(".") ?? "";
  }
  return "accepted";
}

/** A code as a person may type it: grouped, in lower case, with O for 0 and I or L for 1. */
const typed = (code: string) =>
  `${code.slice(0, 4)} - ${code.slice(4)}`
    .toLowerCase()
    .replace(/0/g, "o")
    .replace(/1/g, (_, offset: number) => (offset % 2 === 0 ? "i" : "l"));

describe("e-mail code format", () => {
  it("rule: code format - mails a code of the configured length and alphabet", async () => {
    for (const code of [
      { alphabet: "digits", length: 8 },
      { alphabet: "digits", length: 10 },
      { alphabet: "base32", length: 12 },
    ] as const) {
      const t = setup({ config: withCode(code) });
      await t.codeFor("person@example.org");
      const pattern = code.alphabet === "digits" ? /^[0-9]+$/ : /^[0-9A-HJKMNP-TV-Z]+$/;
      const mailed = t.mail.last()?.code ?? "";
      expect(mailed).toMatch(pattern);
      expect(mailed).toHaveLength(code.length);
    }
  });

  it("rule: code format - every position covers the whole alphabet", () => {
    const format = { alphabet: "base32", length: 8 } as const;
    const seen = Array.from({ length: format.length }, () => new Set<string>());
    for (let i = 0; i < 2000; i += 1) {
      randomCode(format)
        .split("")
        .forEach((char, position) => seen[position]?.add(char));
    }
    // 2000 draws miss a given character with probability (31/32)^2000, about 3e-28.
    for (const chars of seen) expect([...chars].toSorted().join("")).toBe(BASE32);
  });

  it("error: verifyCode answers invalid for a code of the wrong length, without an attempt", async () => {
    const t = setup();
    const { flowId, code } = await t.codeFor("person@example.org");
    for (const malformed of [code.slice(0, 6), `${code}0`, `${code.slice(0, 7)}A`, ""]) {
      expect(await t.ik.emailSignIn.verifyCode({ flowId, code: malformed })).toEqual({
        status: "failed",
        reason: "invalid",
      });
    }
    // A malformed code never reaches the comparison, so it spends no attempt.
    expect((await t.store.otp.findById(flowId))?.attempts).toBe(0);
    expect((await t.ik.emailSignIn.verifyCode({ flowId, code })).status).toBe("signed_in");
  });

  it("rule: code format - a base32 code verifies in lower case, with spaces and dashes, and with O, I and L", async () => {
    for (let round = 0; round < 3; round += 1) {
      const t = setup({ config: withCode({ alphabet: "base32", length: 8 }) });
      const { flowId, code } = await t.codeFor("person@example.org");
      expect((await t.ik.emailSignIn.verifyCode({ flowId, code: typed(code) })).status).toBe(
        "signed_in",
      );
    }
  });

  it("error: verifyCode answers invalid for a base32 code with a character outside the alphabet", async () => {
    const t = setup({ config: withCode({ alphabet: "base32", length: 8 }) });
    const { flowId, code } = await t.codeFor("person@example.org");
    for (const malformed of [`${code.slice(0, 7)}U`, `${code.slice(0, 7)}*`, `${code}\u0000`]) {
      expect(await t.ik.emailSignIn.verifyCode({ flowId, code: malformed })).toEqual({
        status: "failed",
        reason: "invalid",
      });
    }
    expect((await t.store.otp.findById(flowId))?.attempts).toBe(0);
  });

  it("error: config refuses a code format outside its bounds and names the key", () => {
    for (const code of [
      { alphabet: "digits", length: 5 },
      { alphabet: "digits", length: 11 },
      { alphabet: "base32", length: 5 },
      { alphabet: "base32", length: 13 },
      { alphabet: "digits", length: 6.5 },
    ]) {
      expect(firstIssuePath(withCode(code as CodeFormat)), JSON.stringify(code)).toBe(
        "emailOtp.code.length",
      );
    }
    expect(firstIssuePath(withCode({ alphabet: "hex", length: 8 } as never))).toBe(
      "emailOtp.code.alphabet",
    );
    const { code: _, ...withoutCode } = testConfig.emailOtp;
    expect(firstIssuePath({ ...testConfig, emailOtp: withoutCode })).toBe("emailOtp.code");
  });
});
