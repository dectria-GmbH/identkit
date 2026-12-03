import { describe, expect, it } from "vitest";
import { InvalidArgumentError, readSessionToken } from "../src/index.js";
import { randomToken } from "../src/crypto.js";
import { setup } from "./helpers.js";

const NAME = "__Host-session";
const options = { cookieName: NAME };

/** A header source, because `Headers` refuses characters above U+00FF. */
const withCookie = (cookie: string) => ({
  get: (name: string) => (name === "cookie" ? cookie : null),
});

describe("readSessionToken", () => {
  it("reads the token of the named cookie among others", async () => {
    const t = setup();
    const { token } = await t.signIn("person@example.org");
    const headers = withCookie(`theme=light; ${NAME}=${token}; lang=de`);
    const read = readSessionToken(headers, options);
    expect(read).toBe(token);
    expect(await t.ik.sessions.validate(read ?? "")).not.toBeNull();
  });

  it("trims the spaces around a pair and matches the name exactly", () => {
    const token = randomToken();
    expect(readSessionToken(withCookie(`a=1;${NAME}=${token}`), options)).toBe(token);
    expect(readSessionToken(withCookie(`a=1;   ${NAME} = ${token}  ;b=2`), options)).toBe(token);
    expect(readSessionToken(withCookie(`__host-session=${token}`), options)).toBeNull();
    expect(readSessionToken(withCookie(`x${NAME}=${token}`), options)).toBeNull();
    expect(readSessionToken(withCookie(`${NAME}x=${token}`), options)).toBeNull();
  });

  it("answers null without a Cookie header or the cookie, or for a value of another shape", () => {
    const token = randomToken();
    expect(readSessionToken(new Headers(), options)).toBeNull();
    expect(readSessionToken(withCookie("theme=light"), options)).toBeNull();
    expect(readSessionToken(withCookie(`${NAME}=`), options)).toBeNull();
    expect(readSessionToken(withCookie(NAME), options)).toBeNull();
    expect(readSessionToken(withCookie(`${NAME}="${token}"`), options)).toBeNull();
    expect(readSessionToken(withCookie(`${NAME}=${token}x`), options)).toBeNull();
    expect(readSessionToken(withCookie(`${NAME}=${token.slice(1)}`), options)).toBeNull();
    expect(readSessionToken(withCookie(`${NAME}=${token.slice(1)}=`), options)).toBeNull();
  });

  it("rule: a comma in another cookie's value cannot add the session cookie", () => {
    const planted = randomToken();
    // A cookie that a sibling host may set, without the prefix, whose value holds a comma.
    const headers = withCookie(`tracker=x, ${NAME}=${planted}`);
    expect(readSessionToken(headers, options)).toBeNull();
    const real = randomToken();
    expect(
      readSessionToken(withCookie(`tracker=x, ${NAME}=${planted}; ${NAME}=${real}`), options),
    ).toBe(real);
  });

  it("rule: a name that occurs more than once gives null, whatever the values are", () => {
    const first = randomToken();
    const second = randomToken();
    expect(readSessionToken(withCookie(`${NAME}=${first}; ${NAME}=${second}`), options)).toBeNull();
    expect(readSessionToken(withCookie(`${NAME}=${first}; ${NAME}=${first}`), options)).toBeNull();
    expect(readSessionToken(withCookie(`${NAME}=bad; ${NAME}=${second}`), options)).toBeNull();
    expect(readSessionToken(withCookie(`${NAME}=${first}; ${NAME}=bad`), options)).toBeNull();
  });

  it("rule: a name or value padded with a Unicode space is not the cookie", () => {
    const planted = randomToken();
    const real = randomToken();
    for (const space of ["\u00a0", "\ufeff", "\u2003", "\u3000"]) {
      // A look-alike name is another cookie: it neither wins nor blocks the real one.
      expect(readSessionToken(withCookie(`${space}${NAME}=${planted}`), options)).toBeNull();
      expect(readSessionToken(withCookie(`${NAME}${space}=${planted}`), options)).toBeNull();
      expect(
        readSessionToken(withCookie(`${space}${NAME}=${planted}; ${NAME}=${real}`), options),
      ).toBe(real);
      expect(
        readSessionToken(withCookie(`${NAME}=${real}; ${space}${NAME}=${planted}`), options),
      ).toBe(real);
      // A padded value is not token-shaped.
      expect(readSessionToken(withCookie(`${NAME}=${space}${real}`), options)).toBeNull();
      expect(readSessionToken(withCookie(`${NAME}=${real}${space}`), options)).toBeNull();
    }
    // Space and tab around the pair are still stripped.
    expect(readSessionToken(withCookie(`\t${NAME}\t=\t${real}\t`), options)).toBe(real);
  });

  it("reads a long run of spaces inside a name in linear time", () => {
    const started = performance.now();
    expect(readSessionToken(withCookie(`a${" ".repeat(100_000)}b=x`), options)).toBeNull();
    expect(readSessionToken(withCookie(`${NAME}=${" ".repeat(100_000)}x`), options)).toBeNull();
    expect(performance.now() - started).toBeLessThan(250);
  });

  it("answers null if the header source returns no string", () => {
    expect(readSessionToken({ get: () => undefined as unknown as null }, options)).toBeNull();
    expect(readSessionToken({ get: () => 7 as unknown as string }, options)).toBeNull();
  });

  it("takes any object with get, such as a framework's header map", () => {
    const token = randomToken();
    const source = { get: (name: string) => (name === "cookie" ? `${NAME}=${token}` : null) };
    expect(readSessionToken(source, options)).toBe(token);
  });

  it("error: a cookie name outside the RFC 9110 token characters throws", () => {
    const headers = withCookie(`${NAME}=${randomToken()}`);
    for (const cookieName of ["", "a b", "a;b", "a=b", "a,b", 'a"b', "é", 7, undefined]) {
      expect(
        () => readSessionToken(headers, { cookieName } as { cookieName: string }),
        String(cookieName),
      ).toThrow(InvalidArgumentError);
    }
    expect(() => readSessionToken(headers, undefined as unknown as typeof options)).toThrow(
      InvalidArgumentError,
    );
    // Checked before the header is read, so a missing header does not hide a wrong name.
    expect(() => readSessionToken(new Headers(), { cookieName: "a b" })).toThrow(
      InvalidArgumentError,
    );
  });
});
