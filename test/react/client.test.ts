import { AUTH_ROUTES } from "../../src/web/contract.js";
import { describe, expect, it, vi } from "vitest";
import { createAuthClient } from "../../src/react/index.js";
import { basePolicy, fixture, ORIGIN, secretsOf, type Fixture } from "./harness.js";

const EMAIL = "person@example.com";

/** Fails the test if a secret of the fixture is in `value`. */
function expectNoSecret(f: Fixture, value: unknown) {
  const json = JSON.stringify(value);
  const { substrings, values } = secretsOf(f);
  for (const secret of substrings) expect(json).not.toContain(secret);
  for (const code of values) expect(json).not.toContain(JSON.stringify(code));
}

describe("client contract", () => {
  it("has one method for every route that a browser calls", async () => {
    const f = await fixture();
    const { client } = f.page();
    const browserRoutes = Object.keys(AUTH_ROUTES).filter((name) => name !== "oidcCallback");
    for (const name of browserRoutes) {
      expect(typeof (client as unknown as Record<string, unknown>)[name], name).toBe("function");
    }
  });

  it("signs in by e-mail code and reads the session", async () => {
    const f = await fixture();
    const { client } = f.page();

    const sent = await client.emailRequest({ email: EMAIL });
    expect(sent).toEqual({
      ok: true,
      data: {
        status: "code_sent",
        expiresAt: "2030-01-01T00:10:00.000Z",
        resendAfter: "2030-01-01T00:00:30.000Z",
      },
    });
    const verified = await client.emailVerify({ code: f.codeFor(EMAIL) });
    if (!verified.ok || verified.data.status !== "signed_in") throw new Error("not signed in");
    expect(verified.data.session.authMethods).toEqual(["email_otp"]);

    const session = await client.session();
    expect(session).toEqual({ ok: true, data: verified.data });
    expectNoSecret(f, [sent, verified, session]);
  });

  it("maps error answers to codes with their status", async () => {
    const f = await fixture();
    const { client } = f.page();
    expect(await client.emailVerify({ code: "12345678" })).toEqual({
      ok: false,
      error: { code: "expired", status: 400 },
    });
    expect(await client.stepUpEmailRequest()).toEqual({
      ok: false,
      error: { code: "no_session", status: 401 },
    });
    await client.emailRequest({ email: EMAIL });
    const wrong = f.codeFor(EMAIL) === "00000000" ? "11111111" : "00000000";
    expect(await client.emailVerify({ code: wrong })).toEqual({
      ok: false,
      error: { code: "invalid_code", status: 400 },
    });
  });

  it("maps a 429 to rate_limited with retryAfter", async () => {
    const f = await fixture();
    const { client } = f.page();
    await client.emailRequest({ email: EMAIL });
    expect(await client.emailRequest({ email: EMAIL })).toEqual({
      ok: false,
      error: { code: "rate_limited", status: 429, retryAfter: 300 },
    });
  });

  it("reads retryAfter from the header of a 429 without the contract's body", async () => {
    const proxy = () =>
      Promise.resolve(new Response("slow down", { status: 429, headers: { "retry-after": "17" } }));
    const client = createAuthClient({ fetch: proxy });
    expect(await client.session()).toEqual({
      ok: false,
      error: { code: "rate_limited", status: 429, retryAfter: 17 },
    });
    const bare = createAuthClient({
      fetch: () => Promise.resolve(new Response(null, { status: 429 })),
    });
    expect(await bare.session()).toEqual({
      ok: false,
      error: { code: "rate_limited", status: 429, retryAfter: null },
    });
  });

  it("reads flowEnded only as true in the rate_limited body of a 429", async () => {
    const answer = (body: object, status: number) =>
      createAuthClient({ fetch: () => Promise.resolve(Response.json(body, { status })) });
    const limited = { code: "rate_limited", status: 429, retryAfter: 300 };
    const ended = { error: "rate_limited", retryAfter: 300, flowEnded: true };
    expect(await answer(ended, 429).session()).toEqual({
      ok: false,
      error: { ...limited, flowEnded: true },
    });
    for (const [body, status] of [
      [ended, 400],
      [{ retryAfter: 300, flowEnded: true }, 429],
      [{ ...ended, flowEnded: "true" }, 429],
      [{ ...ended, flowEnded: 1 }, 429],
    ] as const) {
      expect(await answer(body, status).session()).toEqual({ ok: false, error: limited });
    }
  });

  it("answers the same for a known and an unknown address", async () => {
    const f = await fixture({ policy: { ...basePolicy, signInMailRecipients: "known" } });
    await f.identkit.accounts.create({ email: "known@example.com" });
    for (const route of ["emailRequest", "linkRequest"] as const) {
      const known = await f.page().client[route]({ email: "known@example.com" });
      const unknown = await f.page().client[route]({ email: "nobody@example.com" });
      expect(unknown).toEqual(known);
    }
  });

  it("answers network_error, unexpected_response and aborted without throwing", async () => {
    const offline = createAuthClient({ fetch: () => Promise.reject(new TypeError("offline")) });
    expect(await offline.signOut()).toEqual({ ok: false, error: { code: "network_error" } });

    const html = createAuthClient({
      fetch: () => Promise.resolve(new Response("<html></html>", { status: 502 })),
    });
    expect(await html.session()).toEqual({
      ok: false,
      error: { code: "unexpected_response", status: 502 },
    });

    const wrongShape = createAuthClient({
      fetch: () => Promise.resolve(Response.json({ status: "signed_in" })),
    });
    expect(await wrongShape.session()).toEqual({
      ok: false,
      error: { code: "unexpected_response", status: 200 },
    });

    const f = await fixture();
    const { client } = f.page();
    const controller = new AbortController();
    controller.abort();
    expect(await client.session({ signal: controller.signal })).toEqual({
      ok: false,
      error: { code: "aborted" },
    });
  });

  it("sends cookies only to its own origin and never caches", async () => {
    const f = await fixture();
    const page = await f.signedInPage(EMAIL);
    await page.client.session();
    await page.client.signOut();
    expect(page.browser.requests.length).toBeGreaterThan(0);
    for (const { init } of page.browser.requests) {
      expect(init.credentials).toBe("same-origin");
      expect(init.cache).toBe("no-store");
      expect(init.redirect).toBe("error");
    }
  });

  it("refuses a base URL on another origin", () => {
    expect(() => createAuthClient({ baseUrl: "https://other.example/api/auth" })).toThrow(
      TypeError,
    );
    expect(() => createAuthClient({ baseUrl: "//other.example/api/auth" })).toThrow(TypeError);
    expect(() => createAuthClient({ baseUrl: "api/auth" })).toThrow(TypeError);
    expect(() => createAuthClient({ baseUrl: `${ORIGIN}/api/auth/` })).not.toThrow();
    expect(() => createAuthClient({ baseUrl: "/" })).not.toThrow();
  });

  it("sends to the page origin even with a <base href> on another origin", async () => {
    const base = document.createElement("base");
    base.href = "https://other.example/";
    document.head.append(base);
    try {
      const f = await fixture();
      const page = f.page();
      await page.client.session();
      const sent = page.browser.requests.at(-1)?.url ?? "";
      expect(sent.startsWith(`${ORIGIN}/api/auth/`)).toBe(true);
    } finally {
      base.remove();
    }
    expect(() =>
      createAuthClient({ baseUrl: `https://user:pw@${new URL(ORIGIN).host}/api` }),
    ).toThrow(TypeError);
  });

  it("refuses a page with an opaque origin", () => {
    vi.stubGlobal("location", { origin: "null" });
    try {
      expect(() => createAuthClient()).toThrow(/needs a page with an origin/);
    } finally {
      vi.unstubAllGlobals();
    }
    expect(() => createAuthClient()).not.toThrow();
  });

  it("refuses a base URL that a URL parser would read as another origin", () => {
    for (const baseUrl of [
      "/\\other.example/api",
      "\\\\other.example/api",
      "/\t/other.example/api",
      "/\n/other.example/api",
      "/api/auth?next=x",
      "/api/auth#x",
      `blob:${ORIGIN}/api`,
      `data:text/plain,${ORIGIN}/api`,
    ]) {
      expect(() => createAuthClient({ baseUrl }), baseUrl).toThrow(TypeError);
    }
  });

  it("answers unexpected_response when a mail request answers with the other mail", async () => {
    const answer = (status: string) =>
      createAuthClient({
        fetch: () =>
          Promise.resolve(
            Response.json({
              status,
              expiresAt: "2030-01-01T00:10:00.000Z",
              resendAfter: "2030-01-01T00:00:30.000Z",
            }),
          ),
      });
    const unexpected = { ok: false, error: { code: "unexpected_response", status: 200 } };
    expect(await answer("link_sent").emailRequest({ email: EMAIL })).toEqual(unexpected);
    expect(await answer("link_sent").stepUpEmailRequest()).toEqual(unexpected);
    expect(await answer("code_sent").linkRequest({ email: EMAIL })).toEqual(unexpected);
    expect((await answer("code_sent").emailRequest({ email: EMAIL })).ok).toBe(true);
    expect((await answer("link_sent").linkRequest({ email: EMAIL })).ok).toBe(true);
  });

  it("puts a time of the handler on the page clock by the Date header", async () => {
    const server = Date.parse("2030-01-01T00:00:00.000Z");
    let date: string | null = new Date(server).toUTCString();
    const client = createAuthClient({
      fetch: () =>
        Promise.resolve(
          Response.json({ status: "signed_out" }, { headers: date === null ? {} : { date } }),
        ),
      now: () => server + 60_000,
    });
    // Before any answer the offset is 0.
    expect(client.clientTime("2030-01-01T00:00:30.000Z")).toBe(server + 30_000);
    await client.session();
    expect(client.clientTime("2030-01-01T00:00:30.000Z")).toBe(server + 90_000);
    expect(client.clientTime("not a time")).toBeNull();
    // An answer without the header keeps the last offset.
    date = null;
    await client.session();
    expect(client.clientTime("2030-01-01T00:00:30.000Z")).toBe(server + 90_000);
    // So does a header more than 24 hours off, or one that does not parse.
    for (const odd of [
      "Fri, 01 Jan 2100 00:00:00 GMT",
      "Thu, 01 Jan 1970 00:00:00 GMT",
      "0",
      "1",
      "garbage",
    ]) {
      date = odd;
      await client.session();
      expect(client.clientTime("2030-01-01T00:00:30.000Z"), odd).toBe(server + 90_000);
    }
  });

  it("drops fields that the contract does not name, such as a token", async () => {
    const f = await fixture({
      tamper: async (response, request) => {
        const body: unknown = await response.json();
        const cookie = request.headers.get("cookie") ?? "";
        const leaked = { token: `leaked-${cookie}`, pendingToken: "leaked-pending" };
        const json: Record<string, unknown> = { ...(body as object), ...leaked };
        if (typeof json.session === "object" && json.session !== null) {
          json.session = { ...json.session, ...leaked };
        }
        return Response.json(json, { status: response.status, headers: response.headers });
      },
    });
    const page = await f.signedInPage(EMAIL);
    const session = await page.client.session();
    expect(session.ok).toBe(true);
    expect(JSON.stringify(session)).not.toContain("leaked");
  });
});

describe("routes", () => {
  it("covers links, passkeys, the second factor, step-up, OIDC and sign-out", async () => {
    const f = await fixture();
    const page = await f.signedInPage(EMAIL);
    const { client } = page;

    // Passkey enrolment by session, then sign-in with it on a new page.
    const creation = await client.passkeyRegisterOptions({});
    if (!creation.ok) throw new Error(creation.error.code);
    const registered = await client.passkeyRegisterVerify({
      response: f.authenticator.register(creation.data.options),
    });
    expect(registered).toEqual({
      ok: true,
      data: { status: "registered", credentialId: expect.any(String) },
    });

    const other = f.page().client;
    const request = await other.passkeySignInOptions();
    if (!request.ok) throw new Error(request.error.code);
    const signedIn = await other.passkeySignInVerify({
      response: f.authenticator.assert(request.data.options),
    });
    expect(signedIn.ok && signedIn.data.status).toBe("signed_in");

    // Step-up by passkey.
    const stepUp = await client.stepUpPasskeyOptions();
    if (!stepUp.ok) throw new Error(stepUp.error.code);
    const granted = await client.stepUpPasskeyVerify({
      response: f.authenticator.assert(stepUp.data.options),
    });
    expect(granted.ok && granted.data.session.stepUp?.method).toBe("passkey");

    // Sign-in link.
    const linkPage = f.page().client;
    f.clock.advanceSeconds(31);
    expect((await linkPage.linkRequest({ email: EMAIL })).ok).toBe(true);
    const token = f.mail.links.at(-1)?.token ?? "";
    expect(await linkPage.linkInspect({ token })).toEqual({
      ok: true,
      data: { status: "valid", email: EMAIL, expiresAt: "2030-01-01T00:10:31.000Z" },
    });
    const redeemed = await linkPage.linkRedeem({ token });
    // The account has a passkey now, so the link is the first of two factors.
    expect(redeemed).toEqual({
      ok: true,
      data: {
        status: "second_factor_required",
        methods: ["passkey"],
        expiresAt: expect.any(String),
      },
    });
    const second = await linkPage.secondFactorPasskeyOptions();
    if (!second.ok) throw new Error(second.error.code);
    const done = await linkPage.secondFactorPasskeyVerify({
      response: f.authenticator.assert(second.data.options),
    });
    expect(done.ok && done.data.status).toBe("signed_in");
    expect(await linkPage.linkInspect({ token })).toEqual({
      ok: true,
      data: { status: "invalid" },
    });

    // OpenID Connect begins with an https URL of the provider.
    const begun = await f.page().client.oidcBegin({ provider: "google" });
    expect(begun.ok && new URL(begun.data.authorizationUrl).protocol).toBe("https:");

    // Sign-out ends the session.
    expect(await client.signOut()).toEqual({ ok: true, data: { status: "signed_out" } });
    expect(await client.session()).toEqual({ ok: true, data: { status: "signed_out" } });
  });

  it("registers a passkey by enrollment token and keeps the token out of results", async () => {
    const f = await fixture();
    const owner = await f.signedInPage(EMAIL);
    const session = await owner.client.session();
    if (!session.ok || session.data.status !== "signed_in") throw new Error("no session");
    const { token } = await f.identkit.passkeys.issueEnrollmentToken(
      session.data.session.accountId,
    );
    f.extraSecrets.substrings.push(token);

    const { client } = f.page();
    const options = await client.passkeyRegisterOptions({ enrollmentToken: token });
    if (!options.ok) throw new Error(options.error.code);
    const done = await client.passkeyRegisterVerify({
      enrollmentToken: token,
      response: f.authenticator.register(options.data.options),
    });
    expect(done.ok).toBe(true);
    expectNoSecret(f, [options, done]);
  });

  it("signs in with TOTP as the second factor and steps up with TOTP", async () => {
    const f = await fixture();
    const enrolled = await f.signedInPage(EMAIL);
    const secret = await f.enrolTotp(enrolled);
    f.clock.advanceSeconds(60);

    const { client } = f.page();
    await client.emailRequest({ email: EMAIL });
    const first = await client.emailVerify({ code: f.codeFor(EMAIL) });
    expect(first.ok && first.data.status).toBe("second_factor_required");
    const second = await client.secondFactorTotp({ code: f.totpCode(secret) });
    expect(second.ok && second.data.status).toBe("signed_in");

    f.clock.advanceSeconds(30);
    const stepUp = await client.stepUpTotp({ code: f.totpCode(secret) });
    expect(stepUp.ok && stepUp.data.session.stepUp?.method).toBe("totp");
    expectNoSecret(f, [first, second, stepUp]);
  });
});
