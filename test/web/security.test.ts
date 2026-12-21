import type { PasskeyRequestOptions } from "../../src/index.js";
import { describe, expect, it } from "vitest";
import { AUTH_ROUTES, DEFAULT_COOKIE_NAMES } from "../../src/web/index.js";
import { basePolicy, fixture, type Fixture, type FixtureOptions, type Seen } from "./fixture.js";
import { recordCalls, USER_CALLS } from "./recorder.js";

const EMAIL = "person@example.com";
const POST_PATHS = Object.entries(AUTH_ROUTES)
  .filter(([name]) => name !== "session" && name !== "oidcCallback")
  .map(([, path]) => path);

/** Runs every flow of the handler once, so a test can scan all responses and calls. */
async function runEveryFlow(f: Fixture): Promise<void> {
  const b = await f.signedIn(EMAIL);
  await f.registerPasskey(b);

  f.clock.advanceSeconds(31); // past the resend cooldown of the first code
  const stepUp = f.browser();
  await stepUp.post("/email/request", { email: EMAIL });
  await stepUp.post("/email/verify", { code: f.codeFor(EMAIL) });
  const second = await stepUp.post("/second-factor/passkey/options", {});
  const request = (second.body as { options: PasskeyRequestOptions }).options;
  await stepUp.post("/second-factor/passkey/verify", { response: f.authenticator.assert(request) });
  f.clock.advanceSeconds(31);
  await stepUp.post("/step-up/email/request", {});
  await stepUp.post("/step-up/email/verify", { code: f.codeFor(EMAIL) });
  const passkeyStepUp = await stepUp.post("/step-up/passkey/options", {});
  const stepUpRequest = (passkeyStepUp.body as { options: PasskeyRequestOptions }).options;
  await stepUp.post("/step-up/passkey/verify", { response: f.authenticator.assert(stepUpRequest) });

  const passkey = f.browser();
  const options = await passkey.post("/passkey/sign-in/options", {});
  const signIn = (options.body as { options: PasskeyRequestOptions }).options;
  await passkey.post("/passkey/sign-in/verify", { response: f.authenticator.assert(signIn) });
  await passkey.get("/session");

  const link = f.browser();
  await link.post("/link/request", { email: "other@example.com" });
  const token = f.mail.links.at(-1)?.token ?? "";
  await link.post("/link/inspect", { token });
  await link.post("/link/redeem", { token });

  const oidc = f.browser();
  const begun = await oidc.post("/oidc/begin", { provider: "google" });
  const { authorizationUrl } = begun.body as { authorizationUrl: string };
  const params = await f.google.authorize(authorizationUrl, {
    sub: "2002",
    email: "third@example.com",
    email_verified: true,
    hd: "example.com",
  });
  await oidc.get(`/oidc/callback?${params.toString()}`);

  await b.post("/sign-out", {});
  await stepUp.post("/sign-out", {});

  // Every step succeeded, so the scans below cover the real flows, not error answers.
  const failed = f.seen.filter((seen) => seen.status >= 400).map((seen) => seen.text);
  expect(failed).toEqual([]);
  expect(f.seen.length).toBeGreaterThan(20);
}

async function recordedFixture(options: FixtureOptions = {}) {
  const recorder = recordCalls();
  const f = await fixture({ ...options, wrap: recorder.wrap });
  return { f, recorder };
}

describe("Origin check", () => {
  it("refuses a foreign or missing Origin on every POST before any identkit call", async () => {
    const { f, recorder } = await recordedFixture();
    const b = await f.signedIn(EMAIL);
    recorder.calls.length = 0;
    for (const path of POST_PATHS) {
      for (const origin of ["https://evil.example", "null", null]) {
        const seen = await b.post(path, {}, { origin });
        expect(seen.status, `${path} from ${String(origin)}`).toBe(403);
        expect(seen.body).toEqual({ error: "invalid_origin" });
        expect(seen.setCookies).toEqual([]);
      }
    }
    expect(recorder.calls).toEqual([]);
    expect(f.mail.sent).toHaveLength(1);
  });

  it("refuses a request with another method than GET or POST from a foreign Origin", async () => {
    const f = await fixture();
    const seen = await f.browser().send("DELETE", "/session", { origin: "https://evil.example" });
    expect(seen.status).toBe(403);
  });
});

describe("no effect on GET", () => {
  it("answers 405 on GET for every POST route and calls identkit not at all", async () => {
    const { f, recorder } = await recordedFixture();
    const b = f.browser();
    await b.post("/link/request", { email: EMAIL });
    const token = f.mail.links.at(-1)?.token ?? "";
    recorder.calls.length = 0;

    for (const path of POST_PATHS) {
      const seen = await b.get(`${path}?token=${token}&email=${EMAIL}`);
      expect(seen.status, path).toBe(405);
      expect(seen.setCookies).toEqual([]);
    }
    expect(recorder.calls).toEqual([]);

    const redeemed = await b.post("/link/redeem", { token });
    expect(redeemed.status).toBe(200);
  });
});

describe("cookies", () => {
  it("sets every cookie as __Host- with Path=/, Secure, HttpOnly and SameSite=Lax", async () => {
    const f = await fixture();
    await runEveryFlow(f);
    const cookies = f.seen.flatMap((seen) => seen.setCookies);
    const names = new Set(cookies.map((cookie) => cookie.slice(0, cookie.indexOf("="))));
    expect(names).toEqual(new Set(Object.values(DEFAULT_COOKIE_NAMES)));
    for (const cookie of cookies) {
      const attributes = cookie.split("; ").slice(1);
      expect(cookie).toMatch(/^__Host-/);
      expect(attributes).toEqual(
        expect.arrayContaining(["Path=/", "Secure", "HttpOnly", "SameSite=Lax"]),
      );
      expect(attributes.some((attribute) => /^domain=/i.test(attribute))).toBe(false);
    }
  });
});

describe("no secret in a response", () => {
  it("puts no session or pending token, flow id or transaction into a response", async () => {
    const { f, recorder } = await recordedFixture();
    await runEveryFlow(f);
    expect(recorder.secrets.size).toBeGreaterThan(8);
    for (const seen of f.seen) {
      const exposed = [seen.text, seen.headers.get("location") ?? ""].join("\n");
      for (const secret of recorder.secrets) expect(exposed).not.toContain(secret);
    }
  });
});

describe("enumeration", () => {
  const known = "known@example.com";
  const unknown = "nobody@example.com";

  async function requestBoth(path: string) {
    const f = await fixture({ policy: { ...basePolicy, signInMailRecipients: "known" } });
    await f.identkit.accounts.create({ email: known });
    const forKnown = await f.browser().post(path, { email: known });
    const forUnknown = await f.browser().post(path, { email: unknown });
    return { f, forKnown, forUnknown };
  }

  /** Cookie names and attributes, without the values. */
  const cookieShape = (seen: Seen) =>
    seen.setCookies.map((cookie) => cookie.replace(/=[^;]*/, "="));

  it.each(["/email/request", "/link/request"])(
    "answers %s for a known and an unknown address alike",
    async (path) => {
      const { f, forKnown, forUnknown } = await requestBoth(path);
      expect(forUnknown.status).toBe(forKnown.status);
      expect(forUnknown.text).toBe(forKnown.text);
      expect(cookieShape(forUnknown)).toEqual(cookieShape(forKnown));
      expect(f.mail.sent.map((m) => m.to).concat(f.mail.links.map((m) => m.to))).toEqual([known]);
    },
  );
});

describe("administrative calls", () => {
  it("never calls identkit outside the sign-in flows", async () => {
    const { f, recorder } = await recordedFixture();
    await runEveryFlow(f);
    const b = await f.signedIn("admin@example.com");
    const probes = [
      "/accounts",
      "/accounts/create",
      "/passkeys/list",
      "/passkeys/revoke",
      "/sessions/revoke-all",
      "/api-tokens",
      "/invitations",
      "/totp/revoke",
      "/../accounts",
      "/session/",
    ];
    for (const path of probes) {
      const post = await b.post(path, { accountId: "a", email: EMAIL });
      const get = await b.get(path);
      expect(post.status, path).toBe(404);
      expect(get.status, path).toBe(404);
    }
    const outside = recorder.calls.filter((call) => !USER_CALLS.has(call));
    expect(recorder.calls.length).toBeGreaterThan(20);
    expect(outside).toEqual([]);
  });
});

describe("body size", () => {
  it("answers 413 above the cap with or without Content-Length, before identkit runs", async () => {
    const { f, recorder } = await recordedFixture({ handler: { maxBodyBytes: 1024 } });
    const big = JSON.stringify({ email: `${"a".repeat(2000)}@example.com` });

    const declared = await f.browser().send("POST", "/email/request", {
      body: big,
      headers: { "content-length": String(big.length) },
    });
    expect(declared.status).toBe(413);
    expect(declared.body).toEqual({ error: "payload_too_large" });

    const encoder = new TextEncoder();
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        for (let i = 0; i < 8; i += 1)
          controller.enqueue(encoder.encode(big.slice(i * 300, (i + 1) * 300)));
        controller.close();
      },
    });
    // A streamed body has no Content-Length. Node needs `duplex`; the DOM types lack it.
    const init: RequestInit & { duplex: "half" } = {
      method: "POST",
      headers: { origin: "https://portal.example", "content-type": "application/json" },
      body: stream,
      duplex: "half",
    };
    const streamed = new Request("https://portal.example/api/auth/email/request", init);
    expect(streamed.headers.has("content-length")).toBe(false);
    const response = await f.handler(streamed);
    expect(response.status).toBe(413);
    expect(recorder.calls).toEqual([]);
    expect(f.mail.sent).toEqual([]);
  });

  it("answers 400 for a body that fails the schema and 415 for another content type", async () => {
    const f = await fixture();
    const b = f.browser();
    const invalid = await b.post("/email/request", { email: 42 });
    expect(invalid.status).toBe(400);
    expect(invalid.body).toEqual({ error: "invalid_request" });
    const text = await b.send("POST", "/email/request", {
      body: "email=a@example.com",
      headers: { "content-type": "application/x-www-form-urlencoded" },
    });
    expect(text.status).toBe(415);
  });
});

describe("429", () => {
  const SHAPE = /^\{"error":"rate_limited","retryAfter":\d+\}$/;

  function expectLimited(seen: Seen) {
    expect(seen.status).toBe(429);
    expect(seen.text).toMatch(SHAPE);
    expect(seen.headers.get("retry-after")).toBe(
      String((seen.body as { retryAfter: number }).retryAfter),
    );
  }

  it("has one shape for the cooldown, the client send limit and the host limit", async () => {
    const f = await fixture({
      sendLimits: {
        perClient: { max: 2, windowSeconds: 900 },
        perAddress: null,
        perAddressClient: null,
      },
      handler: {
        rateLimit: ({ route }) => (route === "emailVerify" ? { retryAfterSeconds: 42 } : null),
      },
    });
    const b = f.browser();
    await b.post("/email/request", { email: "one@example.com" });
    const cooldown = await b.post("/email/request", { email: "one@example.com" });
    expectLimited(cooldown);

    await b.post("/email/request", { email: "two@example.com" });
    const clientLimit = await b.post("/email/request", { email: "three@example.com" });
    expectLimited(clientLimit);

    const host = await b.post("/email/verify", { code: "12345678" });
    expectLimited(host);
    expect(host.body).toEqual({ error: "rate_limited", retryAfter: 42 });
  });
});
