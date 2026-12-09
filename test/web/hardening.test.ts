import type { Identkit, PasskeyRequestOptions } from "../../src/index.js";
import { describe, expect, it } from "vitest";
import {
  DEFAULT_COOKIE_NAMES,
  SessionRevokeFailed,
  type ErrorRequest,
} from "../../src/web/index.js";
import { identkitLimited, RETRY_AFTER_STEPS } from "../../src/web/http.js";
import { BASE, basePolicy, fixture, ORIGIN, type FixtureOptions } from "./fixture.js";
import { recordCalls } from "./recorder.js";

const COOKIES = DEFAULT_COOKIE_NAMES;
const EMAIL = "person@example.com";

async function recordedFixture(options: FixtureOptions = {}) {
  const recorder = recordCalls();
  const f = await fixture({ ...options, wrap: recorder.wrap });
  return { f, recorder };
}

/** A POST with a Cookie header that the test writes itself, as a browser or a proxy might send. */
async function postWithCookie(
  f: Awaited<ReturnType<typeof fixture>>,
  path: string,
  cookie: string,
  body: unknown,
): Promise<{ status: number; body: unknown }> {
  const response = await f.handler(
    new Request(`${BASE}${path}`, {
      method: "POST",
      headers: { origin: ORIGIN, "content-type": "application/json", cookie },
      body: JSON.stringify(body),
    }),
  );
  return { status: response.status, body: await response.json() };
}

const SHAPED_ASSERTION = {
  id: "a",
  rawId: "a",
  type: "public-key",
  response: { clientDataJSON: "", authenticatorData: "", signature: "" },
  clientExtensionResults: {},
};

describe("unknown body keys", () => {
  const BODIES: [string, unknown][] = [
    ["/email/request", { email: EMAIL }],
    ["/email/verify", { code: "12345678" }],
    ["/link/request", { email: EMAIL }],
    ["/link/inspect", { token: "t" }],
    ["/link/redeem", { token: "t" }],
    ["/passkey/sign-in/options", {}],
    ["/passkey/sign-in/verify", { response: SHAPED_ASSERTION }],
    ["/second-factor/passkey/options", {}],
    ["/second-factor/passkey/verify", { response: SHAPED_ASSERTION }],
    ["/second-factor/totp", { code: "123456" }],
    ["/passkey/register/options", { enrollmentToken: "t" }],
    ["/step-up/email/request", {}],
    ["/step-up/email/verify", { code: "12345678" }],
    ["/step-up/passkey/options", {}],
    ["/step-up/passkey/verify", { response: SHAPED_ASSERTION }],
    ["/step-up/totp", { code: "123456" }],
    ["/oidc/begin", { provider: "google" }],
    ["/sign-out", {}],
  ];

  it.each(BODIES)("refuses an unknown key on %s before any identkit call", async (path, body) => {
    const { f, recorder } = await recordedFixture();
    const b = await f.signedIn(EMAIL);
    recorder.calls.length = 0;
    const seen = await b.post(path, { ...(body as object), extra: 1 });
    expect(seen.status).toBe(400);
    expect(seen.body).toEqual({ error: "invalid_request" });
    expect(recorder.calls).toEqual([]);
  });

  it("refuses the British spelling of the enrollment token", async () => {
    const { f, recorder } = await recordedFixture();
    const seen = await f.browser().post("/passkey/register/options", { enrolmentToken: "t" });
    expect(seen.status).toBe(400);
    expect(recorder.calls).toEqual([]);
  });

  it("keeps the WebAuthn response open for fields that an authenticator adds", async () => {
    const f = await fixture();
    const b = await f.signedIn(EMAIL);
    const start = await b.post("/passkey/register/options", {});
    const creation = (start.body as { options: Parameters<typeof f.authenticator.register>[0] })
      .options;
    const response = { ...f.authenticator.register(creation), futureField: "x" };
    const done = await b.post("/passkey/register/verify", { response });
    expect(done.status).toBe(200);
  });
});

describe("retryAfter steps", () => {
  it.each([
    [1, 300],
    [30, 300],
    [300, 300],
    [301, 900],
    [3600, 3600],
    [5000, 86_400],
    [10_000_000, 86_400],
  ])("rounds %s seconds up to %s", (seconds, step) => {
    expect(identkitLimited(seconds).retryAfter).toBe(step);
  });

  it("answers a resend cooldown of 30 seconds with the same value as a lockout", async () => {
    const f = await fixture();
    const b = f.browser();
    await b.post("/email/request", { email: EMAIL });
    const cooldown = await b.post("/email/request", { email: EMAIL });
    expect(cooldown.status).toBe(429);
    const { retryAfter } = cooldown.body as { retryAfter: number };
    expect(RETRY_AFTER_STEPS).toContain(retryAfter);
    expect(retryAfter).toBe(identkitLimited(300).retryAfter);
  });
});

describe("GET /session", () => {
  const sessionGet =
    (b: Awaited<ReturnType<Awaited<ReturnType<typeof fixture>>["signedIn"]>>) =>
    (headers: Record<string, string>, origin: string | null = null) =>
      b.send("GET", "/session", { headers, origin });

  it.each([
    ["Sec-Fetch-Site cross-site", { "sec-fetch-site": "cross-site" }, null],
    ["Sec-Fetch-Site same-site", { "sec-fetch-site": "same-site" }, null],
    ["Sec-Fetch-Site none", { "sec-fetch-site": "none" }, null],
    ["a foreign Origin without Sec-Fetch-Site", {}, "https://evil.example"],
    ["an Origin of null without Sec-Fetch-Site", {}, "null"],
  ])("refuses %s without a validate call", async (_label, headers, origin) => {
    const { f, recorder } = await recordedFixture();
    const get = sessionGet(await f.signedIn(EMAIL));
    recorder.calls.length = 0;
    const seen = await get(headers, origin);
    expect(seen.status).toBe(403);
    expect(seen.body).toEqual({ error: "invalid_origin" });
    expect(seen.setCookies).toEqual([]);
    expect(recorder.calls).toEqual([]);
  });

  it.each([
    ["Sec-Fetch-Site same-origin", { "sec-fetch-site": "same-origin" }, null],
    ["an allowed Origin", {}, "https://portal.example"],
    ["neither header (an older browser or a server)", {}, null],
  ])("answers for %s", async (_label, headers, origin) => {
    const f = await fixture();
    const seen = await sessionGet(await f.signedIn(EMAIL))(headers, origin);
    expect(seen.status).toBe(200);
    expect((seen.body as { status: string }).status).toBe("signed_in");
  });

  it("lets Sec-Fetch-Site decide over a present Origin", async () => {
    const f = await fixture();
    const get = sessionGet(await f.signedIn(EMAIL));
    const seen = await get({ "sec-fetch-site": "cross-site" }, "https://portal.example");
    expect(seen.status).toBe(403);
  });

  it("answers signed_out for a stale token and sets no cookie", async () => {
    const f = await fixture();
    const b = await f.signedIn(EMAIL);
    const token = b.jar.get(COOKIES.session) ?? "";
    await f.identkit.sessions.revoke(token);
    const stale = await b.get("/session");
    expect(stale.body).toEqual({ status: "signed_out" });
    expect(stale.setCookies).toEqual([]);
  });
});

describe("onError", () => {
  it("passes only the method and path of the request, never a header", async () => {
    const seenByHost: { error: unknown; request: ErrorRequest }[] = [];
    const f = await fixture({
      signInLinks: false,
      handler: { onError: (error, request) => void seenByHost.push({ error, request }) },
    });
    const b = f.browser();
    b.jar.set(COOKIES.session, "secret-session-value");
    const seen = await b.send("POST", "/link/request?x=secret-query", {
      body: { email: EMAIL },
    });
    expect(seen.status).toBe(404);
    expect(seenByHost).toHaveLength(1);
    expect(seenByHost[0]?.request).toEqual({ method: "POST", path: "/api/auth/link/request" });
    expect(JSON.stringify(seenByHost[0]?.request)).not.toContain("secret");
  });

  it("reports an identkit that is not configured, and still answers 404", async () => {
    const reported: unknown[] = [];
    const f = await fixture({
      signInLinks: false,
      handler: { onError: (error) => void reported.push(error) },
    });
    const seen = await f.browser().post("/link/request", { email: EMAIL });
    expect(seen.body).toEqual({ error: "not_found" });
    expect(reported).toHaveLength(1);
    expect(Reflect.get(reported[0] as object, "code")).toBe("not_configured");
  });

  it("still answers 500 when onError throws", async () => {
    let calls = 0;
    const { f, recorder } = await recordedFixture({
      handler: {
        clientKey: () => {
          throw new Error("no client address");
        },
        onError: () => {
          calls += 1;
          throw new Error("the logger is down");
        },
      },
    });
    const seen = await f.browser().post("/email/request", { email: EMAIL });
    expect(seen.status).toBe(500);
    expect(seen.body).toEqual({ error: "internal_error" });
    expect(calls).toBe(1);
    expect(recorder.calls).toEqual([]);
  });

  /** Runs `act`, waits for pending rejections, and returns the unhandled ones. */
  async function unhandledDuring(act: () => Promise<void>): Promise<unknown[]> {
    const unhandled: unknown[] = [];
    const collect = (reason: unknown) => void unhandled.push(reason);
    process.on("unhandledRejection", collect);
    try {
      await act();
      await new Promise((resolve) => setTimeout(resolve, 20));
    } finally {
      process.off("unhandledRejection", collect);
    }
    return unhandled;
  }

  const failingClientKey = () => {
    throw new Error("no client address");
  };

  it("drops the rejection of an async onError", async () => {
    let calls = 0;
    const { f, recorder } = await recordedFixture({
      handler: {
        clientKey: failingClientKey,
        onError: () => {
          calls += 1;
          return Promise.reject(new Error("the logger is down"));
        },
      },
    });
    const unhandled = await unhandledDuring(async () => {
      const seen = await f.browser().post("/email/request", { email: EMAIL });
      expect(seen.status).toBe(500);
    });
    expect(unhandled).toEqual([]);
    expect(calls).toBe(1);
    expect(recorder.calls).toEqual([]);
  });

  it("drops the rejection of a thenable whose catch throws", async () => {
    class StubbornPromise<T> extends Promise<T> {
      override catch(): never {
        throw new Error("catch is broken");
      }
    }
    let calls = 0;
    const { f } = await recordedFixture({
      handler: {
        clientKey: failingClientKey,
        onError: () => {
          calls += 1;
          return StubbornPromise.reject(new Error("the logger is down"));
        },
      },
    });
    const unhandled = await unhandledDuring(async () => {
      const seen = await f.browser().post("/email/request", { email: EMAIL });
      expect(seen.status).toBe(500);
    });
    expect(unhandled).toEqual([]);
    expect(calls).toBe(1);
  });

  it("warns once per handler when rateLimit is not set", async () => {
    const reported: unknown[] = [];
    const f = await fixture();
    // The fixture sets a rateLimit; a handler without one is built here.
    const { createAuthHandler } = await import("../../src/web/index.js");
    const handler = createAuthHandler(f.identkit, {
      allowedOrigins: ["https://portal.example"],
      clientKey: () => "198.51.100.7",
      onError: (error) => void reported.push(error),
    });
    const request = () => new Request("https://portal.example/api/auth/session");
    await handler(request());
    await handler(request());
    expect(reported).toHaveLength(1);
    expect((reported[0] as Error).name).toBe("RateLimitNotSet");

    const limited: unknown[] = [];
    const quiet = createAuthHandler(f.identkit, {
      allowedOrigins: ["https://portal.example"],
      clientKey: () => "198.51.100.7",
      rateLimit: () => null,
      onError: (error) => void limited.push(error),
    });
    await quiet(request());
    expect(limited).toEqual([]);
  });
});

describe("rateLimit", () => {
  it("is called for every route with an effect, the OIDC callback too, but not for the session read", async () => {
    const routes: string[] = [];
    const f = await fixture({ handler: { rateLimit: ({ route }) => (routes.push(route), null) } });
    const b = f.browser();
    await b.get("/session");
    expect(routes).toEqual([]);
    await b.get("/oidc/callback?code=x&state=y");
    await b.post("/sign-out", {});
    expect(routes).toEqual(["oidcCallback", "signOut"]);
  });

  it("refuses an OIDC callback before the code exchange and redirects to the error page", async () => {
    const recorder = recordCalls();
    const f = await fixture({
      wrap: recorder.wrap,
      handler: {
        rateLimit: ({ route }) => (route === "oidcCallback" ? { retryAfterSeconds: 60 } : null),
      },
    });
    const b = f.browser();
    const begun = await b.post("/oidc/begin", { provider: "google" });
    const { authorizationUrl } = begun.body as { authorizationUrl: string };
    const params = await f.google.authorize(authorizationUrl, {
      sub: "4004",
      email: "limited@example.com",
      email_verified: true,
    });
    recorder.calls.length = 0;
    const callback = await b.get(`/oidc/callback?${params.toString()}`);
    expect(callback.status).toBe(303);
    expect(callback.headers.get("location")).toBe("/sign-in?error=oidc_failed");
    expect(b.jar.has(COOKIES.oidc)).toBe(false);
    expect(b.jar.has(COOKIES.session)).toBe(false);
    expect(recorder.calls).toEqual([]);
  });

  it("error: a rateLimit that throws on the OIDC callback is reported and redirects to the error page", async () => {
    const recorder = recordCalls();
    const reported: unknown[] = [];
    const limiterDown = new Error("limiter store unreachable");
    const f = await fixture({
      wrap: recorder.wrap,
      handler: {
        rateLimit: ({ route }) => {
          if (route === "oidcCallback") throw limiterDown;
          return null;
        },
        onError: (error) => void reported.push(error),
      },
    });
    const b = f.browser();
    const begun = await b.post("/oidc/begin", { provider: "google" });
    const { authorizationUrl } = begun.body as { authorizationUrl: string };
    const params = await f.google.authorize(authorizationUrl, {
      sub: "4005",
      email: "limiter@example.com",
      email_verified: true,
    });
    recorder.calls.length = 0;
    const callback = await b.get(`/oidc/callback?${params.toString()}`);
    expect(callback.status).toBe(303);
    expect(callback.headers.get("location")).toBe("/sign-in?error=oidc_failed");
    expect(b.jar.has(COOKIES.oidc)).toBe(false);
    expect(b.jar.has(COOKIES.session)).toBe(false);
    expect(recorder.calls).toEqual([]);
    expect(reported).toEqual([limiterDown]);
  });
});

describe("duplicate cookies", () => {
  it("refuses a flow cookie that the request sends twice", async () => {
    const { f, recorder } = await recordedFixture();
    const b = f.browser();
    await b.post("/email/request", { email: EMAIL });
    const flow = b.jar.get(COOKIES.flow) ?? "";
    recorder.calls.length = 0;
    const seen = await postWithCookie(
      f,
      "/email/verify",
      `${COOKIES.flow}=${flow}; ${COOKIES.flow}=${flow}`,
      { code: f.codeFor(EMAIL) },
    );
    expect(seen.status).toBe(400);
    expect(seen.body).toEqual({ error: "expired" });
    expect(recorder.calls).toEqual([]);
  });

  it("refuses a pending cookie that the request sends twice", async () => {
    const { f, recorder } = await recordedFixture();
    await f.registerPasskey(await f.signedIn(EMAIL));
    f.clock.advanceSeconds(31);
    const b = f.browser();
    await b.post("/email/request", { email: EMAIL });
    await b.post("/email/verify", { code: f.codeFor(EMAIL) });
    const pending = b.jar.get(COOKIES.pending) ?? "";
    expect(pending).not.toBe("");
    recorder.calls.length = 0;
    const doubled = `${COOKIES.pending}=${pending}; ${COOKIES.pending}=${pending}`;
    const seen = await postWithCookie(f, "/second-factor/passkey/options", doubled, {});
    expect(seen.body).toEqual({ error: "expired" });
    expect(recorder.calls).toEqual([]);
    const single = await b.post("/second-factor/passkey/options", {});
    expect(single.status).toBe(200);
    expect((single.body as { options: PasskeyRequestOptions }).options).toBeDefined();
  });
});

describe("OpenID Connect transaction", () => {
  const CLAIMS = { sub: "3003", email: "oidc@example.com", email_verified: true };

  it("refuses a callback whose state belongs to another transaction", async () => {
    const f = await fixture();
    const victim = f.browser();
    const attacker = f.browser();
    await victim.post("/oidc/begin", { provider: "google" });
    const begun = await attacker.post("/oidc/begin", { provider: "google" });
    const { authorizationUrl } = begun.body as { authorizationUrl: string };
    const params = await f.google.authorize(authorizationUrl, CLAIMS);

    const callback = await victim.get(`/oidc/callback?${params.toString()}`);
    expect(callback.status).toBe(303);
    expect(callback.headers.get("location")).toBe("/sign-in?error=oidc_failed");
    expect(victim.jar.has(COOKIES.session)).toBe(false);
    expect(victim.jar.has(COOKIES.oidc)).toBe(false);
  });

  it("fails begin when the cookie, name and value together, passes 4096 bytes", async () => {
    const reported: unknown[] = [];
    const f = await fixture({
      handler: {
        cookieNames: { oidc: `__Host-${"n".repeat(4000)}` },
        onError: (error) => void reported.push(error),
      },
    });
    const begun = await f.browser().post("/oidc/begin", { provider: "google" });
    expect(begun.status).toBe(500);
    expect(begun.setCookies).toEqual([]);
    expect(reported).toHaveLength(1);
  });
});

describe("method_not_allowed from identkit", () => {
  it("answers not_allowed when the policy does not allow the method", async () => {
    const f = await fixture({ policy: { ...basePolicy, signInMethods: ["passkey"] } });
    const seen = await f.browser().post("/email/request", { email: EMAIL });
    expect(seen.status).toBe(403);
    expect(seen.body).toEqual({ error: "not_allowed" });
    expect(f.mail.sent).toEqual([]);
  });
});

describe("sessions that end", () => {
  it("revokes the session that the browser held when it signs in again", async () => {
    const f = await fixture();
    const b = await f.signedIn(EMAIL);
    const first = b.jar.get(COOKIES.session) ?? "";
    f.clock.advanceSeconds(31);
    await b.post("/email/request", { email: EMAIL });
    const verified = await b.post("/email/verify", { code: f.codeFor(EMAIL) });
    expect(verified.status).toBe(200);
    const second = b.jar.get(COOKIES.session) ?? "";
    expect(second).not.toBe(first);
    expect(await f.identkit.sessions.validate(first)).toBeNull();
    expect(await f.identkit.sessions.validate(second)).not.toBeNull();
  });

  it("revokes a pending sign-in on the server when the browser signs out", async () => {
    const f = await fixture();
    await f.registerPasskey(await f.signedIn(EMAIL));
    f.clock.advanceSeconds(31);
    const b = f.browser();
    await b.post("/email/request", { email: EMAIL });
    await b.post("/email/verify", { code: f.codeFor(EMAIL) });
    const pending = b.jar.get(COOKIES.pending) ?? "";
    expect(pending).not.toBe("");

    await b.post("/sign-out", {});
    // A pending token that is already revoked answers false.
    expect(await f.identkit.sessions.revoke(pending)).toBe(false);
  });
});

describe("best-effort revokes", () => {
  /** identkit whose `sessions.revoke` throws, as a store outage would. */
  const failingRevoke = (identkit: Identkit): Identkit =>
    new Proxy(identkit, {
      get(target, name) {
        const service: unknown = Reflect.get(target, name);
        if (name !== "sessions" || service === null || typeof service !== "object") return service;
        return new Proxy(service, {
          get(inner, method) {
            if (method === "revoke") {
              return () => Promise.reject(new Error("store unavailable"));
            }
            return Reflect.get(inner, method);
          },
        });
      },
    });

  it("answers signed_in with the new cookie when the old session cannot be revoked", async () => {
    const reported: unknown[] = [];
    const f = await fixture({
      wrap: failingRevoke,
      handler: { onError: (error) => void reported.push(error) },
    });
    const b = f.browser();
    b.jar.set(COOKIES.session, "a".repeat(43));
    await b.post("/email/request", { email: EMAIL });
    const verified = await b.post("/email/verify", { code: f.codeFor(EMAIL) });
    expect(verified.status).toBe(200);
    expect((verified.body as { status: string }).status).toBe("signed_in");
    expect(b.jar.get(COOKIES.session)).not.toBe("a".repeat(43));
    expect(reported).toHaveLength(1);
    expect(reported[0]).toBeInstanceOf(SessionRevokeFailed);
    expect((reported[0] as SessionRevokeFailed).reason).toBe("sign_in");
    expect((reported[0] as SessionRevokeFailed).cause).toEqual(new Error("store unavailable"));
  });

  it("clears every cookie on sign-out and reports every failed revoke", async () => {
    const reported: unknown[] = [];
    const f = await fixture({
      wrap: failingRevoke,
      handler: { onError: (error) => void reported.push(error) },
    });
    const b = f.browser();
    b.jar.set(COOKIES.session, "a".repeat(43));
    b.jar.set(COOKIES.pending, "b".repeat(43));
    const out = await b.post("/sign-out", {});
    expect(out.status).toBe(200);
    expect(out.body).toEqual({ status: "signed_out" });
    expect(out.setCookies).toHaveLength(Object.values(COOKIES).length);
    expect(reported).toHaveLength(2);
    expect(reported.every((error) => error instanceof SessionRevokeFailed)).toBe(true);
    expect(reported.map((error) => (error as SessionRevokeFailed).reason)).toEqual([
      "sign_out",
      "sign_out_pending",
    ]);
  });
});
