import type { PasskeyCreationOptions, PasskeyRequestOptions } from "../../src/index.js";
import { describe, expect, it } from "vitest";
import type {
  AuthErrorBody,
  MailSentResponse,
  OidcBeginResponse,
  SessionResponse,
  SignInResponse,
  StepUpGrantedResponse,
} from "../../src/web/index.js";
import { DEFAULT_COOKIE_NAMES } from "../../src/web/index.js";
import { type Browser, type Fixture, fixture, type Seen } from "./fixture.js";

const COOKIES = DEFAULT_COOKIE_NAMES;
const EMAIL = "person@example.com";

/** The parsed body as the contract type of the route. */
const body = <T>(seen: Seen): T => seen.body as T;

function cookieNamed(seen: Seen, name: string): string | undefined {
  return seen.setCookies.find((cookie) => cookie.startsWith(`${name}=`));
}

/** Enrols TOTP for the session of `b` and gives its secret. */
async function enrolTotp(f: Fixture, b: Browser): Promise<string> {
  const sessionToken = b.jar.get(COOKIES.session) ?? "";
  const started = await f.identkit.totp.startEnrolment(sessionToken);
  if (started.status !== "ok") throw new Error(`enrolment: ${started.status}`);
  await f.identkit.totp.confirmEnrolment(sessionToken, {
    factorId: started.factorId,
    code: f.totpCode(started.secret),
  });
  return started.secret;
}

/** Posts wrong TOTP codes until the check answers something other than invalid_code. */
async function lockTotp(b: Browser, path: string): Promise<Seen> {
  for (let attempt = 1; attempt < 12; attempt += 1) {
    const answer = await b.post(path, { code: "000000" });
    if (answer.status !== 400) return answer;
  }
  throw new Error(`${path} did not lock`);
}

async function sessionOf(b: Browser): Promise<SessionResponse> {
  return body<SessionResponse>(await b.get("/session"));
}

/** A code that is not the one in the mail. */
const wrongCode = (code: string): string => (code === "00000000" ? "11111111" : "00000000");

/** Posts wrong codes until the check answers something other than invalid_code. */
async function lockCode(b: Browser, path: string, code: string): Promise<Seen> {
  for (let attempt = 1; attempt < 5; attempt += 1) {
    expect((await b.post(path, { code: wrongCode(code) })).status).toBe(400);
  }
  return b.post(path, { code: wrongCode(code) });
}

describe("e-mail code", () => {
  it("sends a code, sets the flow cookie and signs in with the code", async () => {
    const f = await fixture();
    const b = f.browser();

    const requested = await b.post("/email/request", { email: EMAIL });
    expect(requested.status).toBe(200);
    expect(body<MailSentResponse>(requested)).toEqual({
      status: "code_sent",
      expiresAt: "2030-01-01T00:10:00.000Z",
      resendAfter: "2030-01-01T00:00:30.000Z",
    });
    expect(cookieNamed(requested, COOKIES.flow)).toMatch(/Max-Age=600(;|$)/);

    const verified = await b.post("/email/verify", { code: f.codeFor(EMAIL) });
    expect(verified.status).toBe(200);
    const signedIn = body<Extract<SignInResponse, { status: "signed_in" }>>(verified);
    expect(signedIn.status).toBe("signed_in");
    expect(signedIn.session.authMethods).toEqual(["email_otp"]);
    expect(b.jar.has(COOKIES.session)).toBe(true);
    expect(b.jar.has(COOKIES.flow)).toBe(false);

    const session = await sessionOf(b);
    expect(session).toEqual({ status: "signed_in", session: signedIn.session });
  });

  it("passes the mail context of the request to the mail sender", async () => {
    const f = await fixture({
      handler: { mailContext: (request) => ({ lang: request.headers.get("accept-language") }) },
    });
    await f.browser().send("POST", "/email/request", {
      body: { email: EMAIL },
      headers: { "accept-language": "de" },
    });
    expect(f.mail.last()?.context).toEqual({ lang: "de" });
  });

  it("answers a wrong code with invalid_code and keeps the flow", async () => {
    const f = await fixture();
    const b = f.browser();
    await b.post("/email/request", { email: EMAIL });
    const verified = await b.post("/email/verify", { code: wrongCode(f.codeFor(EMAIL)) });
    expect(verified.status).toBe(400);
    expect(body<AuthErrorBody>(verified)).toEqual({ error: "invalid_code" });
    expect(b.jar.has(COOKIES.flow)).toBe(true);
  });

  it("answers expired without a flow cookie", async () => {
    const f = await fixture();
    const verified = await f.browser().post("/email/verify", { code: "12345678" });
    expect(verified.status).toBe(400);
    expect(body<AuthErrorBody>(verified)).toEqual({ error: "expired" });
  });

  it("answers a resend within the cooldown with 429 and retryAfter", async () => {
    const f = await fixture();
    const b = f.browser();
    await b.post("/email/request", { email: EMAIL });
    const again = await b.post("/email/request", { email: EMAIL });
    expect(again.status).toBe(429);
    expect(body<AuthErrorBody>(again)).toEqual({ error: "rate_limited", retryAfter: 300 });
    expect(again.headers.get("retry-after")).toBe("300");
  });

  it("ends the flow on a code lock and says so with flowEnded", async () => {
    const f = await fixture();
    const b = f.browser();
    await b.post("/email/request", { email: EMAIL });

    const locked = await lockCode(b, "/email/verify", f.codeFor(EMAIL));
    expect(locked.status).toBe(429);
    expect(body<AuthErrorBody>(locked)).toEqual({
      error: "rate_limited",
      retryAfter: 300,
      flowEnded: true,
    });
    expect(cookieNamed(locked, COOKIES.flow)).toMatch(/Max-Age=0(;|$)/);
    expect(b.jar.has(COOKIES.flow)).toBe(false);
  });

  it("keeps the flow and leaves out flowEnded on a host limit of the code check", async () => {
    const f = await fixture({
      handler: {
        rateLimit: ({ route }) => (route === "emailVerify" ? { retryAfterSeconds: 120 } : null),
      },
    });
    const b = f.browser();
    await b.post("/email/request", { email: EMAIL });

    const limited = await b.post("/email/verify", { code: f.codeFor(EMAIL) });
    expect(limited.status).toBe(429);
    expect(body<AuthErrorBody>(limited)).toEqual({ error: "rate_limited", retryAfter: 120 });
    expect(limited.setCookies).toEqual([]);
    expect(b.jar.has(COOKIES.flow)).toBe(true);
  });
});

describe("sign-in link", () => {
  it("sends a link, inspects it without effect and redeems it once", async () => {
    const f = await fixture();
    const b = f.browser();

    const requested = await b.post("/link/request", { email: EMAIL });
    expect(requested.status).toBe(200);
    expect(body<MailSentResponse>(requested).status).toBe("link_sent");
    expect(requested.setCookies).toEqual([]);
    const token = f.mail.links.at(-1)?.token ?? "";

    const inspected = await b.post("/link/inspect", { token });
    expect(body(inspected)).toEqual({
      status: "valid",
      email: EMAIL,
      expiresAt: "2030-01-01T00:10:00.000Z",
    });
    expect(inspected.setCookies).toEqual([]);

    const redeemed = await b.post("/link/redeem", { token });
    expect(body<SignInResponse>(redeemed).status).toBe("signed_in");
    expect(b.jar.has(COOKIES.session)).toBe(true);

    const again = await f.browser().post("/link/redeem", { token });
    expect(again.status).toBe(400);
    expect(body<AuthErrorBody>(again)).toEqual({ error: "invalid_link" });
    const inspectedAgain = await f.browser().post("/link/inspect", { token });
    expect(body(inspectedAgain)).toEqual({ status: "invalid" });
  });

  it("answers not_found without the signInLinks option", async () => {
    // The missing option reaches onError; hardening.test.ts checks that.
    const f = await fixture({ signInLinks: false, handler: { onError: () => {} } });
    const requested = await f.browser().post("/link/request", { email: EMAIL });
    expect(requested.status).toBe(404);
    expect(body<AuthErrorBody>(requested)).toEqual({ error: "not_found" });
  });
});

describe("passkeys", () => {
  it("registers a passkey for a signed-in account and signs in with it", async () => {
    const f = await fixture();
    const b = await f.signedIn(EMAIL);
    await f.registerPasskey(b);

    const fresh = f.browser();
    const options = await fresh.post("/passkey/sign-in/options", {});
    expect(options.status).toBe(200);
    const { options: request } = body<{ options: PasskeyRequestOptions }>(options);
    expect(request.challenge).toEqual(expect.any(String));

    const verified = await fresh.post("/passkey/sign-in/verify", {
      response: f.authenticator.assert(request),
    });
    expect(verified.status).toBe(200);
    const signedIn = body<Extract<SignInResponse, { status: "signed_in" }>>(verified);
    expect(signedIn.session.authMethods).toEqual(["passkey"]);
    expect(fresh.jar.has(COOKIES.session)).toBe(true);
  });

  it("answers a tampered assertion with invalid_credential", async () => {
    const f = await fixture();
    await f.registerPasskey(await f.signedIn(EMAIL));
    const fresh = f.browser();
    const options = await fresh.post("/passkey/sign-in/options", {});
    const { options: request } = body<{ options: PasskeyRequestOptions }>(options);
    const verified = await fresh.post("/passkey/sign-in/verify", {
      response: f.authenticator.assert(request, { origin: "https://other.example" }),
    });
    expect(verified.status).toBe(400);
    expect(body<AuthErrorBody>(verified)).toEqual({ error: "invalid_credential" });
    expect(fresh.jar.has(COOKIES.session)).toBe(false);
  });

  it("answers no_session for a registration without a session or token", async () => {
    const f = await fixture();
    const options = await f.browser().post("/passkey/register/options", {});
    expect(options.status).toBe(401);
    expect(body<AuthErrorBody>(options)).toEqual({ error: "no_session" });
  });

  it("asks for a step-up before a second passkey", async () => {
    const f = await fixture();
    const b = await f.signedIn(EMAIL);
    await f.registerPasskey(b);
    f.clock.advanceSeconds(301);
    const options = await b.post("/passkey/register/options", {});
    expect(options.status).toBe(403);
    expect(body<AuthErrorBody>(options)).toEqual({ error: "step_up_required" });
  });

  it("registers a passkey with an enrollment token, without a session", async () => {
    const f = await fixture();
    const b = await f.signedIn(EMAIL);
    const session = await sessionOf(b);
    if (session.status !== "signed_in") throw new Error("not signed in");
    const { token } = await f.identkit.passkeys.issueEnrollmentToken(session.session.accountId);

    const fresh = f.browser();
    const start = await fresh.post("/passkey/register/options", { enrollmentToken: token });
    expect(start.status).toBe(200);
    const { options: creation } = body<{ options: PasskeyCreationOptions }>(start);
    const done = await fresh.post("/passkey/register/verify", {
      enrollmentToken: token,
      response: f.authenticator.register(creation),
    });
    expect(done.status).toBe(200);
    expect(body(done)).toEqual({ status: "registered", credentialId: expect.any(String) });
    expect(fresh.jar.has(COOKIES.session)).toBe(false);

    const reused = await f.browser().post("/passkey/register/options", { enrollmentToken: token });
    expect(reused.status).toBe(400);
    expect(body<AuthErrorBody>(reused)).toEqual({ error: "invalid_token" });
  });
});

describe("second factor", () => {
  it("asks for the second factor and signs in with a passkey", async () => {
    const f = await fixture();
    await f.registerPasskey(await f.signedIn(EMAIL));
    f.clock.advanceSeconds(31); // past the resend cooldown of the first code

    const b = f.browser();
    await b.post("/email/request", { email: EMAIL });
    const first = await b.post("/email/verify", { code: f.codeFor(EMAIL) });
    expect(body(first)).toEqual({
      status: "second_factor_required",
      methods: ["passkey"],
      expiresAt: "2030-01-01T00:05:31.000Z",
    });
    expect(cookieNamed(first, COOKIES.pending)).toMatch(/Max-Age=300(;|$)/);
    expect(b.jar.has(COOKIES.session)).toBe(false);

    const options = await b.post("/second-factor/passkey/options", {});
    expect(options.status).toBe(200);
    const { options: request } = body<{ options: PasskeyRequestOptions }>(options);
    const verified = await b.post("/second-factor/passkey/verify", {
      response: f.authenticator.assert(request),
    });
    expect(verified.status).toBe(200);
    expect(body<SignInResponse>(verified).status).toBe("signed_in");
    expect(b.jar.has(COOKIES.session)).toBe(true);
    expect(b.jar.has(COOKIES.pending)).toBe(false);
  });

  it("signs in with a TOTP code as the second factor", async () => {
    const f = await fixture();
    const enrolled = await f.signedIn(EMAIL);
    const sessionToken = enrolled.jar.get(COOKIES.session) ?? "";
    const started = await f.identkit.totp.startEnrolment(sessionToken);
    if (started.status !== "ok") throw new Error(`enrolment: ${started.status}`);
    const confirmed = await f.identkit.totp.confirmEnrolment(sessionToken, {
      factorId: started.factorId,
      code: f.totpCode(started.secret),
    });
    expect(confirmed.status).toBe("enrolled");
    f.clock.advanceSeconds(60);

    const b = f.browser();
    await b.post("/email/request", { email: EMAIL });
    const first = await b.post("/email/verify", { code: f.codeFor(EMAIL) });
    expect(body<SignInResponse>(first).status).toBe("second_factor_required");

    const wrong = await b.post("/second-factor/totp", { code: "000000" });
    expect(body<AuthErrorBody>(wrong)).toEqual({ error: "invalid_code" });

    const verified = await b.post("/second-factor/totp", { code: f.totpCode(started.secret) });
    expect(verified.status).toBe(200);
    expect(body<SignInResponse>(verified).status).toBe("signed_in");
    expect(b.jar.has(COOKIES.pending)).toBe(false);
  });

  it("locks TOTP with a plain 429 that ends no flow and sets no cookie", async () => {
    const f = await fixture();
    await enrolTotp(f, await f.signedIn(EMAIL));
    f.clock.advanceSeconds(60);
    const b = f.browser();
    await b.post("/email/request", { email: EMAIL });
    await b.post("/email/verify", { code: f.codeFor(EMAIL) });

    const locked = await lockTotp(b, "/second-factor/totp");
    expect(locked.status).toBe(429);
    expect(locked.text).toBe('{"error":"rate_limited","retryAfter":300}');
    expect(locked.setCookies).toEqual([]);
  });

  it("answers expired without a pending cookie", async () => {
    const f = await fixture();
    const options = await f.browser().post("/second-factor/passkey/options", {});
    expect(options.status).toBe(400);
    expect(body<AuthErrorBody>(options)).toEqual({ error: "expired" });
  });
});

describe("step-up", () => {
  it("grants a step-up by e-mail code and rotates the session cookie", async () => {
    const f = await fixture();
    const b = await f.signedIn(EMAIL);
    const before = b.jar.get(COOKIES.session);

    const requested = await b.post("/step-up/email/request", {});
    expect(requested.status).toBe(200);
    expect(body<MailSentResponse>(requested).status).toBe("code_sent");
    expect(b.jar.has(COOKIES.stepUpFlow)).toBe(true);

    const verified = await b.post("/step-up/email/verify", { code: f.codeFor(EMAIL) });
    expect(verified.status).toBe(200);
    const granted = body<StepUpGrantedResponse>(verified);
    expect(granted.status).toBe("granted");
    expect(granted.session.stepUp).toEqual({ method: "email_otp", at: "2030-01-01T00:00:00.000Z" });
    expect(b.jar.get(COOKIES.session)).not.toBe(before);
    expect(b.jar.has(COOKIES.stepUpFlow)).toBe(false);
    expect((await sessionOf(b)).status).toBe("signed_in");
  });

  it("ends the step-up flow on a code lock and says so with flowEnded", async () => {
    const f = await fixture();
    const b = await f.signedIn(EMAIL);
    f.clock.advanceSeconds(31);
    await b.post("/step-up/email/request", {});

    const locked = await lockCode(b, "/step-up/email/verify", f.codeFor(EMAIL));
    expect(locked.status).toBe(429);
    expect(body<AuthErrorBody>(locked).flowEnded).toBe(true);
    expect(b.jar.has(COOKIES.stepUpFlow)).toBe(false);
  });

  it("leaves out flowEnded on a host limit of the step-up code check", async () => {
    const f = await fixture({
      handler: {
        rateLimit: ({ route }) =>
          route === "stepUpEmailVerify" ? { retryAfterSeconds: 120 } : null,
      },
    });
    const b = await f.signedIn(EMAIL);
    f.clock.advanceSeconds(31);
    await b.post("/step-up/email/request", {});

    const limited = await b.post("/step-up/email/verify", { code: f.codeFor(EMAIL) });
    expect(body<AuthErrorBody>(limited)).toEqual({ error: "rate_limited", retryAfter: 120 });
    expect(b.jar.has(COOKIES.stepUpFlow)).toBe(true);
  });

  it("grants a step-up by passkey", async () => {
    const f = await fixture();
    const b = await f.signedIn(EMAIL);
    await f.registerPasskey(b);

    const options = await b.post("/step-up/passkey/options", {});
    expect(options.status).toBe(200);
    const { options: request } = body<{ options: PasskeyRequestOptions }>(options);
    const verified = await b.post("/step-up/passkey/verify", {
      response: f.authenticator.assert(request),
    });
    expect(verified.status).toBe(200);
    expect(body<StepUpGrantedResponse>(verified).session.stepUp?.method).toBe("passkey");
  });

  it("answers no_passkey for a passkey step-up without a passkey", async () => {
    const f = await fixture();
    const b = await f.signedIn(EMAIL);
    const options = await b.post("/step-up/passkey/options", {});
    expect(options.status).toBe(409);
    expect(body<AuthErrorBody>(options)).toEqual({ error: "no_passkey" });
  });

  it("grants a step-up by TOTP code", async () => {
    const f = await fixture();
    const b = await f.signedIn(EMAIL);
    const sessionToken = b.jar.get(COOKIES.session) ?? "";
    const started = await f.identkit.totp.startEnrolment(sessionToken);
    if (started.status !== "ok") throw new Error(`enrolment: ${started.status}`);
    await f.identkit.totp.confirmEnrolment(sessionToken, {
      factorId: started.factorId,
      code: f.totpCode(started.secret),
    });
    f.clock.advanceSeconds(60);

    const verified = await b.post("/step-up/totp", { code: f.totpCode(started.secret) });
    expect(verified.status).toBe(200);
    expect(body<StepUpGrantedResponse>(verified).session.stepUp?.method).toBe("totp");
  });

  it("locks the step-up TOTP check with a plain 429 that sets no cookie", async () => {
    const f = await fixture();
    const b = await f.signedIn(EMAIL);
    await enrolTotp(f, b);
    f.clock.advanceSeconds(60);

    const locked = await lockTotp(b, "/step-up/totp");
    expect(locked.status).toBe(429);
    expect(locked.text).toBe('{"error":"rate_limited","retryAfter":300}');
    expect(locked.setCookies).toEqual([]);
  });

  it("answers no_session without a session cookie", async () => {
    const f = await fixture();
    const requested = await f.browser().post("/step-up/email/request", {});
    expect(requested.status).toBe(401);
    expect(body<AuthErrorBody>(requested)).toEqual({ error: "no_session" });
  });
});

describe("OpenID Connect", () => {
  it("begins with a POST and signs in on the callback with a redirect", async () => {
    const f = await fixture();
    const b = f.browser();

    const begun = await b.post("/oidc/begin", { provider: "google" });
    expect(begun.status).toBe(200);
    const { authorizationUrl } = body<OidcBeginResponse>(begun);
    expect(cookieNamed(begun, COOKIES.oidc)).toMatch(/Max-Age=600(;|$)/);

    const params = await f.google.authorize(authorizationUrl, {
      sub: "1001",
      email: EMAIL,
      email_verified: true,
      hd: "example.com",
    });
    const callback = await b.get(`/oidc/callback?${params.toString()}`);
    expect(callback.status).toBe(303);
    expect(callback.headers.get("location")).toBe("/");
    expect(b.jar.has(COOKIES.session)).toBe(true);
    expect(b.jar.has(COOKIES.oidc)).toBe(false);
    const session = await sessionOf(b);
    expect(session.status === "signed_in" && session.session.authMethods).toEqual(["oidc"]);
  });

  it("redirects to the error page without a transaction cookie", async () => {
    const f = await fixture();
    const callback = await f.browser().get("/oidc/callback?code=x&state=y");
    expect(callback.status).toBe(303);
    expect(callback.headers.get("location")).toBe("/sign-in?error=oidc_failed");
  });

  it("answers invalid_request for an unknown provider", async () => {
    const f = await fixture();
    const begun = await f.browser().post("/oidc/begin", { provider: "unknown" });
    expect(begun.status).toBe(400);
    expect(body<AuthErrorBody>(begun)).toEqual({ error: "invalid_request" });
  });

  it("answers not_found when the host did not turn OIDC on", async () => {
    const f = await fixture({ oidcRoutes: false });
    const begun = await f.browser().post("/oidc/begin", { provider: "google" });
    expect(begun.status).toBe(404);
  });
});

describe("session", () => {
  it("reads signed_out without a cookie", async () => {
    const f = await fixture();
    expect(await sessionOf(f.browser())).toEqual({ status: "signed_out" });
  });

  it("signs out: revokes the session and clears every cookie", async () => {
    const f = await fixture();
    const b = await f.signedIn(EMAIL);
    const token = b.jar.get(COOKIES.session) ?? "";

    const out = await b.post("/sign-out", {});
    expect(out.status).toBe(200);
    expect(body(out)).toEqual({ status: "signed_out" });
    for (const name of Object.values(COOKIES)) {
      expect(cookieNamed(out, name)).toMatch(/Max-Age=0(;|$)/);
    }
    expect(await f.identkit.sessions.validate(token)).toBeNull();
  });
});
