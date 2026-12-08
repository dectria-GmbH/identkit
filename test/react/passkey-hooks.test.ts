import { act, waitFor } from "@testing-library/react";
import { AUTH_ROUTES } from "../../src/web/contract.js";
import { createElement, type ReactNode } from "react";
import { describe, expect, it, vi } from "vitest";
import {
  AuthClientProvider,
  createAuthClient,
  useOidcSignIn,
  usePasskeyEnrollment,
  usePasskeySignIn,
  useSecondFactor,
  useStepUp,
} from "../../src/react/index.js";
import { basePolicy, fixture, type Fixture, type Page } from "./harness.js";
import { start, track } from "./track.js";
import { installFakeWebAuthn } from "./webauthn-fake.js";

const EMAIL = "person@example.com";

/** A signed-in page whose account has a passkey in the fixture's authenticator. */
async function withPasskey(f: Fixture): Promise<Page> {
  const page = await f.signedInPage(EMAIL);
  const options = await page.client.passkeyRegisterOptions({});
  if (!options.ok) throw new Error(options.error.code);
  const done = await page.client.passkeyRegisterVerify({
    response: f.authenticator.register(options.data.options),
  });
  if (!done.ok) throw new Error(done.error.code);
  return page;
}

describe("usePasskeySignIn", () => {
  it("signs in by button", async () => {
    const f = await fixture();
    await withPasskey(f);
    const browser = installFakeWebAuthn(f.authenticator);
    const page = f.page();
    const hook = track(page, () => usePasskeySignIn());

    const held = page.browser.hold(AUTH_ROUTES.passkeySignInVerify);
    const signingIn = start(() => hook.result.current.signIn());
    expect(hook.result.current.state).toEqual({ status: "waiting" });
    await act(() => held.reached);
    expect(hook.result.current.state).toEqual({ status: "verifying" });
    held.release();
    await act(() => signingIn);
    expect(hook.result.current.error).toBeNull();
    expect(hook.result.current.state.status).toBe("signed_in");
    expect(hook.statuses).toEqual(["idle", "waiting", "verifying", "signed_in"]);
    expect(hook.result.current.autofill).toBe("off");
    expect(browser.gets.map((call) => call.mediation)).toEqual([undefined]);
  });

  it("signs in by button in a browser without the JSON helpers", async () => {
    const f = await fixture();
    await withPasskey(f);
    installFakeWebAuthn(f.authenticator, { jsonHelpers: false });
    const hook = track(f.page(), () => usePasskeySignIn());
    await act(() => hook.result.current.signIn());
    expect(hook.result.current.error).toBeNull();
    expect(hook.result.current.state.status).toBe("signed_in");
  });

  it("signs in from autofill and ends the request", async () => {
    const f = await fixture();
    await withPasskey(f);
    const browser = installFakeWebAuthn(f.authenticator);
    const hook = track(f.page(), () => usePasskeySignIn({ autofill: true }));

    await waitFor(() => expect(hook.result.current.autofill).toBe("listening"));
    await waitFor(() => expect(browser.autofillPending).toBe(true));
    expect(browser.gets[0]?.mediation).toBe("conditional");

    act(() => browser.pickPasskey());
    await waitFor(() => expect(hook.result.current.state.status).toBe("signed_in"));
    expect(hook.result.current.autofill).toBe("ended");
    expect(hook.statuses).toEqual(["idle", "verifying", "signed_in"]);
  });

  it("aborts the autofill request on unmount", async () => {
    const f = await fixture();
    await withPasskey(f);
    const browser = installFakeWebAuthn(f.authenticator);
    const hook = track(f.page(), () => usePasskeySignIn({ autofill: true }));
    await waitFor(() => expect(browser.autofillPending).toBe(true));
    const signal = browser.gets[0]?.signal;
    expect(signal?.aborted).toBe(false);

    hook.unmount();
    expect(signal?.aborted).toBe(true);
    expect(browser.autofillPending).toBe(false);
  });

  it("ends the autofill request before the button's request", async () => {
    const f = await fixture();
    await withPasskey(f);
    const browser = installFakeWebAuthn(f.authenticator);
    const hook = track(f.page(), () => usePasskeySignIn({ autofill: true }));
    await waitFor(() => expect(browser.autofillPending).toBe(true));

    await act(() => hook.result.current.signIn());
    expect(hook.result.current.error).toBeNull();
    expect(hook.result.current.state.status).toBe("signed_in");
    expect(browser.gets[0]?.signal?.aborted).toBe(true);
    expect(browser.gets.map((call) => call.mediation)).toEqual(["conditional", undefined]);
  });

  it("shows no error when the browser refuses the autofill request, and the button works", async () => {
    const f = await fixture();
    await withPasskey(f);
    const browser = installFakeWebAuthn(f.authenticator, {
      refuseConditional: "NotSupportedError",
    });
    const hook = track(f.page(), () => usePasskeySignIn({ autofill: true }));
    await waitFor(() => expect(hook.result.current.autofill).toBe("ended"));
    await act(() => new Promise((resolve) => setTimeout(resolve, 50)));
    expect(hook.result.current.error).toBeNull();
    expect(hook.result.current.state).toEqual({ status: "idle" });
    expect(browser.gets.map((call) => call.mediation)).toEqual(["conditional"]);

    await act(() => hook.result.current.signIn());
    expect(hook.result.current.error).toBeNull();
    expect(hook.result.current.state.status).toBe("signed_in");
  });

  it.each(["SecurityError", "InvalidStateError", "UnknownError"])(
    "shows %s from the autofill request as an error",
    async (name) => {
      const f = await fixture();
      await withPasskey(f);
      installFakeWebAuthn(f.authenticator, { refuseConditional: name });
      const hook = track(f.page(), () => usePasskeySignIn({ autofill: true }));
      await waitFor(() => expect(hook.result.current.autofill).toBe("ended"));
      await waitFor(() =>
        expect(hook.result.current.error).toEqual({ code: "webauthn_failed", name }),
      );
    },
  );

  it("shows a closed dialog as webauthn_cancelled and offers autofill again", async () => {
    const f = await fixture();
    await withPasskey(f);
    const browser = installFakeWebAuthn(f.authenticator);
    const hook = track(f.page(), () => usePasskeySignIn({ autofill: true }));
    await waitFor(() => expect(browser.autofillPending).toBe(true));

    browser.cancelNext();
    await act(() => hook.result.current.signIn());
    expect(hook.result.current.state).toEqual({ status: "idle" });
    expect(hook.result.current.error).toEqual({ code: "webauthn_cancelled" });
    await waitFor(() => expect(browser.autofillPending).toBe(true));
    expect(hook.result.current.autofill).toBe("listening");
  });

  it("ends autofill after a 429 and does not ask again", async () => {
    const f = await fixture({
      tamper: async (response, request) => {
        if (!request.url.endsWith(AUTH_ROUTES.passkeySignInOptions)) return response;
        await response.body?.cancel();
        return Response.json({ error: "rate_limited", retryAfter: 30 }, { status: 429 });
      },
    });
    installFakeWebAuthn(f.authenticator);
    const page = f.page();
    const hook = track(page, () => usePasskeySignIn({ autofill: true }));
    await waitFor(() => expect(hook.result.current.error?.code).toBe("rate_limited"));
    await act(() => new Promise((resolve) => setTimeout(resolve, 50)));
    const asked = page.browser.requests.filter((r) =>
      r.url.endsWith(AUTH_ROUTES.passkeySignInOptions),
    );
    expect(asked).toHaveLength(1);
    expect(hook.result.current.autofill).toBe("ended");
    expect(hook.result.current.retryAfter).toBe(30);
  });

  it("starts no autofill request on a hide and show while the limit runs", async () => {
    const f = await fixture({
      tamper: async (response, request) => {
        if (!request.url.endsWith(AUTH_ROUTES.passkeySignInOptions)) return response;
        await response.body?.cancel();
        return Response.json({ error: "rate_limited", retryAfter: 30 }, { status: 429 });
      },
    });
    installFakeWebAuthn(f.authenticator);
    const page = f.page();
    const hook = track(page, () => usePasskeySignIn({ autofill: true }));
    await waitFor(() => expect(hook.result.current.error?.code).toBe("rate_limited"));
    const asked = () =>
      page.browser.requests.filter((r) => r.url.endsWith(AUTH_ROUTES.passkeySignInOptions)).length;
    expect(asked()).toBe(1);

    hook.hide();
    hook.show();
    await act(() => new Promise((resolve) => setTimeout(resolve, 50)));
    expect(asked()).toBe(1);

    f.clock.advanceSeconds(30);
    hook.hide();
    hook.show();
    await waitFor(() => expect(asked()).toBe(2));
  });

  it("ends autofill when the policy has no passkey sign-in and does not ask again", async () => {
    const f = await fixture({ policy: { ...basePolicy, signInMethods: ["email_otp"] } });
    installFakeWebAuthn(f.authenticator);
    const page = f.page();
    const hook = track(page, () => usePasskeySignIn({ autofill: true }));
    await waitFor(() => expect(hook.result.current.error?.code).toBe("not_allowed"));
    await act(() => new Promise((resolve) => setTimeout(resolve, 50)));
    const asked = page.browser.requests.filter((r) =>
      r.url.endsWith(AUTH_ROUTES.passkeySignInOptions),
    );
    expect(asked).toHaveLength(1);
    expect(hook.result.current.autofill).toBe("ended");

    await act(() => hook.result.current.signIn());
    await act(() => new Promise((resolve) => setTimeout(resolve, 50)));
    expect(
      page.browser.requests.filter((r) => r.url.endsWith(AUTH_ROUTES.passkeySignInOptions)),
    ).toHaveLength(2);
  });

  it("shows autofill as ended when the button ended it and then hit a limit", async () => {
    let optionsCalls = 0;
    const f = await fixture({
      tamper: async (response, request) => {
        if (!request.url.endsWith(AUTH_ROUTES.passkeySignInOptions)) return response;
        optionsCalls += 1;
        if (optionsCalls === 1) return response;
        await response.body?.cancel();
        return Response.json({ error: "rate_limited", retryAfter: 30 }, { status: 429 });
      },
    });
    await withPasskey(f);
    const browser = installFakeWebAuthn(f.authenticator);
    const hook = track(f.page(), () => usePasskeySignIn({ autofill: true }));
    await waitFor(() => expect(browser.autofillPending).toBe(true));
    expect(hook.result.current.autofill).toBe("listening");

    await act(() => hook.result.current.signIn());
    expect(hook.result.current.error?.code).toBe("rate_limited");
    expect(browser.autofillPending).toBe(false);
    expect(hook.result.current.autofill).toBe("ended");
  });

  it("lets a running autofill check finish when the button is pressed", async () => {
    const f = await fixture();
    await withPasskey(f);
    const browser = installFakeWebAuthn(f.authenticator);
    const page = f.page();
    const hook = track(page, () => usePasskeySignIn({ autofill: true }));
    await waitFor(() => expect(browser.autofillPending).toBe(true));
    const held = page.browser.hold(AUTH_ROUTES.passkeySignInVerify);

    act(() => browser.pickPasskey());
    await held.reached;
    await waitFor(() => expect(hook.result.current.state).toEqual({ status: "verifying" }));
    await act(() => hook.result.current.signIn());
    expect(browser.gets).toHaveLength(1);
    expect(browser.gets[0]?.signal?.aborted).toBe(false);

    held.release();
    await waitFor(() => expect(hook.result.current.state.status).toBe("signed_in"));
    expect(hook.result.current.error).toBeNull();
  });

  it("listens for autofill and signs in under StrictMode", async () => {
    const f = await fixture();
    await withPasskey(f);
    const browser = installFakeWebAuthn(f.authenticator);
    const hook = track(f.page(), () => usePasskeySignIn({ autofill: true }), { strict: true });
    await waitFor(() => expect(hook.result.current.autofill).toBe("listening"));
    await waitFor(() => expect(browser.autofillPending).toBe(true));
    expect(browser.gets.filter((call) => call.signal?.aborted === false)).toHaveLength(1);

    act(() => browser.pickPasskey());
    await waitFor(() => expect(hook.result.current.state.status).toBe("signed_in"));
  });

  it("keeps autofill unavailable after the button in a browser without autofill", async () => {
    const f = await fixture({
      tamper: async (response, request) => {
        if (!request.url.endsWith(AUTH_ROUTES.passkeySignInOptions)) return response;
        await response.body?.cancel();
        return Response.json({ error: "rate_limited", retryAfter: 30 }, { status: 429 });
      },
    });
    installFakeWebAuthn(f.authenticator, { conditional: false });
    const page = f.page();
    const hook = track(page, () => usePasskeySignIn({ autofill: true }));
    await waitFor(() => expect(hook.result.current.autofill).toBe("unavailable"));

    const held = page.browser.hold(AUTH_ROUTES.passkeySignInOptions);
    const pressed = start(() => hook.result.current.signIn());
    await held.reached;
    expect(hook.result.current.state).toEqual({ status: "waiting" });
    expect(hook.result.current.autofill).toBe("unavailable");
    held.release();
    await act(() => pressed);
    expect(hook.result.current.error?.code).toBe("rate_limited");
    expect(hook.result.current.autofill).toBe("unavailable");
  });

  it("reports a browser without WebAuthn", async () => {
    const f = await fixture();
    const page = f.page();
    const hook = track(page, () => usePasskeySignIn({ autofill: true }));
    await waitFor(() => expect(hook.result.current.autofill).toBe("unavailable"));
    await act(() => hook.result.current.signIn());
    expect(hook.result.current.error).toEqual({ code: "webauthn_unsupported" });
    expect(hook.result.current.state).toEqual({ status: "idle" });
  });
});

describe("usePasskeyEnrollment", () => {
  it("registers a passkey for the session", async () => {
    const f = await fixture();
    const page = await f.signedInPage(EMAIL);
    installFakeWebAuthn(f.authenticator);
    const hook = track(page, () => usePasskeyEnrollment());

    const held = page.browser.hold(AUTH_ROUTES.passkeyRegisterVerify);
    const registering = start(() => hook.result.current.register());
    expect(hook.result.current.state).toEqual({ status: "waiting" });
    await act(() => held.reached);
    expect(hook.result.current.state).toEqual({ status: "verifying" });
    held.release();
    await act(() => registering);
    expect(hook.result.current.state).toEqual({
      status: "registered",
      credentialId: expect.any(String),
    });
    expect(hook.statuses).toEqual(["idle", "waiting", "verifying", "registered"]);
  });

  it("registers with an enrollment token that stays out of the state", async () => {
    const f = await fixture();
    const owner = await f.signedInPage(EMAIL);
    const session = await owner.client.session();
    if (!session.ok || session.data.status !== "signed_in") throw new Error("no session");
    const { token } = await f.identkit.passkeys.issueEnrollmentToken(
      session.data.session.accountId,
    );
    f.extraSecrets.substrings.push(token);
    installFakeWebAuthn(f.authenticator, { jsonHelpers: false });

    const hook = track(f.page(), () => usePasskeyEnrollment({ enrollmentToken: token }));
    await act(() => hook.result.current.register());
    expect(hook.result.current.error).toBeNull();
    expect(hook.result.current.state.status).toBe("registered");
    expect(JSON.stringify(hook.result.current)).not.toContain(token);
  });

  it("needs a step-up for a second passkey of a session", async () => {
    const f = await fixture();
    const page = await withPasskey(f);
    f.clock.advanceSeconds(600);
    await page.client.session();
    installFakeWebAuthn(f.authenticator);
    const hook = track(page, () => usePasskeyEnrollment());
    await act(() => hook.result.current.register());
    expect(hook.result.current.state).toEqual({ status: "idle" });
    expect(hook.result.current.error).toMatchObject({ code: "step_up_required" });
  });
});

describe("useSecondFactor", () => {
  it("finishes a sign-in with a passkey", async () => {
    const f = await fixture();
    await withPasskey(f);
    installFakeWebAuthn(f.authenticator);
    const page = f.page();
    f.clock.advanceSeconds(31);
    await page.client.emailRequest({ email: EMAIL });
    const first = await page.client.emailVerify({ code: f.codeFor(EMAIL) });
    expect(first.ok && first.data.status).toBe("second_factor_required");

    const hook = track(page, useSecondFactor);
    const verifying = start(() => hook.result.current.verifyPasskey());
    expect(hook.result.current.state).toEqual({ status: "verifying", method: "passkey" });
    await act(() => verifying);
    expect(hook.result.current.state.status).toBe("signed_in");
    expect(hook.statuses).toEqual(["idle", "verifying", "signed_in"]);
  });

  it("finishes a sign-in with TOTP and shows a wrong code and an expired flow", async () => {
    const f = await fixture();
    const secret = await f.enrolTotp(await f.signedInPage(EMAIL));
    f.clock.advanceSeconds(60);
    const page = f.page();
    await page.client.emailRequest({ email: EMAIL });
    await page.client.emailVerify({ code: f.codeFor(EMAIL) });

    const hook = track(page, useSecondFactor);
    const right = f.totpCode(secret);
    await act(() => hook.result.current.verifyTotp(right === "000000" ? "111111" : "000000"));
    expect(hook.result.current.state).toEqual({ status: "idle" });
    expect(hook.result.current.error).toMatchObject({ code: "invalid_code" });

    await act(() => hook.result.current.verifyTotp(f.totpCode(secret)));
    expect(hook.result.current.state.status).toBe("signed_in");

    const late = f.page();
    f.clock.advanceSeconds(31);
    await late.client.emailRequest({ email: EMAIL });
    await late.client.emailVerify({ code: f.codeFor(EMAIL) });
    f.clock.advanceSeconds(301);
    const lateHook = track(late, useSecondFactor);
    await act(() => lateHook.result.current.verifyTotp(f.totpCode(secret)));
    expect(lateHook.result.current.state.status).not.toBe("signed_in");
    expect(lateHook.result.current.error).not.toBeNull();
  });
});

describe("useStepUp", () => {
  it("grants a step-up by e-mail code with a resend cooldown", async () => {
    const f = await fixture();
    const page = await f.signedInPage(EMAIL);
    f.clock.advanceSeconds(31);
    const hook = track(page, useStepUp);

    const requesting = start(() => hook.result.current.requestEmailCode());
    expect(hook.result.current.state).toEqual({ status: "requesting" });
    await act(() => requesting);
    expect(hook.result.current.state.status).toBe("code_sent");
    expect(hook.result.current.cooldown).toBe(30);
    const requests = page.browser.requests.length;
    await act(() => hook.result.current.requestEmailCode());
    expect(page.browser.requests.length).toBe(requests);

    const verifying = start(() => hook.result.current.verifyEmailCode(f.codeFor(EMAIL)));
    expect(hook.result.current.state).toEqual({ status: "verifying", method: "email_otp" });
    await act(() => verifying);
    expect(hook.result.current.state).toMatchObject({
      status: "granted",
      session: { stepUp: { method: "email_otp" } },
    });
    expect(hook.statuses).toEqual(["idle", "requesting", "code_sent", "verifying", "granted"]);
  });

  it("grants a step-up by passkey and by TOTP", async () => {
    const f = await fixture();
    const page = await withPasskey(f);
    installFakeWebAuthn(f.authenticator);
    const hook = track(page, useStepUp);
    await act(() => hook.result.current.verifyPasskey());
    expect(hook.result.current.state).toMatchObject({
      status: "granted",
      session: { stepUp: { method: "passkey" } },
    });

    const secret = await f.enrolTotp(page);
    f.clock.advanceSeconds(60);
    act(() => hook.result.current.reset());
    await act(() => hook.result.current.verifyTotp(f.totpCode(secret)));
    expect(hook.result.current.state).toMatchObject({
      status: "granted",
      session: { stepUp: { method: "totp" } },
    });
  });

  it("lets a limit on the mail route hold neither the passkey nor the TOTP route", async () => {
    let limited = false;
    const f = await fixture({
      tamper: async (response, request) =>
        limited && new URL(request.url).pathname.endsWith(AUTH_ROUTES.stepUpEmailRequest)
          ? Response.json({ error: "rate_limited", retryAfter: 900 }, { status: 429 })
          : response,
    });
    const page = await f.signedInPage(EMAIL);
    const secret = await f.enrolTotp(page);
    f.clock.advanceSeconds(60);
    const hook = track(page, useStepUp);
    limited = true;
    await act(() => hook.result.current.requestEmailCode());
    expect(hook.result.current.retryAfter).toBe(900);
    expect(hook.result.current.cooldown).toBe(900);

    const before = page.browser.requests.length;
    await act(() => hook.result.current.verifyPasskey());
    expect(page.browser.requests.length).toBe(before + 1);
    await act(() => hook.result.current.verifyTotp(f.totpCode(secret)));
    expect(hook.result.current.state).toMatchObject({
      status: "granted",
      session: { stepUp: { method: "totp" } },
    });
    // The mail route itself stays held.
    const sent = page.browser.requests.length;
    act(() => hook.result.current.reset());
    await act(() => hook.result.current.requestEmailCode());
    expect(page.browser.requests.length).toBe(sent);
  });

  it("checks a new step-up code after five wrong codes locked the old one", async () => {
    const f = await fixture();
    const page = await f.signedInPage(EMAIL);
    f.clock.advanceSeconds(31);
    const hook = track(page, useStepUp);
    await act(() => hook.result.current.requestEmailCode());
    const wrong = f.codeFor(EMAIL) === "00000000" ? "11111111" : "00000000";
    for (let attempt = 0; attempt < 5; attempt += 1) {
      await act(() => hook.result.current.verifyEmailCode(wrong));
    }
    expect(hook.result.current.state).toEqual({ status: "idle" });
    expect(hook.result.current.error).toMatchObject({ code: "rate_limited", retryAfter: 300 });

    f.clock.advanceSeconds(31);
    await act(() => hook.result.current.requestEmailCode());
    expect(hook.result.current.state.status).toBe("code_sent");
    await act(() => hook.result.current.verifyEmailCode(f.codeFor(EMAIL)));
    expect(hook.result.current.state.status).toBe("granted");
  });

  it("keeps the flow on a host limit of the code check and holds a new code too", async () => {
    let limited = false;
    const f = await fixture({
      handler: {
        rateLimit: ({ route }) =>
          limited && route === "stepUpEmailVerify" ? { retryAfterSeconds: 120 } : null,
      },
    });
    const page = await f.signedInPage(EMAIL);
    f.clock.advanceSeconds(31);
    const hook = track(page, useStepUp);
    await act(() => hook.result.current.requestEmailCode());
    limited = true;
    await act(() => hook.result.current.verifyEmailCode(f.codeFor(EMAIL)));
    limited = false;
    expect(hook.result.current.state.status).toBe("code_sent");
    expect(hook.result.current.error).toMatchObject({ code: "rate_limited", retryAfter: 120 });

    f.clock.advanceSeconds(31);
    // Renders the cooldown of the new clock time, so the new code goes out.
    act(() => hook.rerender());
    const mails = f.mail.sent.length;
    await act(() => hook.result.current.requestEmailCode());
    expect(f.mail.sent).toHaveLength(mails + 1);
    expect(hook.result.current.state.status).toBe("code_sent");
    const sent = page.browser.requests.length;
    await act(() => hook.result.current.verifyEmailCode(f.codeFor(EMAIL)));
    expect(page.browser.requests.length).toBe(sent);
    expect(hook.result.current.error).toMatchObject({ code: "rate_limited", retryAfter: 89 });

    f.clock.advanceSeconds(89);
    await act(() => hook.result.current.verifyEmailCode(f.codeFor(EMAIL)));
    expect(hook.result.current.state.status).toBe("granted");
  });

  it("shows no limit of another route while an action runs", async () => {
    const f = await fixture({
      handler: {
        rateLimit: ({ route }) => (route === "stepUpTotp" ? { retryAfterSeconds: 120 } : null),
      },
    });
    const page = await f.signedInPage(EMAIL);
    f.clock.advanceSeconds(31);
    const hook = track(page, useStepUp);
    await act(() => hook.result.current.verifyTotp("123456"));
    expect(hook.result.current.error).toMatchObject({ code: "rate_limited", retryAfter: 120 });
    await act(() => hook.result.current.requestEmailCode());

    const held = page.browser.hold(AUTH_ROUTES.stepUpEmailVerify);
    const verifying = start(() => hook.result.current.verifyEmailCode(f.codeFor(EMAIL)));
    await held.reached;
    await act(() => hook.result.current.verifyTotp("123456"));
    expect(hook.result.current.state).toEqual({ status: "verifying", method: "email_otp" });
    expect(hook.result.current.error).toBeNull();
    held.release();
    await act(() => verifying);
    expect(hook.result.current.state.status).toBe("granted");
  });

  it("keeps code_sent after a failed request and takes the same code again", async () => {
    const f = await fixture();
    const page = await f.signedInPage(EMAIL);
    f.clock.advanceSeconds(31);
    let offline = false;
    const client = createAuthClient({
      fetch: (input, init) =>
        offline
          ? Promise.reject(new TypeError("Failed to fetch"))
          : page.browser.fetch(input, init),
      now: () => f.clock.now().getTime(),
    });
    const wrapper = ({ children }: { children: ReactNode }) =>
      createElement(AuthClientProvider, { client }, children);
    const hook = track({ ...page, client, wrapper }, useStepUp);
    await act(() => hook.result.current.requestEmailCode());

    offline = true;
    await act(() => hook.result.current.verifyEmailCode(f.codeFor(EMAIL)));
    expect(hook.result.current.state.status).toBe("code_sent");
    expect(hook.result.current.error).toEqual({ code: "network_error" });

    offline = false;
    await act(() => hook.result.current.verifyEmailCode(f.codeFor(EMAIL)));
    expect(hook.result.current.state.status).toBe("granted");
  });

  it("shows no_session without a session", async () => {
    const f = await fixture();
    const hook = track(f.page(), useStepUp);
    await act(() => hook.result.current.requestEmailCode());
    expect(hook.result.current.state).toEqual({ status: "idle" });
    expect(hook.result.current.error).toEqual({ code: "no_session", status: 401 });
  });
});

describe("useOidcSignIn", () => {
  it("sends the browser to the provider's https URL", async () => {
    const f = await fixture();
    const navigate = vi.fn<(url: string) => void>();
    const hook = track(f.page(), () => useOidcSignIn({ navigate }));
    await act(() => hook.result.current.begin("google", EMAIL));
    expect(hook.result.current.state).toEqual({ status: "redirecting" });
    expect(navigate).toHaveBeenCalledOnce();
    const url = new URL(navigate.mock.calls[0]?.[0] ?? "");
    expect(url.protocol).toBe("https:");
    expect(url.searchParams.get("login_hint")).toBe(EMAIL);
  });

  it("refuses an authorization URL that is not https", async () => {
    const f = await fixture({
      tamper: async (response, request) => {
        if (!request.url.endsWith("/oidc/begin")) return response;
        await response.body?.cancel();
        return Response.json({ authorizationUrl: "javascript:alert(1)" });
      },
    });
    const navigate = vi.fn<(url: string) => void>();
    const hook = track(f.page(), () => useOidcSignIn({ navigate }));
    await act(() => hook.result.current.begin("google"));
    expect(navigate).not.toHaveBeenCalled();
    expect(hook.result.current.state).toEqual({ status: "idle" });
    expect(hook.result.current.error).toEqual({ code: "unexpected_response", status: 200 });
  });

  it("offers the buttons again when the page comes back from the back-forward cache", async () => {
    const f = await fixture();
    const navigate = vi.fn<(url: string) => void>();
    const hook = track(f.page(), () => useOidcSignIn({ navigate }));
    await act(() => hook.result.current.begin("google"));
    expect(hook.result.current.state).toEqual({ status: "redirecting" });

    act(() => {
      const event = new Event("pageshow");
      Object.defineProperty(event, "persisted", { value: true });
      globalThis.dispatchEvent(event);
    });
    expect(hook.result.current.state).toEqual({ status: "idle" });
  });
});
