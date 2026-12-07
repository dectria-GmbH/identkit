import { act, waitFor } from "@testing-library/react";
import { AUTH_ROUTES } from "../../src/web/contract.js";
import { createElement, type ReactNode } from "react";
import { describe, expect, it } from "vitest";
import {
  AuthClientProvider,
  createAuthClient,
  useEmailSignIn,
  useLinkRequest,
  useLinkSignIn,
  useSession,
  useSignOut,
  type EmailSignInState,
} from "../../src/react/index.js";
import { basePolicy, fixture } from "./harness.js";
import { start, track } from "./track.js";

const EMAIL = "person@example.com";
const OTHER = "other@example.com";
const THIRD = "third@example.com";

describe("useEmailSignIn", () => {
  it("goes from idle to signed_in through code_sent", async () => {
    const f = await fixture();
    const page = f.page();
    const hook = track(page, useEmailSignIn);

    const requesting = start(() => hook.result.current.requestCode(EMAIL));
    expect(hook.result.current.state).toEqual({ status: "requesting", email: EMAIL });
    await act(() => requesting);
    expect(hook.result.current.state).toEqual({
      status: "code_sent",
      email: EMAIL,
      expiresAt: "2030-01-01T00:10:00.000Z",
      resendAfter: "2030-01-01T00:00:30.000Z",
    });
    expect(hook.result.current.cooldown).toBe(30);

    const verifying = start(() => hook.result.current.verifyCode(f.codeFor(EMAIL)));
    expect(hook.result.current.state.status).toBe("verifying");
    await act(() => verifying);
    expect(hook.result.current.state.status).toBe("signed_in");
    expect(hook.statuses).toEqual(["idle", "requesting", "code_sent", "verifying", "signed_in"]);
    expect(hook.result.current.error).toBeNull();
  });

  it("keeps the flow on a wrong code and starts again on an expired one", async () => {
    const f = await fixture();
    const hook = track(f.page(), useEmailSignIn);
    await act(() => hook.result.current.requestCode(EMAIL));
    const wrong = f.codeFor(EMAIL) === "00000000" ? "11111111" : "00000000";

    await act(() => hook.result.current.verifyCode(wrong));
    expect(hook.result.current.state.status).toBe("code_sent");
    expect(hook.result.current.error).toEqual({ code: "invalid_code", status: 400 });

    f.clock.advanceSeconds(601);
    await act(() => hook.result.current.verifyCode(f.codeFor(EMAIL)));
    expect(hook.result.current.state).toEqual({ status: "idle" });
    expect(hook.result.current.error).toEqual({ code: "expired", status: 400 });
  });

  it("holds the resend until the cooldown ends", async () => {
    const f = await fixture();
    const page = f.page();
    const hook = track(page, useEmailSignIn);
    await act(() => hook.result.current.requestCode(EMAIL));
    const sentBefore = page.browser.requests.length;

    await act(() => hook.result.current.resend());
    expect(page.browser.requests.length).toBe(sentBefore);

    f.clock.advanceSeconds(31);
    await waitFor(() => expect(hook.result.current.cooldown).toBe(0), { timeout: 3000 });
    await act(() => hook.result.current.resend());
    expect(page.browser.requests.length).toBe(sentBefore + 1);
    expect(hook.result.current.state).toMatchObject({
      status: "code_sent",
      resendAfter: "2030-01-01T00:01:01.000Z",
    });
  });

  it("sends no second code to the same address within the cooldown", async () => {
    const f = await fixture();
    const page = f.page();
    const hook = track(page, useEmailSignIn);
    await act(() => hook.result.current.requestCode(EMAIL));
    const sent = page.browser.requests.length;

    await act(() => hook.result.current.requestCode(EMAIL));
    expect(page.browser.requests.length).toBe(sent);
    expect(hook.result.current.error).toBeNull();

    await act(() => hook.result.current.requestCode(OTHER));
    expect(page.browser.requests.length).toBe(sent + 1);
    expect(hook.result.current.state).toMatchObject({ status: "code_sent", email: OTHER });
  });

  it("shows a 429 with a counting retryAfter and holds only that address", async () => {
    let limited = false;
    const f = await fixture({
      handler: {
        rateLimit: ({ route }) =>
          limited && route === "emailRequest" ? { retryAfterSeconds: 300 } : null,
      },
    });
    const page = f.page();
    const hook = track(page, useEmailSignIn);
    await act(() => hook.result.current.requestCode(EMAIL));
    limited = true;
    await act(() => hook.result.current.requestCode(OTHER));
    expect(hook.result.current.state).toMatchObject({ status: "code_sent", email: EMAIL });
    expect(hook.result.current.error).toEqual({
      code: "rate_limited",
      status: 429,
      retryAfter: 300,
    });
    expect(hook.result.current.retryAfter).toBe(300);
    // The cooldown of the address in the state: its own resendAfter, not the other limit.
    expect(hook.result.current.cooldown).toBe(30);

    limited = false;
    const sent = page.browser.requests.length;
    await act(() => hook.result.current.requestCode(OTHER));
    expect(page.browser.requests.length).toBe(sent);
    // The limit is on the mail route: a code check still goes out.
    const right = f.codeFor(EMAIL);
    await act(() => hook.result.current.verifyCode(right === "000000" ? "111111" : "000000"));
    expect(page.browser.requests.length).toBe(sent + 1);
    expect(hook.result.current.error?.code).toBe("invalid_code");
    // The count belongs to the limit in `error`, which the new error replaced.
    expect(hook.result.current.retryAfter).toBe(0);

    f.clock.advanceSeconds(100);
    await act(() => hook.result.current.requestCode(THIRD));
    expect(page.browser.requests.length).toBe(sent + 2);
    expect(hook.result.current.state).toMatchObject({ status: "code_sent", email: THIRD });
    expect(hook.result.current.retryAfter).toBe(0);
    // The held address shows its limit again when the person asks for it.
    await act(() => hook.result.current.requestCode(OTHER));
    expect(page.browser.requests.length).toBe(sent + 2);
    expect(hook.result.current.error).toMatchObject({ code: "rate_limited", retryAfter: 200 });
    expect(hook.result.current.retryAfter).toBe(200);

    f.clock.advanceSeconds(200);
    await act(() => hook.result.current.requestCode(OTHER));
    expect(page.browser.requests.length).toBe(sent + 3);
    expect(hook.result.current.state).toMatchObject({ status: "code_sent", email: OTHER });
  });

  it("counts down no limit after a later call fails for another reason", async () => {
    let limited = false;
    let failing = false;
    const f = await fixture({
      handler: {
        rateLimit: ({ route }) =>
          limited && route === "emailRequest" ? { retryAfterSeconds: 60 } : null,
      },
      tamper: async (response, request) => {
        if (!failing || !new URL(request.url).pathname.endsWith(AUTH_ROUTES.emailRequest)) {
          return response;
        }
        await response.body?.cancel();
        return Response.json({ error: "internal_error" }, { status: 500 });
      },
    });
    const hook = track(f.page(), useEmailSignIn);
    limited = true;
    await act(() => hook.result.current.requestCode(EMAIL));
    limited = false;
    expect(hook.result.current.retryAfter).toBe(60);

    failing = true;
    await act(() => hook.result.current.requestCode(OTHER));
    expect(hook.result.current.error).toEqual({ code: "internal_error", status: 500 });
    expect(hook.result.current.retryAfter).toBe(0);
  });

  it("lets a lock that ended the flow hold back no new code and no other address", async () => {
    const f = await fixture({
      tamper: async (response, request) =>
        new URL(request.url).pathname.endsWith(AUTH_ROUTES.emailVerify)
          ? Response.json(
              { error: "rate_limited", retryAfter: 900, flowEnded: true },
              { status: 429 },
            )
          : response,
    });
    const page = f.page();
    const hook = track(page, useEmailSignIn);
    await act(() => hook.result.current.requestCode(EMAIL));
    await act(() => hook.result.current.verifyCode("12345678"));
    expect(hook.result.current.state).toEqual({ status: "idle" });
    expect(hook.result.current.retryAfter).toBe(900);

    await act(() => hook.result.current.requestCode(OTHER));
    expect(hook.result.current.state).toMatchObject({ status: "code_sent", email: OTHER });
    // The new code starts a new flow: the lock on the old code does not hold its check.
    const sent = page.browser.requests.length;
    await act(() => hook.result.current.verifyCode(f.codeFor(OTHER)));
    expect(page.browser.requests.length).toBe(sent + 1);
  });

  it.each(["true", 1])("keeps the flow on a 429 with flowEnded %j", async (flowEnded) => {
    const f = await fixture({
      tamper: async (response, request) =>
        new URL(request.url).pathname.endsWith(AUTH_ROUTES.emailVerify)
          ? Response.json({ error: "rate_limited", retryAfter: 300, flowEnded }, { status: 429 })
          : response,
    });
    const hook = track(f.page(), useEmailSignIn);
    await act(() => hook.result.current.requestCode(EMAIL));
    await act(() => hook.result.current.verifyCode(f.codeFor(EMAIL)));
    expect(hook.result.current.state).toMatchObject({ status: "code_sent", email: EMAIL });
    expect(hook.result.current.error).toEqual({
      code: "rate_limited",
      status: 429,
      retryAfter: 300,
    });
  });

  it("shows no count of an old limit while the next action runs", async () => {
    let limited = false;
    const f = await fixture({
      handler: {
        rateLimit: ({ route }) =>
          limited && route === "emailVerify" ? { retryAfterSeconds: 120 } : null,
      },
    });
    const page = f.page();
    const hook = track(page, useEmailSignIn);
    await act(() => hook.result.current.requestCode(EMAIL));
    limited = true;
    await act(() => hook.result.current.verifyCode(f.codeFor(EMAIL)));
    limited = false;
    expect(hook.result.current.retryAfter).toBe(120);

    const held = page.browser.hold(AUTH_ROUTES.emailRequest);
    const requesting = start(() => hook.result.current.requestCode(OTHER));
    await held.reached;
    expect(hook.result.current.state).toEqual({ status: "requesting", email: OTHER });
    expect(hook.result.current.error).toBeNull();
    expect(hook.result.current.retryAfter).toBe(0);
    held.release();
    await act(() => requesting);
    expect(hook.result.current.state).toMatchObject({ status: "code_sent", email: OTHER });
  });

  it("sends one code check when the code is sent again while the first check runs", async () => {
    const f = await fixture();
    const page = f.page();
    const hook = track(page, useEmailSignIn);
    await act(() => hook.result.current.requestCode(EMAIL));
    const code = f.codeFor(EMAIL);
    const sentBefore = page.browser.requests.length;

    // Two submits of one render: both calls see the state before the check started.
    const { verifyCode } = hook.result.current;
    const held = page.browser.hold(AUTH_ROUTES.emailVerify);
    const first = start(() => verifyCode(code));
    await held.reached;
    const second = start(() => verifyCode(code));
    held.release();
    await act(() => Promise.all([first, second]));
    expect(page.browser.requests.length).toBe(sentBefore + 1);
    expect(hook.result.current.state.status).toBe("signed_in");
  });

  it("keeps the flow on a host limit of the code check and holds a new code too", async () => {
    let limited = false;
    const f = await fixture({
      handler: {
        rateLimit: ({ route }) =>
          limited && route === "emailVerify" ? { retryAfterSeconds: 120 } : null,
      },
    });
    const page = f.page();
    const hook = track(page, useEmailSignIn);
    await act(() => hook.result.current.requestCode(EMAIL));
    limited = true;
    await act(() => hook.result.current.verifyCode(f.codeFor(EMAIL)));
    limited = false;
    expect(hook.result.current.state).toMatchObject({ status: "code_sent", email: EMAIL });
    expect(hook.result.current.error).toEqual({
      code: "rate_limited",
      status: 429,
      retryAfter: 120,
    });

    f.clock.advanceSeconds(31);
    // Renders the cooldown of the new clock time, so the new code goes out.
    act(() => hook.rerender());
    await act(() => hook.result.current.requestCode(EMAIL));
    expect(f.mail.sent).toHaveLength(2);
    expect(hook.result.current.state.status).toBe("code_sent");
    const sent = page.browser.requests.length;
    await act(() => hook.result.current.verifyCode(f.codeFor(EMAIL)));
    expect(page.browser.requests.length).toBe(sent);
    expect(hook.result.current.state.status).toBe("code_sent");
    expect(hook.result.current.error).toMatchObject({ code: "rate_limited", retryAfter: 89 });

    f.clock.advanceSeconds(89);
    await act(() => hook.result.current.verifyCode(f.codeFor(EMAIL)));
    expect(hook.result.current.state.status).toBe("signed_in");
  });

  it("checks a new code after five wrong codes locked the old one", async () => {
    const f = await fixture();
    const page = f.page();
    const hook = track(page, useEmailSignIn);
    await act(() => hook.result.current.requestCode(EMAIL));
    const wrong = f.codeFor(EMAIL) === "00000000" ? "11111111" : "00000000";
    for (let attempt = 0; attempt < 5; attempt += 1) {
      await act(() => hook.result.current.verifyCode(wrong));
    }
    expect(hook.result.current.state).toEqual({ status: "idle" });
    expect(hook.result.current.error).toMatchObject({ code: "rate_limited", retryAfter: 300 });

    f.clock.advanceSeconds(31);
    await act(() => hook.result.current.requestCode(EMAIL));
    expect(hook.result.current.state.status).toBe("code_sent");
    await act(() => hook.result.current.verifyCode(f.codeFor(EMAIL)));
    expect(hook.result.current.state.status).toBe("signed_in");
  });

  it("shows a held address after reset as rate_limited and sends nothing", async () => {
    const f = await fixture();
    const page = f.page();
    const hook = track(page, useEmailSignIn);
    await act(() => hook.result.current.requestCode(EMAIL));
    act(() => hook.result.current.reset());
    await act(() => hook.result.current.requestCode(EMAIL));
    expect(hook.result.current.error).toMatchObject({ code: "rate_limited", retryAfter: 300 });

    act(() => hook.result.current.reset());
    expect(hook.result.current.retryAfter).toBe(0);
    f.clock.advanceSeconds(31);
    const sent = page.browser.requests.length;
    await act(() => hook.result.current.requestCode(EMAIL));
    expect(page.browser.requests.length).toBe(sent);
    expect(hook.result.current.error).toEqual({
      code: "rate_limited",
      status: 429,
      retryAfter: 269,
    });
    expect(hook.result.current.retryAfter).toBe(269);
  });

  it("holds an address in every spelling that the handler treats as the same", async () => {
    let limited = false;
    const f = await fixture({
      handler: {
        rateLimit: ({ route }) =>
          limited && route === "emailRequest" ? { retryAfterSeconds: 300 } : null,
      },
    });
    const page = f.page();
    const hook = track(page, useEmailSignIn);
    await act(() => hook.result.current.requestCode(EMAIL));
    // The cooldown of the last address holds its other spellings too.
    const sent = page.browser.requests.length;
    await act(() => hook.result.current.requestCode(" Person@EXAMPLE.com"));
    expect(page.browser.requests.length).toBe(sent);

    limited = true;
    await act(() => hook.result.current.requestCode(OTHER));
    limited = false;
    act(() => hook.result.current.reset());
    const before = page.browser.requests.length;
    for (const spelling of ["Other@Example.com", " other@example.com ", "OTHER@EXAMPLE.COM"]) {
      await act(() => hook.result.current.requestCode(spelling));
    }
    expect(page.browser.requests.length).toBe(before);
    expect(hook.result.current.error?.code).toBe("rate_limited");
  });

  it("keeps a newer action when an older one ends aborted after reset", async () => {
    const f = await fixture();
    const page = f.page();
    const hook = track(page, useEmailSignIn);
    const first = page.browser.hold(AUTH_ROUTES.emailRequest);
    const older = start(() => hook.result.current.requestCode(EMAIL));
    await first.reached;
    act(() => hook.result.current.reset());
    const second = page.browser.hold(AUTH_ROUTES.emailRequest);
    const newer = start(() => hook.result.current.requestCode(OTHER));
    await second.reached;
    first.release();
    await act(() => older);
    expect(hook.result.current.state).toEqual({ status: "requesting", email: OTHER });
    second.release();
    await act(() => newer);
    expect(hook.result.current.state).toMatchObject({ status: "code_sent", email: OTHER });
  });

  it.each(["Fri, 01 Jan 2100 00:00:00 GMT", "Thu, 01 Jan 1970 00:00:00 GMT", "0", "garbage"])(
    "keeps the cooldown at resendAfter with a Date header of %j",
    async (date) => {
      const f = await fixture({
        tamper: async (response) => {
          const headers = new Headers(response.headers);
          headers.set("date", date);
          return new Response(response.body, { status: response.status, headers });
        },
      });
      const page = f.page();
      const hook = track(page, useEmailSignIn);
      await act(() => hook.result.current.requestCode(EMAIL));
      expect(hook.result.current.cooldown).toBe(30);
      const sent = page.browser.requests.length;
      await act(() => hook.result.current.resend());
      expect(page.browser.requests.length).toBe(sent);
    },
  );

  it.each([
    ["ahead", 60_000],
    ["behind", -60_000],
  ])("counts the cooldown on the handler's clock with a page clock 60 s %s", async (_, skew) => {
    const f = await fixture();
    const base = f.page();
    const client = createAuthClient({
      // The platform adds the `Date` header to every answer.
      fetch: async (input, init) => {
        const response = await base.browser.fetch(input, init);
        const headers = new Headers(response.headers);
        headers.set("date", f.clock.now().toUTCString());
        return new Response(response.body, { status: response.status, headers });
      },
      now: () => f.clock.now().getTime() + skew,
    });
    const wrapper = ({ children }: { children: ReactNode }) =>
      createElement(AuthClientProvider, { client }, children);
    const hook = track({ ...base, client, wrapper }, useEmailSignIn);

    await act(() => hook.result.current.requestCode(EMAIL));
    expect(hook.result.current.cooldown).toBe(30);
    const sent = base.browser.requests.length;
    await act(() => hook.result.current.resend());
    expect(base.browser.requests.length).toBe(sent);

    f.clock.advanceSeconds(31);
    await waitFor(() => expect(hook.result.current.cooldown).toBe(0), { timeout: 3000 });
    await act(() => hook.result.current.resend());
    expect(base.browser.requests.length).toBe(sent + 1);
    expect(hook.result.current.error).toBeNull();
  });

  it("renders the same states for a known and an unknown address", async () => {
    const f = await fixture({ policy: { ...basePolicy, signInMailRecipients: "known" } });
    await f.identkit.accounts.create({ email: "known@example.com" });
    const knownHook = track(f.page(), useEmailSignIn);
    const unknownHook = track(f.page(), useEmailSignIn);

    await act(() => knownHook.result.current.requestCode("known@example.com"));
    await act(() => unknownHook.result.current.requestCode("nobody@example.com"));

    const withoutEmail = (state: EmailSignInState) =>
      JSON.stringify(state).replaceAll(/"email":"[^"]*"/g, '"email":"x"');
    expect(withoutEmail(unknownHook.result.current.state)).toBe(
      withoutEmail(knownHook.result.current.state),
    );
    expect(unknownHook.statuses).toEqual(knownHook.statuses);
    expect(unknownHook.result.current.cooldown).toBe(knownHook.result.current.cooldown);
    expect(f.mail.sent.map((sent) => sent.to)).toEqual(["known@example.com"]);
  });

  it("aborts its request on unmount and drops the answer", async () => {
    const f = await fixture();
    const page = f.page();
    const hook = track(page, useEmailSignIn);
    let pending: Promise<void> = Promise.resolve();
    act(() => {
      pending = hook.result.current.requestCode(EMAIL);
    });
    hook.unmount();
    await pending;
    const signal = page.browser.requests.at(-1)?.init.signal;
    expect(signal?.aborted).toBe(true);
    expect(hook.statuses).toEqual(["idle", "requesting"]);
  });

  it("sends nothing from a callback that runs after unmount", async () => {
    const f = await fixture();
    const page = f.page();
    const hook = track(page, useEmailSignIn);
    const stale = hook.result.current;
    hook.unmount();
    await stale.requestCode(EMAIL);
    expect(page.browser.requests).toEqual([]);
  });

  it("signs in under StrictMode", async () => {
    const f = await fixture();
    const hook = track(f.page(), useEmailSignIn, { strict: true });
    await act(() => hook.result.current.requestCode(EMAIL));
    expect(hook.result.current.state.status).toBe("code_sent");
    await act(() => hook.result.current.verifyCode(f.codeFor(EMAIL)));
    expect(hook.result.current.state.status).toBe("signed_in");
  });
});

describe("useLinkRequest and useLinkSignIn", () => {
  it("sends a link, inspects it, and signs in only on confirm", async () => {
    const f = await fixture();
    const request = track(f.page(), useLinkRequest);
    await act(() => request.result.current.requestLink(EMAIL));
    expect(request.result.current.state).toMatchObject({ status: "link_sent", email: EMAIL });
    const token = f.mail.links.at(-1)?.token ?? null;

    const landing = f.page();
    const hook = track(landing, () => useLinkSignIn(token));
    await waitFor(() => expect(hook.result.current.state.status).toBe("valid"));
    expect(hook.result.current.state).toEqual({
      status: "valid",
      email: EMAIL,
      expiresAt: "2030-01-01T00:10:00.000Z",
    });
    expect(landing.browser.jar.size).toBe(0);

    const redeeming = start(() => hook.result.current.confirm());
    expect(hook.result.current.state).toEqual({
      status: "redeeming",
      email: EMAIL,
      expiresAt: "2030-01-01T00:10:00.000Z",
    });
    await act(() => redeeming);
    expect(hook.result.current.state.status).toBe("signed_in");
    expect(hook.statuses).toEqual(["inspecting", "valid", "redeeming", "signed_in"]);

    const reused = track(f.page(), () => useLinkSignIn(token));
    await waitFor(() => expect(reused.result.current.state.status).toBe("invalid"));
  });

  it("keeps the result after the page removes the token from the URL", async () => {
    const f = await fixture();
    await f.page().client.linkRequest({ email: EMAIL });
    let token: string | null = f.mail.links.at(-1)?.token ?? null;
    const page = f.page();
    const hook = track(page, () => useLinkSignIn(token));
    await waitFor(() => expect(hook.result.current.state.status).toBe("valid"));

    const redeeming = start(() => hook.result.current.confirm());
    token = null;
    hook.rerender();
    expect(hook.result.current.state.status).toBe("redeeming");
    await act(() => redeeming);
    expect(hook.result.current.state.status).toBe("signed_in");

    act(() => hook.result.current.inspect());
    const inspects = page.browser.requests.filter((r) => r.url.includes("/link/inspect"));
    expect(inspects).toHaveLength(1);
    expect(hook.result.current.state.status).toBe("signed_in");
  });

  it("shows a refused confirm after the token went and confirms the same token again", async () => {
    let limited = false;
    const f = await fixture({
      handler: {
        rateLimit: ({ route }) =>
          limited && route === "linkRedeem" ? { retryAfterSeconds: 30 } : null,
      },
    });
    await f.page().client.linkRequest({ email: EMAIL });
    let token: string | null = f.mail.links.at(-1)?.token ?? null;
    const hook = track(f.page(), () => useLinkSignIn(token));
    await waitFor(() => expect(hook.result.current.state.status).toBe("valid"));

    limited = true;
    const first = start(() => hook.result.current.confirm());
    token = null;
    hook.rerender();
    await act(() => first);
    expect(hook.result.current.state.status).toBe("valid");
    expect(hook.result.current.error?.code).toBe("rate_limited");

    // While the limit runs, confirm() sends nothing.
    limited = false;
    await act(() => hook.result.current.confirm());
    expect(hook.result.current.state.status).toBe("valid");
    f.clock.advanceSeconds(30);
    await act(() => hook.result.current.confirm());
    expect(hook.result.current.state.status).toBe("signed_in");
  });

  it("checks the link again only after a limit on the check ends", async () => {
    let limited = true;
    const f = await fixture({
      handler: {
        rateLimit: ({ route }) =>
          limited && route === "linkInspect" ? { retryAfterSeconds: 60 } : null,
      },
    });
    await f.page().client.linkRequest({ email: EMAIL });
    const token = f.mail.links.at(-1)?.token ?? null;
    const page = f.page();
    const hook = track(page, () => useLinkSignIn(token));
    await waitFor(() => expect(hook.result.current.error?.code).toBe("rate_limited"));
    expect(hook.result.current.retryAfter).toBe(60);
    const inspects = () =>
      page.browser.requests.filter((r) => r.url.includes("/link/inspect")).length;
    expect(inspects()).toBe(1);

    limited = false;
    act(() => hook.result.current.inspect());
    expect(inspects()).toBe(1);
    f.clock.advanceSeconds(60);
    act(() => hook.result.current.inspect());
    await waitFor(() => expect(hook.result.current.state.status).toBe("valid"));
    expect(inspects()).toBe(2);
  });

  it("shows a new token during a limit on the check as held and checks it after", async () => {
    let limited = true;
    const f = await fixture({
      handler: {
        rateLimit: ({ route }) =>
          limited && route === "linkInspect" ? { retryAfterSeconds: 60 } : null,
      },
    });
    await f.page().client.linkRequest({ email: EMAIL });
    let token = f.mail.links.at(-1)?.token ?? null;
    await f.page().client.linkRequest({ email: OTHER });
    const second = f.mail.links.at(-1)?.token ?? null;
    const page = f.page();
    const hook = track(page, () => useLinkSignIn(token));
    await waitFor(() => expect(hook.result.current.error?.code).toBe("rate_limited"));
    const inspects = () =>
      page.browser.requests.filter((r) => r.url.includes("/link/inspect")).length;
    expect(inspects()).toBe(1);

    limited = false;
    token = second;
    act(() => hook.rerender());
    await waitFor(() => expect(hook.result.current.state).toEqual({ status: "idle" }));
    expect(hook.result.current.error).toEqual({
      code: "rate_limited",
      status: 429,
      retryAfter: 60,
    });
    expect(hook.result.current.retryAfter).toBe(60);
    act(() => hook.result.current.inspect());
    expect(hook.result.current.state).toEqual({ status: "idle" });
    expect(inspects()).toBe(1);

    f.clock.advanceSeconds(60);
    act(() => hook.result.current.inspect());
    await waitFor(() =>
      expect(hook.result.current.state).toMatchObject({ status: "valid", email: OTHER }),
    );
    expect(inspects()).toBe(2);
  });

  it("stays idle without a token", async () => {
    const f = await fixture();
    const page = f.page();
    const hook = track(page, () => useLinkSignIn(null));
    expect(hook.result.current.state).toEqual({ status: "idle" });
    await act(() => hook.result.current.confirm());
    expect(page.browser.requests).toEqual([]);
  });
});

describe("useSession and useSignOut", () => {
  it("reads the session and signs out", async () => {
    const f = await fixture();
    const page = await f.signedInPage(EMAIL);
    const session = track(page, useSession);
    expect(session.result.current.state).toEqual({ status: "loading" });
    await waitFor(() => expect(session.result.current.state.status).toBe("signed_in"));

    const signOut = track(page, useSignOut);
    const signingOut = start(() => signOut.result.current.signOut());
    expect(signOut.result.current.state).toEqual({ status: "signing_out" });
    await act(() => signingOut);
    expect(signOut.result.current.state).toEqual({ status: "signed_out" });
    expect(signOut.statuses).toEqual(["idle", "signing_out", "signed_out"]);

    await act(() => session.result.current.refresh());
    expect(session.result.current.state).toEqual({ status: "signed_out" });
  });

  it("shows unknown with the error when the first read fails", async () => {
    const f = await fixture({ tamper: () => Promise.reject(new TypeError("offline")) });
    const page = f.page();
    const session = track(page, useSession);
    await waitFor(() => expect(session.result.current.state.status).toBe("unknown"));
    expect(session.result.current.error).toEqual({ code: "network_error" });
  });

  it("reads again when refresh runs during a refresh", async () => {
    const f = await fixture();
    const page = await f.signedInPage(EMAIL);
    const session = track(page, useSession);
    await waitFor(() => expect(session.result.current.state.status).toBe("signed_in"));
    const held = page.browser.hold(AUTH_ROUTES.session);
    const older = start(() => session.result.current.refresh());
    await held.reached;
    const olderSignal = page.browser.requests.at(-1)?.init.signal;

    await page.client.signOut();
    await act(() => session.result.current.refresh());
    expect(olderSignal?.aborted).toBe(true);
    expect(session.result.current.state).toEqual({ status: "signed_out" });
    held.release();
    await act(() => older);
    expect(session.result.current.state).toEqual({ status: "signed_out" });
  });

  it("lets the newest read win when refresh runs during the first read", async () => {
    const f = await fixture();
    const page = await f.signedInPage(EMAIL);
    const held = page.browser.hold(AUTH_ROUTES.session);
    const session = track(page, useSession);
    await held.reached;
    const first = page.browser.requests.at(-1)?.init.signal;

    await act(() => session.result.current.refresh());
    expect(first?.aborted).toBe(true);
    expect(session.result.current.state.status).toBe("signed_in");
    held.release();
  });
});
