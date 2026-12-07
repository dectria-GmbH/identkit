import { act, waitFor } from "@testing-library/react";
import { AUTH_ROUTES } from "../../src/web/contract.js";
import { describe, expect, it, vi } from "vitest";
import {
  useEmailSignIn,
  useLinkRequest,
  useLinkSignIn,
  useOidcSignIn,
  usePasskeyEnrollment,
  useSecondFactor,
  useSignOut,
  useStepUp,
} from "../../src/react/index.js";
import { fixture } from "./harness.js";
import { start, track } from "./track.js";
import { installFakeWebAuthn } from "./webauthn-fake.js";

const EMAIL = "person@example.com";
const OTHER = "other@example.com";

interface Held {
  reached: Promise<void>;
  release(): void;
}

/**
 * Starts `action`, hides the hook in React `<Activity>` while `held` holds its request, and
 * shows it again once the action ended. The hide aborts the request.
 */
async function hideDuring(
  held: Held,
  hook: { hide(): void; show(): void },
  action: () => Promise<void>,
): Promise<void> {
  const pending = start(action);
  await held.reached;
  hook.hide();
  held.release();
  await act(() => pending);
  hook.show();
}

/**
 * Holds the answer of the next request to `route` after the handler ran, so the handler has
 * already changed its state (mailed, set a cookie) when the hook aborts. Pass `tamper` to the
 * fixture.
 */
function answerGate() {
  let next: { path: string; reach(): void; released: Promise<void> } | null = null;
  return {
    tamper: async (response: Response, request: Request) => {
      const gate = next;
      if (gate !== null && new URL(request.url).pathname === gate.path) {
        next = null;
        gate.reach();
        await gate.released;
      }
      return response;
    },
    hold(route: string): Held {
      let reach = () => {};
      let release = () => {};
      const reached = new Promise<void>((resolve) => {
        reach = resolve;
      });
      const released = new Promise<void>((resolve) => {
        release = resolve;
      });
      next = { path: `/api/auth${route}`, reach, released };
      return { reached, release };
    },
  };
}

/** A code that is not `right`. */
const wrong = (right: string) => (right === "000000" ? "111111" : "000000");

describe("a hook hidden by React Activity during an action", () => {
  it("useEmailSignIn: requestCode goes back to idle and works again", async () => {
    const f = await fixture();
    const page = f.page();
    const hook = track(page, useEmailSignIn);
    await hideDuring(page.browser.hold(AUTH_ROUTES.emailRequest), hook, () =>
      hook.result.current.requestCode(EMAIL),
    );
    expect(hook.result.current.state).toEqual({ status: "idle" });

    f.clock.advanceSeconds(31);
    await act(() => hook.result.current.requestCode(EMAIL));
    expect(hook.result.current.state.status).toBe("code_sent");
  });

  it("useEmailSignIn: an aborted request shows no count of an old limit", async () => {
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

    await hideDuring(page.browser.hold(AUTH_ROUTES.emailRequest), hook, () =>
      hook.result.current.requestCode(OTHER),
    );
    expect(hook.result.current.state).toEqual({ status: "idle" });
    expect(hook.result.current.error).toBeNull();
    expect(hook.result.current.retryAfter).toBe(0);
  });

  it("useEmailSignIn: verifyCode goes back to code_sent and works again", async () => {
    const f = await fixture();
    const page = f.page();
    const hook = track(page, useEmailSignIn);
    await act(() => hook.result.current.requestCode(EMAIL));
    const right = f.codeFor(EMAIL);
    await hideDuring(page.browser.hold(AUTH_ROUTES.emailVerify), hook, () =>
      hook.result.current.verifyCode(wrong(right)),
    );
    expect(hook.result.current.state.status).toBe("code_sent");

    await act(() => hook.result.current.verifyCode(right));
    expect(hook.result.current.state.status).toBe("signed_in");
  });

  it("useLinkRequest: requestLink goes back to idle and works again", async () => {
    const f = await fixture();
    const page = f.page();
    const hook = track(page, useLinkRequest);
    await hideDuring(page.browser.hold(AUTH_ROUTES.linkRequest), hook, () =>
      hook.result.current.requestLink(EMAIL),
    );
    expect(hook.result.current.state).toEqual({ status: "idle" });

    f.clock.advanceSeconds(31);
    await act(() => hook.result.current.requestLink(EMAIL));
    expect(hook.result.current.state.status).toBe("link_sent");
  });

  it("usePasskeyEnrollment: register goes back to idle and works again", async () => {
    const f = await fixture();
    const page = await f.signedInPage(EMAIL);
    installFakeWebAuthn(f.authenticator);
    const hook = track(page, () => usePasskeyEnrollment());
    await hideDuring(page.browser.hold(AUTH_ROUTES.passkeyRegisterOptions), hook, () =>
      hook.result.current.register(),
    );
    expect(hook.result.current.state).toEqual({ status: "idle" });

    await act(() => hook.result.current.register());
    expect(hook.result.current.state.status).toBe("registered");
    act(() => hook.result.current.reset());
    expect(hook.result.current.state).toEqual({ status: "idle" });
    expect(hook.result.current.error).toBeNull();
  });

  it("useStepUp: requestEmailCode goes back to idle and works again", async () => {
    const f = await fixture();
    const page = await f.signedInPage(EMAIL);
    f.clock.advanceSeconds(31);
    const hook = track(page, useStepUp);
    await hideDuring(page.browser.hold(AUTH_ROUTES.stepUpEmailRequest), hook, () =>
      hook.result.current.requestEmailCode(),
    );
    expect(hook.result.current.state).toEqual({ status: "idle" });

    f.clock.advanceSeconds(31);
    await act(() => hook.result.current.requestEmailCode());
    expect(hook.result.current.state.status).toBe("code_sent");
  });

  it("useSecondFactor: verifyTotp goes back to idle and works again", async () => {
    const f = await fixture();
    const secret = await f.enrolTotp(await f.signedInPage(EMAIL));
    f.clock.advanceSeconds(60);
    const page = f.page();
    await page.client.emailRequest({ email: EMAIL });
    await page.client.emailVerify({ code: f.codeFor(EMAIL) });
    const hook = track(page, useSecondFactor);
    const right = f.totpCode(secret);
    await hideDuring(page.browser.hold(AUTH_ROUTES.secondFactorTotp), hook, () =>
      hook.result.current.verifyTotp(wrong(right)),
    );
    expect(hook.result.current.state).toEqual({ status: "idle" });

    await act(() => hook.result.current.verifyTotp(right));
    expect(hook.result.current.state.status).toBe("signed_in");
  });

  it("useSignOut: signOut goes back to idle and works again", async () => {
    const f = await fixture();
    const page = await f.signedInPage(EMAIL);
    const hook = track(page, useSignOut);
    await hideDuring(page.browser.hold(AUTH_ROUTES.signOut), hook, () =>
      hook.result.current.signOut(),
    );
    expect(hook.result.current.state).toEqual({ status: "idle" });

    await act(() => hook.result.current.signOut());
    expect(hook.result.current.state).toEqual({ status: "signed_out" });
  });

  it("useOidcSignIn: begin goes back to idle and works again", async () => {
    const f = await fixture();
    const page = f.page();
    const navigate = vi.fn<(url: string) => void>();
    const hook = track(page, () => useOidcSignIn({ navigate }));
    await hideDuring(page.browser.hold(AUTH_ROUTES.oidcBegin), hook, () =>
      hook.result.current.begin("google"),
    );
    expect(hook.result.current.state).toEqual({ status: "idle" });
    expect(navigate).not.toHaveBeenCalled();

    await act(() => hook.result.current.begin("google"));
    expect(hook.result.current.state).toEqual({ status: "redirecting" });
    expect(navigate).toHaveBeenCalledOnce();
  });

  it("useEmailSignIn: a request that the handler answered goes back to idle", async () => {
    const gate = answerGate();
    const f = await fixture({ tamper: gate.tamper });
    const page = f.page();
    const hook = track(page, useEmailSignIn);
    await act(() => hook.result.current.requestCode(EMAIL));
    f.clock.advanceSeconds(31);
    await hideDuring(gate.hold(AUTH_ROUTES.emailRequest), hook, () =>
      hook.result.current.requestCode(OTHER),
    );
    // The handler mailed OTHER and replaced the flow; the hook cannot show EMAIL's code.
    expect(f.mail.sent.at(-1)?.to).toBe(OTHER);
    expect(hook.result.current.state).toEqual({ status: "idle" });
  });

  it("useEmailSignIn: an aborted resend goes back to idle", async () => {
    const gate = answerGate();
    const f = await fixture({ tamper: gate.tamper });
    const page = f.page();
    const hook = track(page, useEmailSignIn);
    await act(() => hook.result.current.requestCode(EMAIL));
    f.clock.advanceSeconds(31);
    act(() => hook.rerender());
    await hideDuring(gate.hold(AUTH_ROUTES.emailRequest), hook, () => hook.result.current.resend());
    expect(f.mail.sent).toHaveLength(2);
    expect(hook.result.current.state).toEqual({ status: "idle" });
  });

  it("useStepUp: an aborted mail request goes back to idle, not to the old code", async () => {
    const gate = answerGate();
    const f = await fixture({ tamper: gate.tamper });
    const page = await f.signedInPage(EMAIL);
    f.clock.advanceSeconds(31);
    const hook = track(page, useStepUp);
    await act(() => hook.result.current.requestEmailCode());
    f.clock.advanceSeconds(31);
    act(() => hook.rerender());
    await hideDuring(gate.hold(AUTH_ROUTES.stepUpEmailRequest), hook, () =>
      hook.result.current.requestEmailCode(),
    );
    expect(hook.result.current.state).toEqual({ status: "idle" });
  });

  it("useLinkSignIn: a late check after a show keeps the result of confirm()", async () => {
    const f = await fixture();
    await f.page().client.linkRequest({ email: EMAIL });
    const token = f.mail.links.at(-1)?.token ?? null;
    const page = f.page();
    const hook = track(page, () => useLinkSignIn(token));
    await waitFor(() => expect(hook.result.current.state.status).toBe("valid"));

    hook.hide();
    const inspect = page.browser.hold(AUTH_ROUTES.linkInspect);
    hook.show();
    await inspect.reached;
    await act(() => hook.result.current.confirm());
    expect(hook.result.current.state.status).toBe("signed_in");
    inspect.release();
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 20));
    });
    expect(hook.result.current.state.status).toBe("signed_in");
  });

  it("useLinkSignIn: a show sends no check while the limit on the check runs", async () => {
    const f = await fixture({
      handler: {
        rateLimit: ({ route }) => (route === "linkInspect" ? { retryAfterSeconds: 60 } : null),
      },
    });
    await f.page().client.linkRequest({ email: EMAIL });
    const token = f.mail.links.at(-1)?.token ?? null;
    const page = f.page();
    const hook = track(page, () => useLinkSignIn(token));
    await waitFor(() => expect(hook.result.current.error?.code).toBe("rate_limited"));
    const inspects = () =>
      page.browser.requests.filter((r) => r.url.includes("/link/inspect")).length;
    expect(inspects()).toBe(1);

    hook.hide();
    hook.show();
    await act(() => new Promise((resolve) => setTimeout(resolve, 50)));
    expect(inspects()).toBe(1);
    expect(hook.result.current.retryAfter).toBe(60);
  });
});
