import { act } from "@testing-library/react";
import { AUTH_ROUTES } from "@identkit/web/contract";
import { describe, expect, it, vi } from "vitest";
import {
  useEmailSignIn,
  useLinkRequest,
  useOidcSignIn,
  usePasskeyEnrollment,
  useSecondFactor,
  useSignOut,
  useStepUp,
} from "../src/index.js";
import { fixture, type Page } from "./harness.js";
import { start, track } from "./track.js";
import { installFakeWebAuthn } from "./webauthn-fake.js";

const EMAIL = "person@example.com";

/**
 * Starts `action`, hides the hook in React `<Activity>` while `route` is held, and shows it
 * again once the action ended. The hide aborts the request.
 */
async function hideDuring(
  page: Page,
  hook: { hide(): void; show(): void },
  route: string,
  action: () => Promise<void>,
): Promise<void> {
  const held = page.browser.hold(route);
  const pending = start(action);
  await held.reached;
  hook.hide();
  held.release();
  await act(() => pending);
  hook.show();
}

/** A code that is not `right`. */
const wrong = (right: string) => (right === "000000" ? "111111" : "000000");

describe("a hook hidden by React Activity during an action", () => {
  it("useEmailSignIn: requestCode goes back to idle and works again", async () => {
    const f = await fixture();
    const page = f.page();
    const hook = track(page, useEmailSignIn);
    await hideDuring(page, hook, AUTH_ROUTES.emailRequest, () =>
      hook.result.current.requestCode(EMAIL),
    );
    expect(hook.result.current.state).toEqual({ status: "idle" });

    f.clock.advanceSeconds(31);
    await act(() => hook.result.current.requestCode(EMAIL));
    expect(hook.result.current.state.status).toBe("code_sent");
  });

  it("useEmailSignIn: verifyCode goes back to code_sent and works again", async () => {
    const f = await fixture();
    const page = f.page();
    const hook = track(page, useEmailSignIn);
    await act(() => hook.result.current.requestCode(EMAIL));
    const right = f.codeFor(EMAIL);
    await hideDuring(page, hook, AUTH_ROUTES.emailVerify, () =>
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
    await hideDuring(page, hook, AUTH_ROUTES.linkRequest, () =>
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
    await hideDuring(page, hook, AUTH_ROUTES.passkeyRegisterOptions, () =>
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
    await hideDuring(page, hook, AUTH_ROUTES.stepUpEmailRequest, () =>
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
    await hideDuring(page, hook, AUTH_ROUTES.secondFactorTotp, () =>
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
    await hideDuring(page, hook, AUTH_ROUTES.signOut, () => hook.result.current.signOut());
    expect(hook.result.current.state).toEqual({ status: "idle" });

    await act(() => hook.result.current.signOut());
    expect(hook.result.current.state).toEqual({ status: "signed_out" });
  });

  it("useOidcSignIn: begin goes back to idle and works again", async () => {
    const f = await fixture();
    const page = f.page();
    const navigate = vi.fn<(url: string) => void>();
    const hook = track(page, () => useOidcSignIn({ navigate }));
    await hideDuring(page, hook, AUTH_ROUTES.oidcBegin, () => hook.result.current.begin("google"));
    expect(hook.result.current.state).toEqual({ status: "idle" });
    expect(navigate).not.toHaveBeenCalled();

    await act(() => hook.result.current.begin("google"));
    expect(hook.result.current.state).toEqual({ status: "redirecting" });
    expect(navigate).toHaveBeenCalledOnce();
  });
});
