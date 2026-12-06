import { usePasskeySignIn, type AuthHookError } from "@identkit/react";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { PasskeySignIn } from "@/components/identkit/passkey-sign-in";
import { en } from "@/lib/identkit/messages/en";
import { expectNoAxeViolations } from "./axe";
import { passkeyHook } from "./hooks";

vi.mock("@identkit/react", async (original) => ({
  ...(await original<typeof import("@identkit/react")>()),
  usePasskeySignIn: vi.fn(),
}));
const hook = vi.mocked(usePasskeySignIn);

const ui = (props: Partial<Parameters<typeof PasskeySignIn>[0]> = {}) => (
  <PasskeySignIn messages={en} {...props} />
);

const FAILURES: AuthHookError[] = [
  { code: "invalid_credential", status: 400 },
  { code: "expired", status: 400 },
  { code: "not_allowed", status: 403 },
  { code: "invalid_request", status: 400 },
  { code: "internal_error", status: 500 },
  { code: "network_error" },
  { code: "unexpected_response", status: 502 },
  { code: "webauthn_cancelled" },
  { code: "webauthn_unsupported" },
  { code: "webauthn_failed", name: "SecurityError" },
];

describe("PasskeySignIn", () => {
  it("asks for autofill by default and starts the button flow on click", async () => {
    const result = passkeyHook();
    hook.mockReturnValue(result);
    render(ui());
    expect(hook).toHaveBeenCalledWith({ autofill: true });
    await userEvent.click(screen.getByRole("button", { name: en.passkey.button }));
    expect(result.signIn).toHaveBeenCalledTimes(1);
  });

  it.each(FAILURES)("shows the one passkey text for $code", (error) => {
    hook.mockReturnValue(passkeyHook({ error }));
    render(ui());
    expect(screen.getByRole("alert")).toHaveTextContent(en.passkey.failed);
    expect(screen.getByRole("alert").textContent).toBe(en.passkey.failed);
  });

  it("shows a rate limit with the countdown, not the passkey text", () => {
    hook.mockReturnValue(
      passkeyHook({ error: { code: "rate_limited", status: 429, retryAfter: 60 }, retryAfter: 42 }),
    );
    render(ui());
    expect(screen.getByRole("alert")).toHaveTextContent(en.common.rateLimited);
    expect(screen.getByRole("timer")).toHaveTextContent("0:42");
  });

  it("says so if the account cannot finish the sign-in this way", () => {
    const onSecondFactorUnavailable = vi.fn();
    hook.mockReturnValue(
      passkeyHook({ state: { status: "second_factor_unavailable", reason: "enrolment_required" } }),
    );
    render(ui({ onSecondFactorUnavailable }));
    expect(screen.getByRole("alert")).toHaveTextContent(en.common.secondFactorUnavailable);
    expect(onSecondFactorUnavailable).toHaveBeenCalledWith("enrolment_required");
  });

  it("mentions the autofill only while the browser offers it", () => {
    hook.mockReturnValue(passkeyHook({ autofill: "listening" }));
    const { rerender } = render(ui());
    expect(screen.getByText(en.passkey.autofillHint)).toBeInTheDocument();
    for (const autofill of ["off", "unavailable", "ended"] as const) {
      hook.mockReturnValue(passkeyHook({ autofill }));
      rerender(ui());
      expect(screen.queryByText(en.passkey.autofillHint)).toBeNull();
    }
  });

  it("holds the button and reports the browser step while a passkey is checked", () => {
    hook.mockReturnValue(passkeyHook({ state: { status: "waiting" } }));
    render(ui());
    const button = screen.getByRole("button", { name: en.passkey.button });
    expect(button).toHaveAttribute("aria-disabled", "true");
    expect(button).toHaveAttribute("aria-busy", "true");
    expect(screen.getByRole("status")).toHaveTextContent(en.passkey.waiting);
  });

  it("keeps the focus on the pressed button through the check and after a failure", async () => {
    const idle = passkeyHook();
    hook.mockReturnValue(idle);
    const { rerender } = render(ui());
    const button = screen.getByRole("button", { name: en.passkey.button });
    await userEvent.click(button);
    expect(idle.signIn).toHaveBeenCalledTimes(1);

    const waiting = passkeyHook({ state: { status: "waiting" } });
    hook.mockReturnValue(waiting);
    rerender(ui());
    expect(button).toHaveFocus();
    await userEvent.keyboard("{Enter}");
    expect(waiting.signIn).not.toHaveBeenCalled();

    hook.mockReturnValue(passkeyHook({ error: { code: "webauthn_cancelled" } }));
    rerender(ui());
    expect(button).toHaveFocus();
    expect(button).not.toHaveAttribute("aria-disabled");
  });

  it("has no axe violations", async () => {
    hook.mockReturnValue(
      passkeyHook({ autofill: "listening", error: { code: "expired", status: 400 } }),
    );
    const { container } = render(ui());
    await expectNoAxeViolations(container);
  });
});
