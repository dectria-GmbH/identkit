import { useSecondFactor } from "@identkit/react";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { SecondFactor } from "@/components/identkit/second-factor";
import { en } from "@/lib/identkit/messages/en";
import { expectNoAxeViolations } from "./axe";
import { secondFactorHook, SESSION } from "./hooks";

vi.mock("@identkit/react", async (original) => ({
  ...(await original<typeof import("@identkit/react")>()),
  useSecondFactor: vi.fn(),
}));
const hook = vi.mocked(useSecondFactor);

const ui = (props: Partial<Parameters<typeof SecondFactor>[0]> = {}) => (
  <SecondFactor methods={["passkey", "totp"]} messages={en} {...props} />
);

describe("SecondFactor", () => {
  it("offers only the methods of the answer", () => {
    hook.mockReturnValue(secondFactorHook());
    const { rerender } = render(ui({ methods: ["totp"] }));
    expect(screen.queryByRole("button", { name: en.secondFactor.passkeyButton })).toBeNull();
    expect(screen.getByLabelText(en.secondFactor.totpLabel)).toBeInTheDocument();
    rerender(ui({ methods: ["passkey"] }));
    const passkey = screen.getByRole("button", { name: en.secondFactor.passkeyButton });
    expect(passkey).not.toHaveAttribute("aria-disabled");
    expect(screen.queryByLabelText(en.secondFactor.totpLabel)).toBeNull();
  });

  it("checks no second code while the first check runs", async () => {
    const verifying = secondFactorHook({ state: { status: "verifying", method: "totp" } });
    hook.mockReturnValue(verifying);
    render(ui());
    await userEvent.type(screen.getByLabelText(en.secondFactor.totpLabel), "123456{Enter}");
    expect(verifying.verifyTotp).not.toHaveBeenCalled();
    const passkey = screen.getByRole("button", { name: en.secondFactor.passkeyButton });
    expect(passkey).toHaveAttribute("aria-disabled", "true");
    expect(passkey).toHaveAttribute("aria-busy", "true");
  });

  it("sends the authenticator code without spaces and starts the passkey on click", async () => {
    const result = secondFactorHook();
    hook.mockReturnValue(result);
    render(ui());
    const field = screen.getByLabelText(en.secondFactor.totpLabel);
    expect(field).toHaveAttribute("autocomplete", "one-time-code");
    await userEvent.type(field, "123 456");
    await userEvent.click(screen.getByRole("button", { name: en.secondFactor.totpSubmit }));
    expect(result.verifyTotp).toHaveBeenCalledWith("123456");
    await userEvent.click(screen.getByRole("button", { name: en.secondFactor.passkeyButton }));
    expect(result.verifyPasskey).toHaveBeenCalledTimes(1);
  });

  it("focuses the code field again after a wrong code", () => {
    hook.mockReturnValue(secondFactorHook({ state: { status: "verifying", method: "totp" } }));
    const { rerender } = render(ui());
    hook.mockReturnValue(secondFactorHook({ error: { code: "invalid_code", status: 400 } }));
    rerender(ui());
    expect(screen.getByLabelText(en.secondFactor.totpLabel)).toHaveFocus();
    expect(screen.getByRole("alert")).toHaveTextContent(en.secondFactor.wrongCode);
  });

  it.each([
    { code: "webauthn_cancelled" },
    { code: "webauthn_failed", name: "NotAllowedError" },
    { code: "invalid_credential", status: 400 },
  ] as const)("shows one passkey text for $code", (error) => {
    hook.mockReturnValue(secondFactorHook({ error }));
    render(ui());
    expect(screen.getByRole("alert").textContent).toBe(en.secondFactor.passkeyFailed);
  });

  it("asks to start again after the pending sign-in expired, and focuses the button", async () => {
    const onRestart = vi.fn();
    hook.mockReturnValue(secondFactorHook());
    const { rerender } = render(ui({ onRestart }));
    hook.mockReturnValue(
      secondFactorHook({ state: { status: "expired" }, error: { code: "expired", status: 400 } }),
    );
    rerender(ui({ onRestart }));
    const restart = screen.getByRole("button", { name: en.secondFactor.restart });
    expect(restart).toHaveFocus();
    expect(screen.getByText(en.secondFactor.expired)).toHaveAttribute("role", "alert");
    expect(screen.queryByLabelText(en.secondFactor.totpLabel)).toBeNull();
    await userEvent.click(restart);
    expect(onRestart).toHaveBeenCalledTimes(1);
  });

  it("shows a rate limit with a countdown", () => {
    hook.mockReturnValue(
      secondFactorHook({
        error: { code: "rate_limited", status: 429, retryAfter: 30 },
        retryAfter: 9,
      }),
    );
    render(ui());
    expect(screen.getByRole("alert")).toHaveTextContent(en.common.rateLimited);
    expect(screen.getByRole("timer")).toHaveTextContent("0:09");
  });

  it("calls onSignedIn with the session", () => {
    const onSignedIn = vi.fn();
    hook.mockReturnValue(secondFactorHook({ state: { status: "signed_in", session: SESSION } }));
    render(ui({ onSignedIn }));
    expect(onSignedIn).toHaveBeenCalledWith(SESSION);
    expect(screen.getByRole("status")).toHaveTextContent(en.common.signedIn);
  });

  it("has no axe violations", async () => {
    hook.mockReturnValue(secondFactorHook({ error: { code: "invalid_code", status: 400 } }));
    const { container } = render(ui());
    await expectNoAxeViolations(container);
  });
});
