import { useStepUp } from "@identkit/react";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { StepUpDialog } from "@/components/identkit/step-up-dialog";
import { de } from "@/lib/identkit/messages/de";
import { en } from "@/lib/identkit/messages/en";
import { expectNoAxeViolations } from "./axe";
import { SESSION, stepUpHook } from "./hooks";

vi.mock("@identkit/react", async (original) => ({
  ...(await original<typeof import("@identkit/react")>()),
  useStepUp: vi.fn(),
}));
const hook = vi.mocked(useStepUp);

const SENT = {
  status: "code_sent",
  expiresAt: "2026-12-04T10:10:00.000Z",
  resendAfter: "2026-12-04T10:00:30.000Z",
} as const;

const ui = (props: Partial<Parameters<typeof StepUpDialog>[0]> = {}) => (
  <StepUpDialog
    open
    onOpenChange={() => {}}
    methods={["passkey", "totp", "email_otp"]}
    messages={en}
    {...props}
  />
);

describe("StepUpDialog", () => {
  it("is a labelled dialog that shows the methods in the given order", () => {
    hook.mockReturnValue(stepUpHook());
    render(ui({ methods: ["email_otp", "passkey"] }));
    const dialog = screen.getByRole("dialog", { name: en.stepUp.title });
    expect(dialog).toHaveAccessibleDescription(en.stepUp.description);
    const buttons = screen.getAllByRole("button").map((button) => button.textContent);
    expect(buttons).toEqual([en.stepUp.emailButton, en.stepUp.passkeyButton, en.stepUp.close]);
    expect(screen.queryByLabelText(en.stepUp.totpLabel)).toBeNull();
  });

  it("renders nothing while closed", () => {
    hook.mockReturnValue(stepUpHook());
    render(ui({ open: false }));
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(hook).not.toHaveBeenCalled();
  });

  it("mails a code without naming the address and focuses the code field", async () => {
    const result = stepUpHook();
    hook.mockReturnValue(result);
    const { rerender } = render(ui());
    await userEvent.click(screen.getByRole("button", { name: en.stepUp.emailButton }));
    expect(result.requestEmailCode).toHaveBeenCalledTimes(1);
    const sent = stepUpHook({ state: SENT, cooldown: 30 });
    hook.mockReturnValue(sent);
    rerender(ui());
    expect(screen.getByText(en.stepUp.emailSent)).toBeInTheDocument();
    const field = screen.getByLabelText(en.common.codeLabel);
    expect(field).toHaveFocus();
    expect(field).toHaveAttribute("autocomplete", "one-time-code");
    expect(field).toHaveAccessibleDescription(expect.stringContaining(en.stepUp.emailSent));
    const resend = screen.getByRole("button", { name: en.stepUp.resend });
    expect(resend).toHaveAttribute("aria-disabled", "true");
    expect(resend).toHaveAccessibleDescription(en.stepUp.resendIn.replace("{time}", "0:30"));
    await userEvent.click(resend);
    expect(resend).toHaveFocus();
    await userEvent.keyboard("{Enter}");
    await userEvent.keyboard(" ");
    expect(sent.requestEmailCode).not.toHaveBeenCalled();
    expect(screen.getByRole("timer")).toHaveTextContent("0:30");
  });

  it.each([
    ["totp", en.stepUp.totpLabel, "verifyTotp"],
    ["email_otp", en.common.codeLabel, "verifyEmailCode"],
  ] as const)(
    "checks no second %s code while the first check runs",
    async (method, label, call) => {
      const verifying = stepUpHook({ state: { status: "verifying", method } });
      hook.mockReturnValue(verifying);
      render(ui());
      await userEvent.type(screen.getByLabelText(label), "123456{Enter}");
      expect(verifying[call]).not.toHaveBeenCalled();
    },
  );

  it("focuses the field of the code that was wrong", async () => {
    const result = stepUpHook({ state: SENT });
    hook.mockReturnValue(result);
    const { rerender } = render(ui());
    const totp = screen.getByLabelText(en.stepUp.totpLabel);
    await userEvent.type(totp, "000 000");
    await userEvent.click(screen.getByRole("button", { name: en.stepUp.totpSubmit }));
    expect(result.verifyTotp).toHaveBeenCalledWith("000000");
    totp.blur();
    hook.mockReturnValue(stepUpHook({ state: SENT, error: { code: "invalid_code", status: 400 } }));
    rerender(ui());
    expect(totp).toHaveFocus();
    expect(screen.getByRole("alert")).toHaveTextContent(en.stepUp.wrongCode);
  });

  it("gives each code form a submit button with its own name", () => {
    hook.mockReturnValue(stepUpHook({ state: SENT }));
    render(ui());
    const names = screen
      .getAllByRole("button")
      .filter((button) => button.getAttribute("type") === "submit")
      .map((button) => button.textContent);
    expect(names).toEqual([en.stepUp.totpSubmit, en.stepUp.emailCodeSubmit]);
    for (const messages of [de, en]) {
      expect(messages.stepUp.totpSubmit).not.toBe(messages.stepUp.emailCodeSubmit);
    }
  });

  it("shows one passkey text for every passkey failure", () => {
    for (const error of [
      { code: "webauthn_cancelled" },
      { code: "webauthn_failed", name: "SecurityError" },
      { code: "invalid_credential", status: 400 },
    ] as const) {
      hook.mockReturnValue(stepUpHook({ error }));
      const { unmount } = render(ui());
      expect(screen.getByRole("alert").textContent).toBe(en.stepUp.passkeyFailed);
      unmount();
    }
  });

  it("calls onGranted and closes itself", () => {
    const onGranted = vi.fn();
    const onOpenChange = vi.fn();
    hook.mockReturnValue(stepUpHook({ state: { status: "granted", session: SESSION } }));
    render(ui({ onGranted, onOpenChange }));
    expect(onGranted).toHaveBeenCalledWith(SESSION);
    expect(onOpenChange).toHaveBeenCalledWith(false);
  });

  it("has no axe violations with a mailed code and a limit", async () => {
    hook.mockReturnValue(
      stepUpHook({
        state: SENT,
        cooldown: 12,
        error: { code: "rate_limited", status: 429, retryAfter: 60 },
        retryAfter: 59,
      }),
    );
    render(ui());
    expect(screen.getByRole("alert")).toHaveTextContent(en.common.rateLimited);
    await expectNoAxeViolations(screen.getByRole("dialog"));
  });
});
