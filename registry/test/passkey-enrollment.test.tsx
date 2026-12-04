import { usePasskeyEnrollment } from "@identkit/react";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { PasskeyEnrollment } from "@/components/identkit/passkey-enrollment";
import { en } from "@/lib/identkit/messages/en";
import { expectNoAxeViolations } from "./axe";
import { enrollmentHook } from "./hooks";

vi.mock("@identkit/react", async (original) => ({
  ...(await original<typeof import("@identkit/react")>()),
  usePasskeyEnrollment: vi.fn(),
}));
const hook = vi.mocked(usePasskeyEnrollment);

const ui = (props: Partial<Parameters<typeof PasskeyEnrollment>[0]> = {}) => (
  <PasskeyEnrollment messages={en} {...props} />
);

describe("PasskeyEnrollment", () => {
  it("passes the enrollment token to the hook and starts on click", async () => {
    const result = enrollmentHook();
    hook.mockReturnValue(result);
    render(ui({ enrollmentToken: "invite-token" }));
    expect(hook).toHaveBeenCalledWith({ enrollmentToken: "invite-token" });
    await userEvent.click(screen.getByRole("button", { name: en.enrollment.button }));
    expect(result.register).toHaveBeenCalledTimes(1);
  });

  it("offers 'not now' only when the page can skip", async () => {
    hook.mockReturnValue(enrollmentHook());
    const { rerender } = render(ui());
    expect(screen.queryByRole("button", { name: en.enrollment.skip })).toBeNull();
    const onSkip = vi.fn();
    rerender(ui({ onSkip }));
    await userEvent.click(screen.getByRole("button", { name: en.enrollment.skip }));
    expect(onSkip).toHaveBeenCalledTimes(1);
  });

  it("reports the browser step and holds the buttons meanwhile", async () => {
    const onSkip = vi.fn();
    const waiting = enrollmentHook({ state: { status: "waiting" } });
    hook.mockReturnValue(waiting);
    render(ui({ onSkip }));
    expect(screen.getByRole("status")).toHaveTextContent(en.enrollment.waiting);
    const button = screen.getByRole("button", { name: en.enrollment.button });
    expect(button).toHaveAttribute("aria-disabled", "true");
    expect(button).toHaveAttribute("aria-busy", "true");
    await userEvent.click(button);
    expect(waiting.register).not.toHaveBeenCalled();
    const skip = screen.getByRole("button", { name: en.enrollment.skip });
    expect(skip).toHaveAttribute("aria-disabled", "true");
    await userEvent.click(skip);
    expect(onSkip).not.toHaveBeenCalled();
  });

  it("reports the new passkey, calls onRegistered and focuses 'add another'", () => {
    const onRegistered = vi.fn();
    hook.mockReturnValue(enrollmentHook({ state: { status: "waiting" } }));
    const { rerender } = render(ui({ onRegistered }));
    hook.mockReturnValue(
      enrollmentHook({ state: { status: "registered", credentialId: "cred-1" } }),
    );
    rerender(ui({ onRegistered }));
    expect(onRegistered).toHaveBeenCalledWith("cred-1");
    expect(screen.getByRole("status")).toHaveTextContent(en.enrollment.registered);
    expect(screen.getByRole("button", { name: en.enrollment.addAnother })).toHaveFocus();
  });

  it("names an authenticator that holds a passkey already", () => {
    hook.mockReturnValue(
      enrollmentHook({ error: { code: "webauthn_failed", name: "InvalidStateError" } }),
    );
    render(ui());
    expect(screen.getByRole("alert").textContent).toBe(en.enrollment.alreadyRegistered);
  });

  it("asks the page for a step-up once when the handler wants one", () => {
    const onStepUpRequired = vi.fn();
    const error = { code: "step_up_required", status: 403 } as const;
    hook.mockReturnValue(enrollmentHook({ error }));
    const { rerender } = render(ui({ onStepUpRequired }));
    rerender(ui({ onStepUpRequired }));
    expect(onStepUpRequired).toHaveBeenCalledTimes(1);
    expect(screen.getByRole("alert").textContent).toBe(en.enrollment.stepUpRequired);
  });

  it("has no axe violations", async () => {
    hook.mockReturnValue(enrollmentHook({ error: { code: "webauthn_cancelled" } }));
    const { container } = render(ui({ onSkip: vi.fn() }));
    await expectNoAxeViolations(container);
  });
});
