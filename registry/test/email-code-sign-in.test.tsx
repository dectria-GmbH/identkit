import { useEmailSignIn } from "@identkit/react";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { EmailCodeSignIn } from "@/components/identkit/email-code-sign-in";
import { de } from "@/lib/identkit/messages/de";
import { en } from "@/lib/identkit/messages/en";
import { expectNoAxeViolations } from "./axe";
import { codeSent, emailHook, SESSION } from "./hooks";

vi.mock("@identkit/react", async (original) => ({
  ...(await original<typeof import("@identkit/react")>()),
  useEmailSignIn: vi.fn(),
}));
const hook = vi.mocked(useEmailSignIn);

const ui = (props: Partial<Parameters<typeof EmailCodeSignIn>[0]> = {}) => (
  <EmailCodeSignIn messages={en} {...props} />
);

describe("EmailCodeSignIn", () => {
  it("asks for the address in a field that also offers passkey autofill", async () => {
    const result = emailHook();
    hook.mockReturnValue(result);
    render(ui());
    const field = screen.getByLabelText(en.common.emailLabel);
    expect(field).toHaveAttribute("type", "email");
    expect(field).toHaveAttribute("autocomplete", "username webauthn");
    await userEvent.type(field, "  person@example.com ");
    await userEvent.click(screen.getByRole("button", { name: en.emailCode.submitEmail }));
    expect(result.requestCode).toHaveBeenCalledWith("person@example.com");
  });

  it("does not take focus on mount", () => {
    hook.mockReturnValue(emailHook());
    render(ui());
    expect(document.body).toHaveFocus();
  });

  it("renders the sent code the same way for every address", () => {
    hook.mockReturnValue(emailHook({ state: codeSent("known@example.com") }));
    const { container, rerender } = render(ui());
    const known = container.textContent?.replace("known@example.com", "ADDRESS");
    hook.mockReturnValue(emailHook({ state: codeSent("unknown@example.com") }));
    rerender(ui());
    expect(container.textContent?.replace("unknown@example.com", "ADDRESS")).toBe(known);
    expect(screen.getByText(/a code is on its way/)).toBeInTheDocument();
  });

  it("takes the code in one field for one-time codes and sends it without spaces", async () => {
    const result = emailHook({ state: codeSent() });
    hook.mockReturnValue(result);
    render(ui());
    const field = screen.getByLabelText(en.common.codeLabel);
    expect(field).toHaveAttribute("autocomplete", "one-time-code");
    expect(field).toHaveAttribute("inputmode", "numeric");
    expect(field).toHaveAttribute("type", "text");
    await userEvent.type(field, "1234 5678");
    await userEvent.click(screen.getByRole("button", { name: en.emailCode.submitCode }));
    expect(result.verifyCode).toHaveBeenCalledWith("12345678");
  });

  it("moves focus to the code field when the code is sent, and back after a wrong code", () => {
    hook.mockReturnValue(emailHook());
    const { rerender } = render(ui());
    hook.mockReturnValue(emailHook({ state: codeSent() }));
    rerender(ui());
    const field = screen.getByLabelText(en.common.codeLabel);
    expect(field).toHaveFocus();
    // The description also names the error region, which is empty here.
    const sent = en.emailCode.codeSent.replace("{email}", "person@example.com");
    expect(field).toHaveAccessibleDescription(
      expect.stringContaining(`${sent} ${en.emailCode.codeHint}`),
    );

    field.blur();
    hook.mockReturnValue(
      emailHook({ state: codeSent(), error: { code: "invalid_code", status: 400 } }),
    );
    rerender(ui());
    expect(field).toHaveFocus();
    expect(field).toHaveAttribute("aria-invalid", "true");
    expect(screen.getByRole("alert")).toHaveTextContent(en.emailCode.wrongCode);
  });

  it("moves focus back to the address field when the person starts again", async () => {
    const result = emailHook({ state: codeSent() });
    hook.mockReturnValue(result);
    const { rerender } = render(ui());
    await userEvent.click(screen.getByRole("button", { name: en.emailCode.otherAddress }));
    expect(result.reset).toHaveBeenCalled();
    hook.mockReturnValue(emailHook());
    rerender(ui());
    expect(screen.getByLabelText(en.common.emailLabel)).toHaveFocus();
  });

  it("holds the resend button during the cooldown and shows the countdown as a timer", async () => {
    const waiting = emailHook({ state: codeSent(), cooldown: 28 });
    hook.mockReturnValue(waiting);
    const { rerender } = render(ui());
    const resend = screen.getByRole("button", { name: en.emailCode.resend });
    // It stays focusable while it waits, so a pressed button keeps the focus, and it names the
    // countdown as the reason.
    expect(resend).toHaveAttribute("aria-disabled", "true");
    expect(resend).toHaveAccessibleDescription(en.emailCode.resendIn.replace("{time}", "0:28"));
    await userEvent.click(resend);
    expect(resend).toHaveFocus();
    await userEvent.keyboard("{Enter}");
    await userEvent.keyboard(" ");
    expect(waiting.resend).not.toHaveBeenCalled();
    expect(screen.getByRole("timer")).toHaveTextContent("0:28");
    hook.mockReturnValue(emailHook({ state: codeSent(), cooldown: 1 }));
    rerender(ui());
    expect(screen.getByRole("timer")).toHaveTextContent("0:01");
    hook.mockReturnValue(emailHook({ state: codeSent(), cooldown: 0 }));
    rerender(ui());
    expect(resend).not.toHaveAttribute("aria-disabled");
    expect(resend).not.toHaveAttribute("aria-describedby");
    expect(screen.queryByRole("timer")).toBeNull();
  });

  it("shows a rate limit as one generic text and a countdown until it ends", () => {
    const error = { code: "rate_limited", status: 429, retryAfter: 300 } as const;
    hook.mockReturnValue(emailHook({ error, retryAfter: 299 }));
    const { rerender } = render(ui());
    expect(screen.getByRole("alert")).toHaveTextContent(en.common.rateLimited);
    expect(screen.getByRole("timer")).toHaveTextContent("4:59");
    hook.mockReturnValue(emailHook({ error, retryAfter: 61 }));
    rerender(ui());
    expect(screen.getByRole("timer")).toHaveTextContent("1:01");
    hook.mockReturnValue(emailHook({ error, retryAfter: 0 }));
    rerender(ui());
    expect(screen.getByRole("alert")).toBeEmptyDOMElement();
    expect(screen.queryByRole("timer")).toBeNull();
  });

  it("names one wait in the code field's description once the countdown ticks", () => {
    const error = { code: "rate_limited", status: 429, retryAfter: 900 } as const;
    hook.mockReturnValue(emailHook({ state: codeSent(), error, retryAfter: 900 }));
    const { rerender } = render(ui());
    hook.mockReturnValue(emailHook({ state: codeSent(), error, retryAfter: 899 }));
    rerender(ui());
    const description = screen.getByLabelText(en.common.codeLabel).getAttribute("aria-describedby");
    const text = (description ?? "")
      .split(" ")
      .map((id) => document.getElementById(id)?.textContent ?? "")
      .join(" ");
    expect(text.match(/\d+:\d\d/g)).toEqual(["14:59"]);
  });

  it("shows a rate limit without an end as a text without a countdown", () => {
    const error = { code: "rate_limited", status: 429, retryAfter: null } as const;
    hook.mockReturnValue(emailHook({ error }));
    render(ui());
    expect(screen.getByRole("alert")).toHaveTextContent(en.common.rateLimitedLater);
    expect(screen.queryByRole("timer")).toBeNull();
  });

  it("keeps empty live regions in the page and reports progress in the status region", () => {
    hook.mockReturnValue(emailHook());
    const { rerender } = render(ui());
    expect(screen.getByRole("status")).toBeEmptyDOMElement();
    expect(screen.getByRole("alert")).toBeEmptyDOMElement();
    hook.mockReturnValue(emailHook({ state: { ...codeSent(), status: "verifying" } }));
    rerender(ui());
    expect(screen.getByRole("status")).toHaveTextContent(en.common.working);
    const submit = screen.getByRole("button", { name: en.emailCode.submitCode });
    expect(submit).toHaveAttribute("aria-disabled", "true");
    expect(submit).toHaveAttribute("aria-busy", "true");
  });

  it("keeps the focus on a pressed submit button through the request and after a failure", async () => {
    const idle = emailHook();
    hook.mockReturnValue(idle);
    const { rerender } = render(ui());
    await userEvent.type(screen.getByLabelText(en.common.emailLabel), "person@example.com");
    const submit = screen.getByRole("button", { name: en.emailCode.submitEmail });
    await userEvent.click(submit);
    expect(idle.requestCode).toHaveBeenCalledTimes(1);

    hook.mockReturnValue(
      emailHook({ state: { status: "requesting", email: "person@example.com" } }),
    );
    rerender(ui());
    expect(submit).toHaveFocus();
    expect(submit).toHaveAttribute("aria-disabled", "true");
    expect(submit).toHaveAttribute("aria-busy", "true");

    hook.mockReturnValue(emailHook({ error: { code: "network_error" } }));
    rerender(ui());
    expect(submit).toHaveFocus();
    expect(submit).not.toHaveAttribute("aria-disabled");
    expect(submit).not.toHaveAttribute("aria-busy");
  });

  it("sends no second address while the first request runs", async () => {
    const requesting = emailHook({ state: { status: "requesting", email: "person@example.com" } });
    hook.mockReturnValue(requesting);
    render(ui());
    await userEvent.type(screen.getByLabelText(en.common.emailLabel), "person@example.com{Enter}");
    await userEvent.click(screen.getByRole("button", { name: en.emailCode.submitEmail }));
    expect(requesting.requestCode).not.toHaveBeenCalled();
  });

  it("checks no second code while the first check runs", async () => {
    const verifying = emailHook({ state: { ...codeSent(), status: "verifying" } });
    hook.mockReturnValue(verifying);
    render(ui());
    await userEvent.type(screen.getByLabelText(en.common.codeLabel), "12345678{Enter}");
    expect(verifying.verifyCode).not.toHaveBeenCalled();
  });

  it("calls onSignedIn once, also when the screen renders again", () => {
    const onSignedIn = vi.fn();
    hook.mockReturnValue(emailHook({ state: { status: "signed_in", session: SESSION } }));
    const { rerender } = render(ui({ onSignedIn }));
    rerender(ui({ onSignedIn }));
    expect(onSignedIn).toHaveBeenCalledTimes(1);
    expect(onSignedIn).toHaveBeenCalledWith(SESSION);
    expect(screen.getByRole("status")).toHaveTextContent(en.common.signedIn);
  });

  it("hands the methods of a second factor to onSecondFactor", () => {
    const onSecondFactor = vi.fn();
    hook.mockReturnValue(
      emailHook({
        state: {
          status: "second_factor_required",
          methods: ["passkey", "totp"],
          expiresAt: "2026-12-04T10:05:00.000Z",
        },
      }),
    );
    render(ui({ onSecondFactor }));
    expect(onSecondFactor).toHaveBeenCalledWith(["passkey", "totp"]);
  });

  it("says so if the account cannot finish the sign-in this way, and offers a restart", async () => {
    const onSecondFactorUnavailable = vi.fn();
    const result = emailHook({
      state: { status: "second_factor_unavailable", reason: "method_not_allowed" },
    });
    hook.mockReturnValue(emailHook({ state: codeSent() }));
    const { rerender } = render(ui({ onSecondFactorUnavailable }));
    hook.mockReturnValue(result);
    rerender(ui({ onSecondFactorUnavailable }));
    expect(screen.getByRole("alert")).toHaveTextContent(en.common.secondFactorUnavailable);
    expect(screen.getByRole("button", { name: en.emailCode.otherAddress })).toHaveFocus();
    expect(onSecondFactorUnavailable).toHaveBeenCalledWith("method_not_allowed");
    await userEvent.click(screen.getByRole("button", { name: en.emailCode.otherAddress }));
    expect(result.reset).toHaveBeenCalled();
  });

  it("renders German texts from the de messages", () => {
    hook.mockReturnValue(emailHook());
    render(ui({ messages: de }));
    expect(screen.getByRole("heading", { name: de.emailCode.title })).toBeInTheDocument();
    expect(screen.getByLabelText(de.common.emailLabel)).toBeInTheDocument();
  });

  it("has no axe violations in each step", async () => {
    hook.mockReturnValue(emailHook());
    const { container, rerender } = render(ui());
    await expectNoAxeViolations(container);
    hook.mockReturnValue(
      emailHook({
        state: codeSent(),
        cooldown: 20,
        error: { code: "invalid_code", status: 400 },
      }),
    );
    rerender(ui());
    await expectNoAxeViolations(container);
    expect(within(container).getByRole("timer")).toBeInTheDocument();
  });
});
