import { useLinkSignIn } from "@identkit/react";
import { act, fireEvent, render, screen } from "@testing-library/react";
import { StrictMode } from "react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { LinkSignIn } from "@/components/identkit/link-sign-in";
import { en } from "@/lib/identkit/messages/en";
import { expectNoAxeViolations } from "./axe";
import { linkHook, SESSION } from "./hooks";

vi.mock("@identkit/react", async (original) => ({
  ...(await original<typeof import("@identkit/react")>()),
  useLinkSignIn: vi.fn(),
}));
const hook = vi.mocked(useLinkSignIn);

const VALID = {
  status: "valid",
  email: "person@example.com",
  expiresAt: "2026-12-04T10:10:00.000Z",
} as const;

const ui = (props: Partial<Parameters<typeof LinkSignIn>[0]> = {}) => (
  <LinkSignIn token="link-token" messages={en} {...props} />
);

describe("LinkSignIn", () => {
  it("checks the link and says so in the status region", () => {
    hook.mockReturnValue(linkHook());
    render(ui());
    expect(hook).toHaveBeenCalledWith("link-token");
    expect(screen.getByRole("status")).toHaveTextContent(en.link.checking);
  });

  it("signs in only when the person presses the button, never on load", async () => {
    const result = linkHook({ state: VALID });
    hook.mockReturnValue(result);
    render(ui());
    // Effects and a pending microtask had their chance to run.
    await act(async () => {});
    expect(result.confirm).not.toHaveBeenCalled();
    expect(screen.getByText("Sign in as person@example.com?")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: en.link.confirm }));
    expect(result.confirm).toHaveBeenCalledTimes(1);
  });

  it("does not sign in on focus, blur or the double effects of StrictMode", async () => {
    const result = linkHook({ state: VALID });
    hook.mockReturnValue(result);
    render(<StrictMode>{ui()}</StrictMode>);
    await act(async () => {});
    const button = screen.getByRole("button", { name: en.link.confirm });
    fireEvent.focus(button);
    fireEvent.blur(button);
    fireEvent.pointerEnter(button);
    fireEvent.keyDown(button, { key: "Tab" });
    expect(result.confirm).not.toHaveBeenCalled();
  });

  it("offers a new check after a failed one, and holds it while a limit runs", async () => {
    const result = linkHook({
      state: { status: "idle" },
      error: { code: "network_error" },
    });
    hook.mockReturnValue(result);
    const { rerender } = render(ui());
    expect(screen.getByRole("alert")).toHaveTextContent(en.common.networkError);
    await userEvent.click(screen.getByRole("button", { name: en.link.retry }));
    expect(result.inspect).toHaveBeenCalledTimes(1);
    expect(result.confirm).not.toHaveBeenCalled();

    hook.mockReturnValue(
      linkHook({
        state: { status: "idle" },
        error: { code: "rate_limited", status: 429, retryAfter: 60 },
        retryAfter: 59,
      }),
    );
    rerender(ui());
    expect(screen.getByRole("button", { name: en.link.retry })).toHaveAttribute(
      "aria-disabled",
      "true",
    );
  });

  it.each([["invalid_request"], ["not_found"], ["invalid_origin"]] as const)(
    "offers a new link instead of a second check after %s",
    (code) => {
      hook.mockReturnValue(linkHook({ state: { status: "idle" }, error: { code, status: 400 } }));
      render(ui({ requestNewLink: <a href="/sign-in">{en.link.requestNew}</a> }));
      expect(screen.queryByRole("button", { name: en.link.retry })).toBeNull();
      expect(screen.getByRole("link", { name: en.link.requestNew })).toBeInTheDocument();
    },
  );

  it("offers no new check without a token", () => {
    hook.mockReturnValue(linkHook({ state: { status: "idle" }, error: { code: "network_error" } }));
    render(ui({ token: null }));
    expect(screen.queryByRole("button", { name: en.link.retry })).toBeNull();
  });

  it("says so if the account cannot finish the sign-in this way", () => {
    const onSecondFactorUnavailable = vi.fn();
    hook.mockReturnValue(
      linkHook({ state: { status: "second_factor_unavailable", reason: "enrolment_required" } }),
    );
    render(ui({ onSecondFactorUnavailable }));
    expect(screen.getByRole("alert")).toHaveTextContent(en.common.secondFactorUnavailable);
    expect(onSecondFactorUnavailable).toHaveBeenCalledWith("enrolment_required");
  });

  it("moves focus to the button when the link is valid", () => {
    hook.mockReturnValue(linkHook());
    const { rerender } = render(ui());
    hook.mockReturnValue(linkHook({ state: VALID }));
    rerender(ui());
    expect(screen.getByRole("button", { name: en.link.confirm })).toHaveFocus();
  });

  it("offers a new link for a used or expired one", () => {
    hook.mockReturnValue(
      linkHook({ state: { status: "invalid" }, error: { code: "invalid_link", status: 400 } }),
    );
    render(ui({ requestNewLink: <a href="/sign-in">{en.link.requestNew}</a> }));
    const alerts = screen.getAllByRole("alert");
    expect(alerts.map((alert) => alert.textContent).filter(Boolean)).toEqual([en.link.invalid]);
    expect(screen.getByRole("link", { name: en.link.requestNew })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: en.link.confirm })).toBeNull();
  });

  it("says that the link is incomplete if the URL has no token", () => {
    hook.mockReturnValue(linkHook({ state: { status: "idle" } }));
    render(ui({ token: null }));
    expect(hook).toHaveBeenCalledWith(null);
    expect(screen.getByText(en.link.missing)).toBeInTheDocument();
  });

  it("shows nothing about a missing token while the page still reads the URL", () => {
    hook.mockReturnValue(linkHook({ state: { status: "idle" } }));
    render(ui({ token: undefined }));
    expect(screen.queryByText(en.link.missing)).toBeNull();
  });

  it("keeps the button after a limit and shows the countdown", () => {
    const error = { code: "rate_limited", status: 429, retryAfter: 900 } as const;
    hook.mockReturnValue(linkHook({ state: VALID, error, retryAfter: 900 }));
    const { rerender } = render(ui());
    const alert = screen.getByRole("alert");
    expect(alert).toHaveTextContent(en.common.rateLimited);
    // The alert names the starting wait until the first tick; the timer ticks outside it,
    // without a live region.
    expect(alert).toHaveTextContent("You can try again in 15:00.");
    const timer = screen.getByRole("timer");
    expect(alert).not.toContainElement(timer);
    expect(timer).not.toHaveAttribute("aria-live");
    expect(screen.getByRole("button", { name: en.link.confirm })).not.toHaveAttribute(
      "aria-disabled",
    );

    hook.mockReturnValue(linkHook({ state: VALID, error, retryAfter: 899 }));
    rerender(ui());
    expect(alert).toHaveTextContent(en.common.rateLimited);
    expect(alert).not.toHaveTextContent("15:00");
    expect(timer).toHaveTextContent("14:59");
  });

  it("keeps the new check focused through a limit, and runs it once the limit ends", async () => {
    const error = { code: "rate_limited", status: 429, retryAfter: 30 } as const;
    const limited = (retryAfter: number) =>
      linkHook({ state: { status: "idle" }, error, retryAfter });
    const first = linkHook({ state: { status: "idle" }, error: { code: "network_error" } });
    hook.mockReturnValue(first);
    const { rerender } = render(ui());
    await userEvent.click(screen.getByRole("button", { name: en.link.retry }));
    expect(first.inspect).toHaveBeenCalledTimes(1);
    hook.mockReturnValue(linkHook({ state: { status: "inspecting" } }));
    rerender(ui());

    const waiting = limited(30);
    hook.mockReturnValue(waiting);
    rerender(ui());
    const retry = screen.getByRole("button", { name: en.link.retry });
    expect(retry).toHaveFocus();
    expect(retry).toHaveAttribute("aria-disabled", "true");
    expect(retry).toHaveAccessibleDescription(en.common.retryIn.replace("{time}", "0:30"));
    await userEvent.click(retry);
    await userEvent.keyboard("{Enter}");
    expect(waiting.inspect).not.toHaveBeenCalled();

    const ended = limited(0);
    hook.mockReturnValue(ended);
    rerender(ui());
    expect(retry).toHaveFocus();
    expect(retry).not.toHaveAttribute("aria-disabled");
    expect(retry).not.toHaveAttribute("aria-describedby");
    await userEvent.keyboard("{Enter}");
    expect(ended.inspect).toHaveBeenCalledTimes(1);
  });

  it("focuses the new check again when a second check fails", async () => {
    const failed = () => linkHook({ state: { status: "idle" }, error: { code: "network_error" } });
    hook.mockReturnValue(failed());
    const { rerender } = render(ui());
    await userEvent.click(screen.getByRole("button", { name: en.link.retry }));
    hook.mockReturnValue(linkHook({ state: { status: "inspecting" } }));
    rerender(ui());
    expect(screen.queryByRole("button", { name: en.link.retry })).toBeNull();
    hook.mockReturnValue(failed());
    rerender(ui());
    expect(screen.getByRole("button", { name: en.link.retry })).toHaveFocus();
  });

  it.each([
    ["a used link", linkHook({ state: { status: "invalid" } })],
    [
      "an account that cannot finish here",
      linkHook({ state: { status: "second_factor_unavailable", reason: "method_not_allowed" } }),
    ],
    [
      "a check that cannot pass",
      linkHook({ state: { status: "idle" }, error: { code: "invalid_request", status: 400 } }),
    ],
  ])("moves focus from the removed button to the heading after %s", (_, after) => {
    hook.mockReturnValue(linkHook({ state: VALID }));
    const { rerender } = render(ui());
    hook.mockReturnValue(after);
    rerender(ui());
    expect(screen.getByRole("heading", { name: en.link.title })).toHaveFocus();
  });

  it("calls onSignedIn after the confirmed sign-in", () => {
    const onSignedIn = vi.fn();
    hook.mockReturnValue(linkHook({ state: { status: "signed_in", session: SESSION } }));
    render(ui({ onSignedIn }));
    expect(onSignedIn).toHaveBeenCalledWith(SESSION);
  });

  it("has no axe violations", async () => {
    hook.mockReturnValue(linkHook({ state: VALID }));
    const { container } = render(ui());
    await expectNoAxeViolations(container);
  });
});
