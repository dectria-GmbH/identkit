import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { EmailCodeSignIn } from "@/components/identkit/email-code-sign-in";
import { LinkSignIn } from "@/components/identkit/link-sign-in";
import { en } from "@/lib/identkit/messages/en";
import { example } from "@/lib/server/identkit";
import { createTab } from "./browser";

// The installed screens against the real route handler of this app, with its in-memory store.

const lastMail = (to: string) => example.outbox.findLast((mail) => mail.to === to);

describe("installed screens with the route handler", () => {
  it("signs in with a mailed code", async () => {
    const tab = createTab();
    const onSignedIn = vi.fn();
    render(<EmailCodeSignIn messages={en} onSignedIn={onSignedIn} />, { wrapper: tab.wrapper });
    await userEvent.type(screen.getByLabelText(en.common.emailLabel), "code@example.com");
    await userEvent.click(screen.getByRole("button", { name: en.emailCode.submitEmail }));
    const field = await screen.findByLabelText(en.common.codeLabel);
    await waitFor(() => expect(field).toHaveFocus());
    expect(screen.getByText(/code@example\.com/)).toBeInTheDocument();

    const code = lastMail("code@example.com")?.code ?? "";
    await userEvent.type(field, code);
    await userEvent.click(screen.getByRole("button", { name: en.emailCode.submitCode }));
    await waitFor(() => expect(onSignedIn).toHaveBeenCalledTimes(1));
    expect(onSignedIn.mock.calls[0]?.[0]).toMatchObject({ authMethods: ["email_otp"] });
    expect(screen.getByRole("status")).toHaveTextContent(en.common.signedIn);
  });

  it("shows a wrong code and keeps the person in the code step", async () => {
    const tab = createTab();
    render(<EmailCodeSignIn messages={en} />, { wrapper: tab.wrapper });
    await userEvent.type(screen.getByLabelText(en.common.emailLabel), "wrong@example.com");
    await userEvent.click(screen.getByRole("button", { name: en.emailCode.submitEmail }));
    const field = await screen.findByLabelText(en.common.codeLabel);
    const code = lastMail("wrong@example.com")?.code ?? "";
    const wrong = code.endsWith("0") ? `${code.slice(0, -1)}1` : `${code.slice(0, -1)}0`;
    await userEvent.type(field, wrong);
    await userEvent.click(screen.getByRole("button", { name: en.emailCode.submitCode }));
    await waitFor(() =>
      expect(screen.getByRole("alert")).toHaveTextContent(en.emailCode.wrongCode),
    );
    expect(field).toHaveFocus();
  });

  it("signs in with a link only after the click", async () => {
    const tab = createTab();
    await tab.client.linkRequest({ email: "link@example.com" });
    const link = new URL(lastMail("link@example.com")?.link ?? "http://x/");
    // The final path of the page, so that no locale redirect repeats the token.
    expect(link.pathname).toBe("/de/link");
    const token = link.searchParams.get("token");
    const onSignedIn = vi.fn();
    render(<LinkSignIn token={token} messages={en} onSignedIn={onSignedIn} />, {
      wrapper: tab.wrapper,
    });
    const confirm = await screen.findByRole("button", { name: en.link.confirm });
    expect(screen.getByText("Sign in as link@example.com?")).toBeInTheDocument();
    expect(await tab.client.session()).toMatchObject({ ok: true, data: { status: "signed_out" } });
    await userEvent.click(confirm);
    await waitFor(() => expect(onSignedIn).toHaveBeenCalledTimes(1));
    expect(await tab.client.session()).toMatchObject({ ok: true, data: { status: "signed_in" } });
  });
});
