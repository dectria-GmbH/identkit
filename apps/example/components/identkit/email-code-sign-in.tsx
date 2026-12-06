"use client";

import { useEffect, useEffectEvent, useId, type FormEvent } from "react";
import { useEmailSignIn, type EmailSignInState } from "@identkit/react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Countdown, ErrorNotice, StatusText } from "@/components/identkit/form-notice";
import { format, type IdentkitMessages } from "@/lib/identkit/messages";
import { noticeFor } from "@/lib/identkit/notice";
import { useFocusOnChange } from "@/lib/identkit/use-focus-on-change";

type SignedIn = Extract<EmailSignInState, { status: "signed_in" }>;
type SecondFactor = Extract<EmailSignInState, { status: "second_factor_required" }>;
type Unavailable = Extract<EmailSignInState, { status: "second_factor_unavailable" }>;

export interface EmailCodeSignInProps {
  messages: Pick<IdentkitMessages, "common" | "emailCode">;
  /** Called once after the sign-in. */
  onSignedIn?: (session: SignedIn["session"]) => void;
  /** Called once if the account needs a second factor. Show the second-factor screen then. */
  onSecondFactor?: (methods: SecondFactor["methods"]) => void;
  /**
   * Called once if the policy needs a second method that the account cannot use here. The
   * screen shows `common.secondFactorUnavailable`.
   */
  onSecondFactorUnavailable?: (reason: Unavailable["reason"]) => void;
  /** `digits` opens the number keyboard on phones. Use `text` for a code with letters. */
  codeAlphabet?: "digits" | "text";
  className?: string;
}

/**
 * Sign-in by e-mail code: the address, then the code, with a resend after the cooldown. The
 * e-mail field carries `autocomplete="username webauthn"`, so passkey autofill of
 * `<PasskeySignIn />` on the same page offers passkeys in it.
 */
export function EmailCodeSignIn({
  messages,
  onSignedIn,
  onSecondFactor,
  onSecondFactorUnavailable,
  codeAlphabet = "digits",
  className,
}: EmailCodeSignInProps) {
  const { common, emailCode: m } = messages;
  const { state, error, retryAfter, cooldown, requestCode, resend, verifyCode, reset } =
    useEmailSignIn();
  const id = useId();
  const phase =
    state.status === "idle" || state.status === "requesting"
      ? "email"
      : state.status === "code_sent" || state.status === "verifying"
        ? "code"
        : "done";
  const busy = state.status === "requesting" || state.status === "verifying";
  // Resend only looks disabled while it waits, so a pressed button keeps the focus.
  const resendHeld = busy || cooldown > 0;
  // Focus follows the step; a wrong code focuses the code field again.
  const emailRef = useFocusOnChange<HTMLInputElement>(phase === "email" ? "email" : null);
  const codeRef = useFocusOnChange<HTMLInputElement>(phase === "code" ? (error ?? "code") : null);
  const restartRef = useFocusOnChange<HTMLButtonElement>(
    state.status === "second_factor_unavailable" ? "restart" : null,
  );

  const finished = useEffectEvent((done: EmailSignInState) => {
    if (done.status === "signed_in") onSignedIn?.(done.session);
    if (done.status === "second_factor_required") onSecondFactor?.(done.methods);
    if (done.status === "second_factor_unavailable") onSecondFactorUnavailable?.(done.reason);
  });
  useEffect(() => {
    finished(state);
  }, [state]);

  const notice =
    state.status === "second_factor_unavailable"
      ? ({ kind: "text", text: common.secondFactorUnavailable } as const)
      : noticeFor(error, common, {
          invalid_code: m.wrongCode,
          expired: m.codeExpired,
          invalid_request: phase === "email" ? m.invalidEmail : common.failed,
        });

  // Busy buttons only look disabled, so a pressed button keeps the focus. Enter in a field still
  // submits the form, so each submit checks `busy` itself.
  const submitEmail = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (busy) return;
    const email = new FormData(event.currentTarget).get("email");
    if (typeof email === "string") void requestCode(email.trim());
  };
  const submitCode = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (busy) return;
    const code = new FormData(event.currentTarget).get("code");
    if (typeof code === "string") void verifyCode(code.replace(/\s+/g, ""));
  };

  return (
    <Card className={className}>
      <CardHeader>
        <CardTitle>
          <h2>{phase === "code" ? m.codeTitle : m.title}</h2>
        </CardTitle>
        {phase === "email" ? <CardDescription>{m.description}</CardDescription> : null}
      </CardHeader>
      <CardContent className="grid gap-4">
        {phase === "email" ? (
          <form className="grid gap-4" onSubmit={submitEmail} aria-busy={busy}>
            <div className="grid gap-2">
              <Label htmlFor={`${id}-email`}>{common.emailLabel}</Label>
              <Input
                ref={emailRef}
                id={`${id}-email`}
                name="email"
                type="email"
                required
                autoComplete="username webauthn"
                autoCapitalize="none"
                spellCheck={false}
                aria-invalid={error?.code === "invalid_request" ? true : undefined}
                aria-describedby={`${id}-error`}
              />
            </div>
            <Button type="submit" aria-disabled={busy || undefined} aria-busy={busy || undefined}>
              {m.submitEmail}
            </Button>
          </form>
        ) : null}
        {phase === "code" && (state.status === "code_sent" || state.status === "verifying") ? (
          <>
            <div className="grid gap-1">
              <p id={`${id}-sent`} className="text-sm">
                {format(m.codeSent, { email: state.email })}
              </p>
              <p id={`${id}-hint`} className="text-sm text-muted-foreground">
                {m.codeHint}
              </p>
            </div>
            <form className="grid gap-4" onSubmit={submitCode} aria-busy={busy}>
              <div className="grid gap-2">
                <Label htmlFor={`${id}-code`}>{common.codeLabel}</Label>
                <Input
                  ref={codeRef}
                  id={`${id}-code`}
                  name="code"
                  type="text"
                  required
                  inputMode={codeAlphabet === "digits" ? "numeric" : "text"}
                  autoComplete="one-time-code"
                  autoCapitalize="none"
                  spellCheck={false}
                  onFocus={(event) => event.currentTarget.select()}
                  aria-invalid={error?.code === "invalid_code" ? true : undefined}
                  aria-describedby={`${id}-sent ${id}-hint ${id}-error`}
                />
              </div>
              <Button type="submit" aria-disabled={busy || undefined} aria-busy={busy || undefined}>
                {m.submitCode}
              </Button>
            </form>
            <div className="grid gap-2">
              <Button
                type="button"
                variant="outline"
                aria-disabled={resendHeld || undefined}
                aria-describedby={cooldown > 0 ? `${id}-resend-wait` : undefined}
                onClick={() => {
                  if (!resendHeld) void resend();
                }}
              >
                {m.resend}
              </Button>
              {cooldown > 0 ? (
                <Countdown id={`${id}-resend-wait`} template={m.resendIn} seconds={cooldown} />
              ) : null}
              <Button type="button" variant="ghost" onClick={reset}>
                {m.otherAddress}
              </Button>
            </div>
          </>
        ) : null}
        {state.status === "second_factor_unavailable" ? (
          <Button ref={restartRef} type="button" variant="ghost" onClick={reset}>
            {m.otherAddress}
          </Button>
        ) : null}
        <div id={`${id}-error`}>
          <ErrorNotice notice={notice} retryAfter={retryAfter} common={common} />
        </div>
        <StatusText>
          {busy ? common.working : state.status === "signed_in" ? common.signedIn : null}
        </StatusText>
      </CardContent>
    </Card>
  );
}
