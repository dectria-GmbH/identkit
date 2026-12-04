"use client";

import { useEffect, useEffectEvent, useId, type FormEvent } from "react";
import { useSecondFactor, type SecondFactorState } from "@identkit/react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { ErrorNotice, StatusText } from "@/components/identkit/form-notice";
import type { IdentkitMessages } from "@/lib/identkit/messages";
import { noticeFor } from "@/lib/identkit/notice";
import { useFocusOnChange } from "@/lib/identkit/use-focus-on-change";

type SignedIn = Extract<SecondFactorState, { status: "signed_in" }>;

export interface SecondFactorProps {
  /**
   * The methods of the `second_factor_required` answer. After an OpenID Connect redirect the
   * page does not know them: pass every method that your policy allows.
   */
  methods: readonly ("passkey" | "totp")[];
  messages: Pick<IdentkitMessages, "common" | "secondFactor">;
  onSignedIn?: (session: SignedIn["session"]) => void;
  /** Called by the "start again" button after the pending sign-in expired. */
  onRestart?: () => void;
  className?: string;
}

/** The second step of a sign-in: a passkey or a code of an authenticator app. */
export function SecondFactor({
  methods,
  messages,
  onSignedIn,
  onRestart,
  className,
}: SecondFactorProps) {
  const { common, secondFactor: m } = messages;
  const { state, error, retryAfter, verifyTotp, verifyPasskey } = useSecondFactor();
  const id = useId();
  const busy = state.status === "verifying";
  // Held buttons only look disabled, so a pressed button keeps the focus. Enter in the field
  // still submits the form, so the submit checks `held` itself.
  const held = busy || state.status === "signed_in";
  const passkeyFailed = error !== null && error.code.startsWith("webauthn_");
  // A wrong code focuses the code field again; an expired sign-in focuses "start again".
  const totpRef = useFocusOnChange<HTMLInputElement>(
    state.status === "idle" && error?.code === "invalid_code" ? error : null,
  );
  const restartRef = useFocusOnChange<HTMLButtonElement>(state.status);

  const finished = useEffectEvent((done: SecondFactorState) => {
    if (done.status === "signed_in") onSignedIn?.(done.session);
  });
  useEffect(() => {
    finished(state);
  }, [state]);

  const notice =
    state.status === "expired"
      ? null
      : passkeyFailed
        ? { kind: "text" as const, text: m.passkeyFailed }
        : noticeFor(error, common, {
            invalid_code: m.wrongCode,
            invalid_credential: m.passkeyFailed,
          });

  const submitTotp = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (held) return;
    const code = new FormData(event.currentTarget).get("code");
    if (typeof code === "string") void verifyTotp(code.replace(/\s+/g, ""));
  };

  return (
    <Card className={className}>
      <CardHeader>
        <CardTitle>
          <h2>{m.title}</h2>
        </CardTitle>
        <CardDescription>{m.description}</CardDescription>
      </CardHeader>
      <CardContent className="grid gap-4">
        {state.status === "expired" ? (
          <div className="grid gap-2">
            <p role="alert" className="text-sm text-destructive">
              {m.expired}
            </p>
            <Button ref={restartRef} type="button" onClick={onRestart}>
              {m.restart}
            </Button>
          </div>
        ) : (
          <>
            {methods.includes("passkey") ? (
              <Button
                type="button"
                variant={methods.includes("totp") ? "outline" : "default"}
                aria-disabled={held || undefined}
                aria-busy={busy || undefined}
                onClick={() => {
                  if (!held) void verifyPasskey();
                }}
              >
                {m.passkeyButton}
              </Button>
            ) : null}
            {methods.includes("passkey") && methods.includes("totp") ? (
              <p className="text-center text-sm text-muted-foreground">{m.or}</p>
            ) : null}
            {methods.includes("totp") ? (
              <form className="grid gap-4" onSubmit={submitTotp} aria-busy={busy}>
                <div className="grid gap-2">
                  <Label htmlFor={`${id}-totp`}>{m.totpLabel}</Label>
                  <Input
                    ref={totpRef}
                    id={`${id}-totp`}
                    name="code"
                    type="text"
                    required
                    inputMode="numeric"
                    autoComplete="one-time-code"
                    spellCheck={false}
                    onFocus={(event) => event.currentTarget.select()}
                    aria-invalid={error?.code === "invalid_code" ? true : undefined}
                    aria-describedby={`${id}-error`}
                  />
                </div>
                <Button
                  type="submit"
                  aria-disabled={held || undefined}
                  aria-busy={busy || undefined}
                >
                  {m.totpSubmit}
                </Button>
              </form>
            ) : null}
          </>
        )}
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
