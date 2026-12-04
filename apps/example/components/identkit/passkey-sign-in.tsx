"use client";

import { useEffect, useEffectEvent } from "react";
import { usePasskeySignIn, type PasskeySignInState } from "@identkit/react";
import { cn } from "cn";
import { Button } from "@/components/ui/button";
import { ErrorNotice, StatusText } from "@/components/identkit/form-notice";
import type { IdentkitMessages } from "@/lib/identkit/messages";
import { noticeFor } from "@/lib/identkit/notice";

type SignedIn = Extract<PasskeySignInState, { status: "signed_in" }>;
type SecondFactor = Extract<PasskeySignInState, { status: "second_factor_required" }>;

export interface PasskeySignInProps {
  messages: Pick<IdentkitMessages, "common" | "passkey">;
  /**
   * Offer passkeys in the autofill of the e-mail field on the same page (default true). The
   * field needs `autocomplete="username webauthn"`, as in `<EmailCodeSignIn />`.
   */
  autofill?: boolean;
  onSignedIn?: (session: SignedIn["session"]) => void;
  onSecondFactor?: (methods: SecondFactor["methods"]) => void;
  className?: string;
}

/**
 * The passkey button, plus passkey autofill in the e-mail field of the page. Every failed
 * attempt shows the same text, so the screen does not tell why a passkey was refused.
 */
export function PasskeySignIn({
  messages,
  autofill = true,
  onSignedIn,
  onSecondFactor,
  className,
}: PasskeySignInProps) {
  const { common, passkey: m } = messages;
  const passkey = usePasskeySignIn({ autofill });
  const { state, error, retryAfter, signIn } = passkey;
  const busy = state.status === "waiting" || state.status === "verifying";

  const finished = useEffectEvent((done: PasskeySignInState) => {
    if (done.status === "signed_in") onSignedIn?.(done.session);
    if (done.status === "second_factor_required") onSecondFactor?.(done.methods);
  });
  useEffect(() => {
    finished(state);
  }, [state]);

  // One text for every failure that is not a rate limit.
  const notice = noticeFor(error, common, {}, m.failed);

  return (
    <div className={cn("grid gap-2", className)}>
      <Button
        type="button"
        variant="outline"
        disabled={busy || state.status === "signed_in"}
        aria-busy={busy}
        onClick={() => void signIn()}
      >
        {m.button}
      </Button>
      {passkey.autofill === "listening" ? (
        <p className="text-sm text-muted-foreground">{m.autofillHint}</p>
      ) : null}
      <ErrorNotice notice={notice} retryAfter={retryAfter} common={common} />
      <StatusText>
        {state.status === "waiting"
          ? m.waiting
          : state.status === "verifying"
            ? common.working
            : state.status === "signed_in"
              ? common.signedIn
              : null}
      </StatusText>
    </div>
  );
}
