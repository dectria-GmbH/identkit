"use client";

import { useEffect, useEffectEvent } from "react";
import { usePasskeyEnrollment, type AuthHookError } from "@identkit/react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { ErrorNotice, StatusText } from "@/components/identkit/form-notice";
import type { IdentkitMessages } from "@/lib/identkit/messages";
import { noticeFor } from "@/lib/identkit/notice";
import { useFocusOnChange } from "@/lib/identkit/use-focus-on-change";

export interface PasskeyEnrollmentProps {
  messages: Pick<IdentkitMessages, "common" | "enrollment">;
  /**
   * The token from an invitation or recovery link. Without it, the session is the grant. The
   * token stays out of the hook state.
   */
  enrollmentToken?: string | null;
  onRegistered?: (credentialId: string) => void;
  /** Shows the "not now" button. Offer passkeys, never force them. */
  onSkip?: () => void;
  /** The account needs a fresh step-up first. Open `<StepUpDialog />`, then try again. */
  onStepUpRequired?: () => void;
  className?: string;
}

/** A browser error at enrolment that means: this authenticator holds a passkey already. */
function alreadyRegistered(error: AuthHookError | null): boolean {
  return error?.code === "webauthn_failed" && error.name === "InvalidStateError";
}

/** Adds a passkey to the signed-in account, or to the account of an enrollment token. */
export function PasskeyEnrollment({
  messages,
  enrollmentToken,
  onRegistered,
  onSkip,
  onStepUpRequired,
  className,
}: PasskeyEnrollmentProps) {
  const { common, enrollment: m } = messages;
  const { state, error, retryAfter, register, reset } = usePasskeyEnrollment(
    enrollmentToken === undefined ? {} : { enrollmentToken },
  );
  // While busy, the buttons only look disabled, so a pressed button keeps the focus.
  const busy = state.status === "waiting" || state.status === "verifying";
  // After a passkey is added, "add another" takes focus; after a reset, the main button does.
  const doneRef = useFocusOnChange<HTMLButtonElement>(state.status === "registered");
  const startRef = useFocusOnChange<HTMLButtonElement>(state.status === "idle");

  const finished = useEffectEvent((credentialId: string) => onRegistered?.(credentialId));
  const stepUp = useEffectEvent(() => onStepUpRequired?.());
  useEffect(() => {
    if (state.status === "registered") finished(state.credentialId);
  }, [state]);
  useEffect(() => {
    if (error?.code === "step_up_required") stepUp();
  }, [error]);

  const notice = alreadyRegistered(error)
    ? { kind: "text" as const, text: m.alreadyRegistered }
    : noticeFor(error, common, {
        webauthn_cancelled: m.cancelled,
        webauthn_failed: m.cancelled,
        step_up_required: m.stepUpRequired,
        invalid_token: m.invalidToken,
        no_session: m.signInRequired,
      });

  return (
    <Card className={className}>
      <CardHeader>
        <CardTitle>
          <h2>{m.title}</h2>
        </CardTitle>
        <CardDescription>{m.description}</CardDescription>
      </CardHeader>
      <CardContent className="grid gap-4">
        {state.status === "registered" ? (
          <Button ref={doneRef} type="button" variant="outline" onClick={reset}>
            {m.addAnother}
          </Button>
        ) : (
          <div className="grid gap-2">
            <Button
              ref={startRef}
              type="button"
              aria-disabled={busy || undefined}
              aria-busy={busy || undefined}
              onClick={() => {
                if (!busy) void register();
              }}
            >
              {m.button}
            </Button>
            {onSkip === undefined ? null : (
              <Button
                type="button"
                variant="ghost"
                aria-disabled={busy || undefined}
                onClick={() => {
                  if (!busy) onSkip();
                }}
              >
                {m.skip}
              </Button>
            )}
          </div>
        )}
        <ErrorNotice notice={notice} retryAfter={retryAfter} common={common} />
        <StatusText>
          {state.status === "waiting"
            ? m.waiting
            : state.status === "verifying"
              ? common.working
              : state.status === "registered"
                ? m.registered
                : null}
        </StatusText>
      </CardContent>
    </Card>
  );
}
