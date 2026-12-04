"use client";

import { useEffect, useEffectEvent, type ReactNode } from "react";
import { useLinkSignIn, type LinkSignInState } from "@identkit/react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { ErrorNotice, StatusText } from "@/components/identkit/form-notice";
import { format, type IdentkitMessages } from "@/lib/identkit/messages";
import { noticeFor } from "@/lib/identkit/notice";
import { useFocusOnChange } from "@/lib/identkit/use-focus-on-change";

type SignedIn = Extract<LinkSignInState, { status: "signed_in" }>;
type SecondFactor = Extract<LinkSignInState, { status: "second_factor_required" }>;

export interface LinkSignInProps {
  /**
   * The token from the link: undefined while the page has not read the URL, null if the URL
   * holds none. `useLinkToken()` from `@/lib/identkit/use-link-token` reads it once.
   */
  token: string | null | undefined;
  messages: Pick<IdentkitMessages, "common" | "link">;
  onSignedIn?: (session: SignedIn["session"]) => void;
  onSecondFactor?: (methods: SecondFactor["methods"]) => void;
  /** Where the person asks for a new link, for example `<a href="/sign-in">`. */
  requestNewLink?: ReactNode;
  className?: string;
}

/**
 * The page that a sign-in link opens. It checks the link on load and signs in only when the
 * person presses the button. A mail scanner that opens the link signs nobody in.
 */
export function LinkSignIn({
  token,
  messages,
  onSignedIn,
  onSecondFactor,
  requestNewLink,
  className,
}: LinkSignInProps) {
  const { common, link: m } = messages;
  const { state, error, retryAfter, confirm } = useLinkSignIn(token ?? null);
  // The button takes focus when it appears, and again after a failed attempt.
  const confirmRef = useFocusOnChange<HTMLButtonElement>(
    state.status === "valid" ? (error ?? "valid") : null,
  );

  const finished = useEffectEvent((done: LinkSignInState) => {
    if (done.status === "signed_in") onSignedIn?.(done.session);
    if (done.status === "second_factor_required") onSecondFactor?.(done.methods);
  });
  useEffect(() => {
    finished(state);
  }, [state]);

  const notice =
    state.status === "invalid" ? null : noticeFor(error, common, { invalid_link: m.invalid });
  const pending = state.status === "valid" || state.status === "redeeming" ? state : null;

  return (
    <Card className={className}>
      <CardHeader>
        <CardTitle>
          <h2>{m.title}</h2>
        </CardTitle>
      </CardHeader>
      <CardContent className="grid gap-4">
        {pending !== null ? (
          <>
            <p className="text-sm">{format(m.confirmQuestion, { email: pending.email })}</p>
            <Button
              ref={confirmRef}
              type="button"
              disabled={state.status === "redeeming"}
              onClick={() => void confirm()}
            >
              {m.confirm}
            </Button>
          </>
        ) : null}
        {state.status === "invalid" ? (
          <div className="grid gap-2">
            <p role="alert" className="text-sm text-destructive">
              {m.invalid}
            </p>
            {requestNewLink}
          </div>
        ) : null}
        {token === null ? <p className="text-sm">{m.missing}</p> : null}
        <ErrorNotice notice={notice} retryAfter={retryAfter} common={common} />
        <StatusText>
          {state.status === "inspecting"
            ? m.checking
            : state.status === "redeeming"
              ? common.working
              : state.status === "signed_in"
                ? common.signedIn
                : null}
        </StatusText>
      </CardContent>
    </Card>
  );
}
