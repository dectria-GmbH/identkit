"use client";

import { useEffect, useEffectEvent, useId, type ReactNode } from "react";
import { isRetryableLinkError, useLinkSignIn, type LinkSignInState } from "@identkit/react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { ErrorNotice, StatusText } from "@/components/identkit/form-notice";
import { format, type IdentkitMessages } from "@/lib/identkit/messages";
import { noticeFor } from "@/lib/identkit/notice";
import { useFocusOnChange } from "@/lib/identkit/use-focus-on-change";

type SignedIn = Extract<LinkSignInState, { status: "signed_in" }>;
type SecondFactor = Extract<LinkSignInState, { status: "second_factor_required" }>;
type Unavailable = Extract<LinkSignInState, { status: "second_factor_unavailable" }>;

export interface LinkSignInProps {
  /**
   * The token from the link: undefined while the page has not read the URL, null if the URL
   * holds none. `useLinkToken()` from `@/lib/identkit/use-link-token` reads it once.
   */
  token: string | null | undefined;
  messages: Pick<IdentkitMessages, "common" | "link">;
  onSignedIn?: (session: SignedIn["session"]) => void;
  onSecondFactor?: (methods: SecondFactor["methods"]) => void;
  /**
   * Called once if the policy needs a second method that the account cannot use here. The
   * screen shows `common.secondFactorUnavailable`.
   */
  onSecondFactorUnavailable?: (reason: Unavailable["reason"]) => void;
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
  onSecondFactorUnavailable,
  requestNewLink,
  className,
}: LinkSignInProps) {
  const { common, link: m } = messages;
  const { state, error, retryAfter, confirm, inspect } = useLinkSignIn(token ?? null);
  // The button takes focus when it appears, and again after a failed attempt.
  const confirmRef = useFocusOnChange<HTMLButtonElement>(
    state.status === "valid" ? (error ?? "valid") : null,
  );

  const finished = useEffectEvent((done: LinkSignInState) => {
    if (done.status === "signed_in") onSignedIn?.(done.session);
    if (done.status === "second_factor_required") onSecondFactor?.(done.methods);
    if (done.status === "second_factor_unavailable") onSecondFactorUnavailable?.(done.reason);
  });
  useEffect(() => {
    finished(state);
  }, [state]);

  // An invalid link shows its text in the error region, so the region exists before the text.
  const notice =
    state.status === "invalid"
      ? ({ kind: "text", text: m.invalid } as const)
      : state.status === "second_factor_unavailable"
        ? ({ kind: "text", text: common.secondFactorUnavailable } as const)
        : noticeFor(error, common, { invalid_link: m.invalid });
  // A failed check offers a second try if the reason can pass, and a new link otherwise.
  const checkFailed = state.status === "idle" && error !== null && typeof token === "string";
  const canRetry = checkFailed && isRetryableLinkError(error.code);
  const offerNewLink = state.status === "invalid" || (checkFailed && !canRetry);
  const pending = state.status === "valid" || state.status === "redeeming" ? state : null;
  // A final answer removes the focused button, so focus moves to the heading above its text.
  const headingRef = useFocusOnChange<HTMLHeadingElement>(
    state.status === "invalid" || state.status === "second_factor_unavailable"
      ? state.status
      : checkFailed && !canRetry
        ? error
        : null,
  );
  // "Check again" goes away while the check runs. Each failure that brings it back focuses it.
  // During a limit it stays focusable and only looks disabled, so the focus does not fall to the
  // page and the button works once the countdown ends.
  const retryRef = useFocusOnChange<HTMLButtonElement>(canRetry ? error : null);
  const retryHeld = retryAfter > 0;
  const redeeming = state.status === "redeeming";
  const id = useId();

  return (
    <Card className={className}>
      <CardHeader>
        <CardTitle>
          <h2 ref={headingRef} tabIndex={-1} className="outline-none">
            {m.title}
          </h2>
        </CardTitle>
      </CardHeader>
      <CardContent className="grid gap-4">
        {pending !== null ? (
          <>
            <p className="text-sm">{format(m.confirmQuestion, { email: pending.email })}</p>
            <Button
              ref={confirmRef}
              type="button"
              aria-disabled={redeeming || undefined}
              aria-busy={redeeming || undefined}
              onClick={() => {
                if (!redeeming) void confirm();
              }}
            >
              {m.confirm}
            </Button>
          </>
        ) : null}
        {canRetry ? (
          <Button
            ref={retryRef}
            type="button"
            variant="outline"
            aria-disabled={retryHeld || undefined}
            aria-describedby={retryHeld ? `${id}-wait` : undefined}
            onClick={() => {
              if (!retryHeld) inspect();
            }}
          >
            {m.retry}
          </Button>
        ) : null}
        {token === null ? <p className="text-sm">{m.missing}</p> : null}
        <ErrorNotice
          notice={notice}
          retryAfter={retryAfter}
          common={common}
          timerId={`${id}-wait`}
        />
        {offerNewLink ? requestNewLink : null}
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
