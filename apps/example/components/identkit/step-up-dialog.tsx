"use client";

import { useEffect, useEffectEvent, useId, useState, type FormEvent } from "react";
import { useStepUp, type StepUpState } from "@identkit/react";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Countdown, ErrorNotice, StatusText } from "@/components/identkit/form-notice";
import type { IdentkitMessages } from "@/lib/identkit/messages";
import { noticeFor } from "@/lib/identkit/notice";
import { useFocusOnChange } from "@/lib/identkit/use-focus-on-change";

type Granted = Extract<StepUpState, { status: "granted" }>;
export type StepUpMethod = "passkey" | "totp" | "email_otp";

export interface StepUpDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** The methods that your policy allows for a step-up, in the order to show them. */
  methods: readonly StepUpMethod[];
  messages: Pick<IdentkitMessages, "common" | "stepUp">;
  /** Called once with the new session. The dialog closes itself, then retry the action. */
  onGranted?: (session: Granted["session"]) => void;
}

/**
 * Asks the person to confirm again before a sensitive action, for example after an error
 * `step_up_required`. The flow starts fresh each time the dialog opens.
 */
export function StepUpDialog({ open, onOpenChange, ...props }: StepUpDialogProps) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent showCloseButton={false}>
        <StepUpForm {...props} onClose={() => onOpenChange(false)} />
      </DialogContent>
    </Dialog>
  );
}

function StepUpForm({
  methods,
  messages,
  onGranted,
  onClose,
}: Omit<StepUpDialogProps, "open" | "onOpenChange"> & { onClose: () => void }) {
  const { common, stepUp: m } = messages;
  const step = useStepUp();
  const { state, error, retryAfter, cooldown } = step;
  const id = useId();
  const busy = state.status === "requesting" || state.status === "verifying";
  // Resend only looks disabled while it waits, so a pressed button keeps the focus.
  const resendHeld = busy || cooldown > 0;
  const codeSent = state.status === "code_sent" || state.status === "verifying";
  // The code field of the last check: a wrong code focuses that field again.
  const [checked, setChecked] = useState<"email_otp" | "totp" | null>(null);
  const codeError = error?.code === "invalid_code" ? error : null;
  // The mailed code field also takes focus when it appears.
  const emailCodeRef = useFocusOnChange<HTMLInputElement>(
    state.status === "code_sent" ? ((checked === "email_otp" ? codeError : null) ?? "sent") : null,
  );
  const totpRef = useFocusOnChange<HTMLInputElement>(checked === "totp" ? codeError : null);

  const granted = useEffectEvent((done: Granted) => {
    onGranted?.(done.session);
    onClose();
  });
  useEffect(() => {
    if (state.status === "granted") granted(state);
  }, [state]);

  const passkeyFailed = error !== null && error.code.startsWith("webauthn_");
  const notice = passkeyFailed
    ? { kind: "text" as const, text: m.passkeyFailed }
    : noticeFor(error, common, {
        invalid_code: m.wrongCode,
        expired: m.codeExpired,
        invalid_credential: m.passkeyFailed,
        no_passkey: m.noPasskey,
        no_session: m.noSession,
      });

  const codeFrom = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const code = new FormData(event.currentTarget).get("code");
    return typeof code === "string" ? code.replace(/\s+/g, "") : null;
  };
  // Busy buttons only look disabled, so a pressed button keeps the focus. Enter in a field still
  // submits the form, so each submit checks `busy` itself.
  const submitTotp = (event: FormEvent<HTMLFormElement>) => {
    const code = codeFrom(event);
    if (busy || code === null) return;
    setChecked("totp");
    void step.verifyTotp(code);
  };
  const submitEmailCode = (event: FormEvent<HTMLFormElement>) => {
    const code = codeFrom(event);
    if (busy || code === null) return;
    setChecked("email_otp");
    void step.verifyEmailCode(code);
  };

  const sections = methods.map((method) => {
    switch (method) {
      case "passkey":
        return (
          <Button
            key={method}
            type="button"
            variant="outline"
            aria-disabled={busy || undefined}
            aria-busy={busy || undefined}
            onClick={() => {
              if (!busy) void step.verifyPasskey();
            }}
          >
            {m.passkeyButton}
          </Button>
        );
      case "totp":
        return (
          <form key={method} className="grid gap-2" onSubmit={submitTotp} aria-busy={busy}>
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
              aria-invalid={checked === "totp" && codeError !== null ? true : undefined}
              aria-describedby={`${id}-error`}
            />
            <Button
              type="submit"
              variant="outline"
              aria-disabled={busy || undefined}
              aria-busy={busy || undefined}
            >
              {m.totpSubmit}
            </Button>
          </form>
        );
    }
    // The last method, "email_otp": a button, then the code form once the code went out.
    return codeSent ? (
      <div key={method} className="grid gap-2">
        <p id={`${id}-email-sent`} className="text-sm">
          {m.emailSent}
        </p>
        <form className="grid gap-2" onSubmit={submitEmailCode} aria-busy={busy}>
          <Label htmlFor={`${id}-email-code`}>{common.codeLabel}</Label>
          <Input
            ref={emailCodeRef}
            id={`${id}-email-code`}
            name="code"
            type="text"
            required
            inputMode="numeric"
            autoComplete="one-time-code"
            spellCheck={false}
            onFocus={(event) => event.currentTarget.select()}
            aria-invalid={checked === "email_otp" && codeError !== null ? true : undefined}
            aria-describedby={`${id}-email-sent ${id}-error`}
          />
          <Button type="submit" aria-disabled={busy || undefined} aria-busy={busy || undefined}>
            {m.emailCodeSubmit}
          </Button>
        </form>
        <Button
          type="button"
          variant="ghost"
          aria-disabled={resendHeld || undefined}
          aria-describedby={cooldown > 0 ? `${id}-resend-wait` : undefined}
          onClick={() => {
            if (!resendHeld) void step.requestEmailCode();
          }}
        >
          {m.resend}
        </Button>
        {cooldown > 0 ? (
          <Countdown id={`${id}-resend-wait`} template={m.resendIn} seconds={cooldown} />
        ) : null}
      </div>
    ) : (
      <Button
        key={method}
        type="button"
        variant="outline"
        aria-disabled={busy || undefined}
        aria-busy={busy || undefined}
        onClick={() => {
          if (!busy) void step.requestEmailCode();
        }}
      >
        {m.emailButton}
      </Button>
    );
  });

  return (
    <>
      <DialogHeader>
        <DialogTitle>{m.title}</DialogTitle>
        <DialogDescription>{m.description}</DialogDescription>
      </DialogHeader>
      <div className="grid gap-4">
        {sections.flatMap((section, index) =>
          index === 0
            ? [section]
            : [
                <p key={`or-${index}`} className="text-center text-sm text-muted-foreground">
                  {m.or}
                </p>,
                section,
              ],
        )}
        <div id={`${id}-error`}>
          <ErrorNotice notice={notice} retryAfter={retryAfter} common={common} />
        </div>
        <StatusText>{busy ? common.working : null}</StatusText>
      </div>
      <DialogFooter>
        <DialogClose asChild>
          <Button type="button" variant="ghost">
            {m.close}
          </Button>
        </DialogClose>
      </DialogFooter>
    </>
  );
}
