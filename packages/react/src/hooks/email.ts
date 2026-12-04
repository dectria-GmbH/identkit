import type { MailSentResponse, SignInResponse } from "@identkit/web/contract";
import { useCallback, useRef, useState } from "react";
import type { AuthClient } from "../client.js";
import { normalizeAddress, sameAddress } from "../address.js";
import { useAuthClient } from "../context.js";
import { endsFlow, limitedUntil, steps, useSecondsUntil, useTask } from "../task.js";
import type { AuthHookError, AuthResult } from "../types.js";

/** What the hook knows about the last mail: the same for every address. */
export interface MailSent {
  email: string;
  expiresAt: string;
  resendAfter: string;
}

interface Model<State> {
  state: State;
  error: AuthHookError | null;
  limitedUntil: number | null;
}

/**
 * `retryAfter` counts down the limit of the last error. `cooldown` counts down until a mail to
 * the address of `sent` can go: the later of `resendAfter` and a limit on that address.
 */
function useCooldown(
  client: AuthClient,
  sent: MailSent | null,
  limited: number | null,
  addressHeldUntil: number | null,
) {
  const retryAfter = useSecondsUntil(limited, client.now);
  const resendAt = sent === null ? null : client.clientTime(sent.resendAfter);
  const untilResend = useSecondsUntil(resendAt, client.now);
  const untilAddress = useSecondsUntil(addressHeldUntil, client.now);
  return { retryAfter, cooldown: Math.max(untilAddress, untilResend) };
}

/** True if a new mail to `email` must wait: the last one went to the same address. */
function waitsForCooldown(sent: MailSent | null, email: string, cooldown: number): boolean {
  return sent !== null && sameAddress(sent.email, email) && cooldown > 0;
}

function mailSent(email: string, data: MailSentResponse): MailSent {
  return { email, expiresAt: data.expiresAt, resendAfter: data.resendAfter };
}

export type EmailSignInState =
  | { status: "idle" }
  | { status: "requesting"; email: string }
  | ({ status: "code_sent" } & MailSent)
  | ({ status: "verifying" } & MailSent)
  | SignInResponse;

export interface UseEmailSignIn {
  state: EmailSignInState;
  /** The error of the last action. A new action clears it. */
  error: AuthHookError | null;
  /** Seconds until a rate limit ends, 0 if none. */
  retryAfter: number;
  /** Seconds until `resend()` can succeed, 0 if it can now. */
  cooldown: number;
  /**
   * Sends a code. The answer is the same for every address. From `idle` or `code_sent`; for
   * the address of the last code only once `cooldown` is 0.
   */
  requestCode: (email: string) => Promise<void>;
  /** Sends a new code to the same address. From `code_sent`, once `cooldown` is 0. */
  resend: () => Promise<void>;
  /** Checks the code. From `code_sent`. The code is not kept in state. */
  verifyCode: (code: string) => Promise<void>;
  /** Back to `idle`. Cancels a running action. */
  reset: () => void;
}

type Send = (
  client: AuthClient,
  email: string,
  signal: AbortSignal,
) => Promise<AuthResult<MailSentResponse>>;

/** The rate limit of the code check. */
const VERIFY = "emailVerify";

/** The rate limit of a mail route holds one address, as the handler normalizes it. */
const mailHold = (route: "emailRequest" | "linkRequest", email: string) =>
  `${route}:${normalizeAddress(email)}`;

/**
 * The request part that sign-in codes and sign-in links share. `flowHold` is the hold of the
 * check of a sent mail. A lock that ended the old flow does not hold the new flow of the next
 * mail; a host limit holds the route, so it holds the new flow too.
 */
function useMailRequest<State extends { status: string }>(
  route: "emailRequest" | "linkRequest",
  send: Send,
  initial: State,
  sentState: (sent: MailSent) => State,
  requestingState: (email: string) => State,
  flowHold?: string,
) {
  const client = useAuthClient();
  const [model, setModel] = useState<Model<State>>({
    state: initial,
    error: null,
    limitedUntil: null,
  });
  const { run, cancel, limit, release, heldUntil } = useTask(client.now, setModel);
  // True while the hold on `flowHold` comes from a lock with `flowEnded`.
  const flowLocked = useRef(false);

  /** Holds the check after a failed check of the code. */
  const limitCheck = useCallback(
    (error: AuthHookError) => {
      if (flowHold === undefined) return;
      limit(flowHold, error);
      if (error.code === "rate_limited") flowLocked.current = error.flowEnded === true;
    },
    [limit, flowHold],
  );

  const request = useCallback(
    (email: string, back: State) => {
      const hold = mailHold(route, email);
      // An aborted request may have reached the handler, which then mailed and started a new
      // flow. The hook cannot know, so it goes back to the start.
      const step = steps(setModel, initial);
      return run(
        async (signal) => {
          step.enter(requestingState(email));
          const result = await send(client, email, signal);
          if (signal.aborted) return;
          if (!result.ok) limit(hold, result.error);
          else if (flowHold !== undefined && flowLocked.current) {
            flowLocked.current = false;
            release(flowHold);
          }
          setModel(
            result.ok
              ? { state: sentState(mailSent(email, result.data)), error: null, limitedUntil: null }
              : {
                  state: back,
                  error: result.error,
                  limitedUntil: limitedUntil(result.error, client.now),
                },
          );
        },
        { undo: step.undo, hold },
      );
    },
    [client, run, limit, release, route, send, initial, sentState, requestingState, flowHold],
  );

  // A rate limit stays: the handler still holds it.
  const reset = useCallback(() => {
    cancel();
    setModel({ state: initial, error: null, limitedUntil: null });
  }, [cancel, initial]);

  const addressHeldUntil = (sent: MailSent | null) =>
    sent === null ? null : heldUntil(mailHold(route, sent.email));

  return { client, run, limitCheck, model, setModel, request, reset, addressHeldUntil };
}

const IDLE = { status: "idle" } as const;
const sendCode: Send = (client, email, signal) => client.emailRequest({ email }, { signal });
const codeSent = (sent: MailSent): EmailSignInState => ({ status: "code_sent", ...sent });
const requestingCode = (email: string): EmailSignInState => ({ status: "requesting", email });

/**
 * Sign-in by e-mail code: request a code, check it, send a new one after the cooldown. The
 * flow id lives in an `HttpOnly` cookie, so the hook holds no secret.
 */
export function useEmailSignIn(): UseEmailSignIn {
  const mail = useMailRequest<EmailSignInState>(
    "emailRequest",
    sendCode,
    IDLE,
    codeSent,
    requestingCode,
    VERIFY,
  );
  const { client, run, limitCheck, model, setModel, request, reset, addressHeldUntil } = mail;
  const sent =
    model.state.status === "code_sent" || model.state.status === "verifying" ? model.state : null;
  const { retryAfter, cooldown } = useCooldown(
    client,
    sent,
    model.limitedUntil,
    addressHeldUntil(sent),
  );

  const requestCode = useCallback(
    async (email: string) => {
      const { state } = model;
      if (state.status !== "idle" && state.status !== "code_sent") return;
      if (waitsForCooldown(sent, email, cooldown)) return;
      await request(email, state);
    },
    [model, sent, cooldown, request],
  );

  const resend = useCallback(async () => {
    const { state } = model;
    if (state.status !== "code_sent" || cooldown > 0) return;
    await request(state.email, state);
  }, [model, cooldown, request]);

  const verifyCode = useCallback(
    async (code: string) => {
      const { state } = model;
      if (state.status !== "code_sent") return;
      const sentInfo: MailSent = {
        email: state.email,
        expiresAt: state.expiresAt,
        resendAfter: state.resendAfter,
      };
      const step = steps(setModel, state);
      await run(
        async (signal) => {
          step.enter({ status: "verifying", ...sentInfo });
          const result = await client.emailVerify({ code }, { signal });
          if (signal.aborted) return;
          if (result.ok) {
            setModel({ state: result.data, error: null, limitedUntil: null });
            return;
          }
          // An expired flow, or one that a lock ended, has no cookie any more: start again. A
          // host limit keeps the flow, so the same code works once the limit ends.
          const { error } = result;
          limitCheck(error);
          setModel({
            state: endsFlow(error) ? IDLE : { status: "code_sent", ...sentInfo },
            error,
            limitedUntil: limitedUntil(error, client.now),
          });
        },
        { undo: step.undo, hold: VERIFY },
      );
    },
    [model, client, run, limitCheck, setModel],
  );

  return {
    state: model.state,
    error: model.error,
    retryAfter,
    cooldown,
    requestCode,
    resend,
    verifyCode,
    reset,
  };
}

export type LinkRequestState =
  | { status: "idle" }
  | { status: "requesting"; email: string }
  | ({ status: "link_sent" } & MailSent);

export interface UseLinkRequest {
  state: LinkRequestState;
  error: AuthHookError | null;
  retryAfter: number;
  cooldown: number;
  /**
   * Sends a sign-in link. The answer is the same for every address. For the address of the
   * last link only once `cooldown` is 0.
   */
  requestLink: (email: string) => Promise<void>;
  /** Sends a new link to the same address. From `link_sent`, once `cooldown` is 0. */
  resend: () => Promise<void>;
  reset: () => void;
}

const sendLink: Send = (client, email, signal) => client.linkRequest({ email }, { signal });
const linkSent = (sent: MailSent): LinkRequestState => ({ status: "link_sent", ...sent });
const requestingLink = (email: string): LinkRequestState => ({ status: "requesting", email });

/** Sends a sign-in link. The page that the link opens uses `useLinkSignIn`. */
export function useLinkRequest(): UseLinkRequest {
  const mail = useMailRequest<LinkRequestState>(
    "linkRequest",
    sendLink,
    IDLE,
    linkSent,
    requestingLink,
  );
  const { client, model, request, reset, addressHeldUntil } = mail;
  const sent = model.state.status === "link_sent" ? model.state : null;
  const { retryAfter, cooldown } = useCooldown(
    client,
    sent,
    model.limitedUntil,
    addressHeldUntil(sent),
  );

  const requestLink = useCallback(
    async (email: string) => {
      const { state } = model;
      if (state.status === "requesting" || waitsForCooldown(sent, email, cooldown)) return;
      await request(email, state);
    },
    [model, sent, cooldown, request],
  );

  const resend = useCallback(async () => {
    const { state } = model;
    if (state.status !== "link_sent" || cooldown > 0) return;
    await request(state.email, state);
  }, [model, cooldown, request]);

  return {
    state: model.state,
    error: model.error,
    retryAfter,
    cooldown,
    requestLink,
    resend,
    reset,
  };
}
