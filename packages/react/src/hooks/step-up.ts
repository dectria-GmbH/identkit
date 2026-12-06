import type { SessionInfo, StepUpGrantedResponse } from "@identkit/web/contract";
import { useCallback, useRef, useState } from "react";
import { useAuthClient } from "../context.js";
import { endsFlow, limitedUntil, steps, useSecondsUntil, useTask } from "../task.js";
import type { AuthHookError, AuthResult } from "../types.js";
import { getAssertion } from "../webauthn.js";

export type StepUpState =
  | { status: "idle" }
  | { status: "requesting" }
  | { status: "code_sent"; expiresAt: string; resendAfter: string }
  | { status: "verifying"; method: "email_otp" | "passkey" | "totp" }
  /** The session holds a fresh step-up. Its token changed in the cookie. */
  | { status: "granted"; session: SessionInfo };

export interface UseStepUp {
  state: StepUpState;
  error: AuthHookError | null;
  retryAfter: number;
  /** Seconds until `requestEmailCode()` can send again, 0 if it can now. */
  cooldown: number;
  /** Mails a code to the address of the account. From `idle` or `code_sent`. */
  requestEmailCode: () => Promise<void>;
  /** Checks the mailed code. From `code_sent`. */
  verifyEmailCode: (code: string) => Promise<void>;
  verifyPasskey: () => Promise<void>;
  verifyTotp: (code: string) => Promise<void>;
  /** Back to `idle`. Cancels a running action. */
  reset: () => void;
}

interface Model {
  state: StepUpState;
  error: AuthHookError | null;
  limitedUntil: number | null;
}

const IDLE: StepUpState = { status: "idle" };

/** The rate limit of each step-up route. */
const HOLD = {
  mail: "stepUpEmailRequest",
  emailVerify: "stepUpEmailVerify",
  passkey: "stepUpPasskey",
  totp: "stepUpTotp",
} as const;

/**
 * Confirms the person again before a sensitive operation. A `step_up_required` error of
 * another call is the cue to show it.
 */
export function useStepUp(): UseStepUp {
  const client = useAuthClient();
  const [model, setModel] = useState<Model>({ state: IDLE, error: null, limitedUntil: null });
  const { run, cancel, limit, release, heldUntil } = useTask(client.now, setModel);
  // True while the hold on the code check comes from a lock with `flowEnded`.
  const flowLocked = useRef(false);
  const retryAfter = useSecondsUntil(model.limitedUntil, client.now);
  const sent = model.state.status === "code_sent" ? model.state : null;
  const resendAt = sent === null ? null : client.clientTime(sent.resendAfter);
  const untilResend = useSecondsUntil(resendAt, client.now);
  const untilMail = useSecondsUntil(heldUntil(HOLD.mail), client.now);
  const cooldown = Math.max(untilMail, untilResend);

  /**
   * `back` is the state to return to on an error that leaves the flow open. `hold` is the
   * rate limit of the action's route.
   */
  const fail = useCallback(
    (error: AuthHookError, back: StepUpState, hold: string) => {
      limit(hold, error);
      if (hold === HOLD.emailVerify && error.code === "rate_limited") {
        flowLocked.current = error.flowEnded === true;
      }
      setModel({ state: back, error, limitedUntil: limitedUntil(error, client.now) });
    },
    [client, limit],
  );

  const finish = useCallback(
    (result: AuthResult<StepUpGrantedResponse>, back: StepUpState, hold: string) => {
      if (result.ok) setModel({ state: result.data, error: null, limitedUntil: null });
      else fail(result.error, back, hold);
    },
    [fail],
  );

  const requestEmailCode = useCallback(async () => {
    const { state } = model;
    if (state.status !== "idle" && state.status !== "code_sent") return;
    if (state.status === "code_sent" && cooldown > 0) return;
    // An aborted request may have reached the handler, which then mailed a new code and
    // replaced the flow. The hook cannot know, so it goes back to the start.
    const step = steps(setModel, IDLE);
    await run(
      async (signal) => {
        step.enter({ status: "requesting" });
        const result = await client.stepUpEmailRequest({ signal });
        if (signal.aborted) return;
        if (result.ok) {
          // A new code starts a new flow: a lock that ended the old flow does not hold it. A
          // host limit holds the route, so it stays.
          if (flowLocked.current) {
            flowLocked.current = false;
            release(HOLD.emailVerify);
          }
          const { expiresAt, resendAfter } = result.data;
          setModel({
            state: { status: "code_sent", expiresAt, resendAfter },
            error: null,
            limitedUntil: null,
          });
        } else {
          fail(result.error, state, HOLD.mail);
        }
      },
      { undo: step.undo, hold: HOLD.mail },
    );
  }, [model, cooldown, client, run, release, fail]);

  const verifyEmailCode = useCallback(
    async (code: string) => {
      const { state } = model;
      if (state.status !== "code_sent") return;
      const step = steps(setModel, state);
      await run(
        async (signal) => {
          step.enter({ status: "verifying", method: "email_otp" });
          const result = await client.stepUpEmailVerify({ code }, { signal });
          if (signal.aborted) return;
          // A wrong code, a host limit or a failed request keeps the flow: the same code can
          // work again. An ended flow or a lost session starts again.
          const gone = !result.ok && (result.error.code === "no_session" || endsFlow(result.error));
          finish(result, gone ? IDLE : state, HOLD.emailVerify);
        },
        { undo: step.undo, hold: HOLD.emailVerify },
      );
    },
    [model, client, run, finish],
  );

  const verifyPasskey = useCallback(async () => {
    const back = model.state.status === "code_sent" ? model.state : IDLE;
    const step = steps(setModel, model.state);
    await run(
      async (signal) => {
        step.enter({ status: "verifying", method: "passkey" });
        const options = await client.stepUpPasskeyOptions({ signal });
        if (signal.aborted) return;
        if (!options.ok) return fail(options.error, back, HOLD.passkey);
        const assertion = await getAssertion(options.data.options, { signal });
        if (signal.aborted) return;
        if (!assertion.ok) return fail(assertion.error, back, HOLD.passkey);
        const result = await client.stepUpPasskeyVerify(
          { response: assertion.response },
          { signal },
        );
        if (!signal.aborted) finish(result, back, HOLD.passkey);
      },
      { undo: step.undo, hold: HOLD.passkey },
    );
  }, [model.state, client, run, fail, finish]);

  const verifyTotp = useCallback(
    async (code: string) => {
      const back = model.state.status === "code_sent" ? model.state : IDLE;
      const step = steps(setModel, model.state);
      await run(
        async (signal) => {
          step.enter({ status: "verifying", method: "totp" });
          const result = await client.stepUpTotp({ code }, { signal });
          if (!signal.aborted) finish(result, back, HOLD.totp);
        },
        { undo: step.undo, hold: HOLD.totp },
      );
    },
    [model.state, client, run, finish],
  );

  const reset = useCallback(() => {
    cancel();
    setModel({ state: IDLE, error: null, limitedUntil: null });
  }, [cancel]);

  return {
    state: model.state,
    error: model.error,
    retryAfter,
    cooldown,
    requestEmailCode,
    verifyEmailCode,
    verifyPasskey,
    verifyTotp,
    reset,
  };
}
