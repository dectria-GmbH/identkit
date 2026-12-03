import type { SessionInfo, SignInResponse } from "@identkit/web/contract";
import { useCallback, useState } from "react";
import { useAuthClient } from "../context.js";
import { limitedUntil, steps, useSecondsUntil, useTask } from "../task.js";
import type { AuthHookError, AuthResult } from "../types.js";
import { getAssertion } from "../webauthn.js";

export type SecondFactorState =
  | { status: "idle" }
  | { status: "verifying"; method: "passkey" | "totp" }
  | { status: "signed_in"; session: SessionInfo }
  /** The pending sign-in is gone (timed out or never started). Start the sign-in again. */
  | { status: "expired" };

export interface UseSecondFactor {
  state: SecondFactorState;
  error: AuthHookError | null;
  retryAfter: number;
  /** Checks a code of the authenticator app. The code is not kept in state. */
  verifyTotp(code: string): Promise<void>;
  /** Asks the browser for a passkey of the account. */
  verifyPasskey(): Promise<void>;
}

interface Model {
  state: SecondFactorState;
  error: AuthHookError | null;
  limitedUntil: number | null;
}

/** The rate limit of each second-factor route. */
const TOTP = "secondFactorTotp";
const PASSKEY = "secondFactorPasskey";

/**
 * The second step of a sign-in. The pending sign-in lives in an `HttpOnly` cookie, so the
 * hook works on any page, also after the OpenID Connect redirect. The methods come from the
 * `second_factor_required` answer of the first step.
 */
export function useSecondFactor(): UseSecondFactor {
  const client = useAuthClient();
  const [model, setModel] = useState<Model>({
    state: { status: "idle" },
    error: null,
    limitedUntil: null,
  });
  const { run, limit } = useTask(client.now, setModel);
  const retryAfter = useSecondsUntil(model.limitedUntil, client.now);

  /** `hold` is the rate limit of the action's route. */
  const fail = useCallback(
    (error: AuthHookError, hold: string) => {
      limit(hold, error);
      setModel((m) => ({
        state: error.code === "expired" ? { status: "expired" } : { status: "idle" },
        error,
        limitedUntil: limitedUntil(error, client.now) ?? m.limitedUntil,
      }));
    },
    [client, limit],
  );

  /** The second step answers `signed_in` or an error; any other answer breaks the contract. */
  const finish = useCallback(
    (result: AuthResult<SignInResponse>, hold: string) => {
      if (!result.ok) return fail(result.error, hold);
      if (result.data.status !== "signed_in") {
        return fail({ code: "unexpected_response", status: 200 }, hold);
      }
      setModel({ state: result.data, error: null, limitedUntil: null });
    },
    [fail],
  );

  const verifyTotp = useCallback(
    (code: string) => {
      const step = steps(setModel, model.state);
      return run(
        async (signal) => {
          step.enter({ status: "verifying", method: "totp" });
          const result = await client.secondFactorTotp({ code }, { signal });
          if (!signal.aborted) finish(result, TOTP);
        },
        { undo: step.undo, hold: TOTP },
      );
    },
    [model.state, client, run, finish],
  );

  const verifyPasskey = useCallback(() => {
    const step = steps(setModel, model.state);
    return run(
      async (signal) => {
        step.enter({ status: "verifying", method: "passkey" });
        const options = await client.secondFactorPasskeyOptions({ signal });
        if (signal.aborted) return;
        if (!options.ok) return fail(options.error, PASSKEY);
        const assertion = await getAssertion(options.data.options, { signal });
        if (signal.aborted) return;
        if (!assertion.ok) return fail(assertion.error, PASSKEY);
        const result = await client.secondFactorPasskeyVerify(
          { response: assertion.response },
          { signal },
        );
        if (!signal.aborted) finish(result, PASSKEY);
      },
      { undo: step.undo, hold: PASSKEY },
    );
  }, [model.state, client, run, fail, finish]);

  return { state: model.state, error: model.error, retryAfter, verifyTotp, verifyPasskey };
}
