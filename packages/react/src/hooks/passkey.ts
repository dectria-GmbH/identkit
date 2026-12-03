import type { SignInResponse } from "@identkit/web/contract";
import { useCallback, useEffect, useRef, useState } from "react";
import type { AuthClient } from "../client.js";
import { useAuthClient } from "../context.js";
import { limitedUntil, useSecondsUntil, useTask } from "../task.js";
import type { AuthHookError } from "../types.js";
import { conditionalMediationAvailable, createCredential, getAssertion } from "../webauthn.js";

export type PasskeySignInState =
  | { status: "idle" }
  /** The browser shows its passkey dialog. */
  | { status: "waiting" }
  | { status: "verifying" }
  | SignInResponse;

/**
 * - `off`: autofill is not asked for.
 * - `unavailable`: the browser cannot offer passkeys in autofill. Show the button only.
 * - `listening`: the browser offers passkeys in the field with
 *   `autocomplete="username webauthn"`.
 * - `ended`: the autofill request ended without a sign-in; the button still works.
 */
export type PasskeyAutofill = "off" | "unavailable" | "listening" | "ended";

export interface UsePasskeySignIn {
  state: PasskeySignInState;
  autofill: PasskeyAutofill;
  error: AuthHookError | null;
  retryAfter: number;
  /** The button flow. It ends a running autofill request first, as the browser requires. */
  signIn(): Promise<void>;
}

export interface PasskeySignInOptions {
  /**
   * Offer passkeys in the autofill of the e-mail field (conditional mediation). The request
   * starts on mount and ends on unmount, on `signIn()` and on a sign-in.
   */
  autofill?: boolean;
}

interface Model {
  state: PasskeySignInState;
  error: AuthHookError | null;
  limitedUntil: number | null;
}

type Ceremony = { ok: true; data: SignInResponse } | { ok: false; error: AuthHookError };

/**
 * Errors after which autofill is offered again. Each one needs the person to pick a passkey
 * first, so a new request cannot loop. A limit, a network error or a broken browser request
 * ends autofill until the next mount; the button still works.
 */
const OFFER_AUTOFILL_AGAIN: ReadonlySet<string> = new Set([
  "invalid_credential",
  "expired",
  "no_passkey",
  "not_allowed",
]);

/** After the button flow, also a closed or failed browser dialog offers autofill again. */
const OFFER_AFTER_BUTTON: ReadonlySet<string> = new Set([
  ...OFFER_AUTOFILL_AGAIN,
  "webauthn_cancelled",
  "webauthn_failed",
]);

/** Options, the browser's assertion, then the check. Null if `signal` aborted. */
async function passkeyCeremony(
  client: AuthClient,
  signal: AbortSignal,
  conditional: boolean,
  onAssertion: () => void,
): Promise<Ceremony | null> {
  const options = await client.passkeySignInOptions({ signal });
  if (signal.aborted) return null;
  if (!options.ok) return options;
  const assertion = await getAssertion(options.data.options, { signal, conditional });
  if (signal.aborted) return null;
  if (!assertion.ok) return assertion.error.code === "aborted" ? null : assertion;
  onAssertion();
  const verified = await client.passkeySignInVerify({ response: assertion.response }, { signal });
  return signal.aborted ? null : verified;
}

/**
 * Passkey sign-in by button and, with `autofill`, by the browser's autofill. Unmount aborts
 * every browser request of the hook.
 */
export function usePasskeySignIn(options: PasskeySignInOptions = {}): UsePasskeySignIn {
  const autofillWanted = options.autofill === true;
  const client = useAuthClient();
  const { run } = useTask();
  const conditional = useRef<AbortController | null>(null);
  const [autofillRun, setAutofillRun] = useState(0);
  /** What the autofill request of run `run` reached. An older run renders as `ended`. */
  const [phase, setPhase] = useState<{ run: number; autofill: PasskeyAutofill } | null>(null);
  const [model, setModel] = useState<Model>({
    state: { status: "idle" },
    error: null,
    limitedUntil: null,
  });
  const retryAfter = useSecondsUntil(model.limitedUntil, client.now);
  const signedIn =
    model.state.status !== "idle" &&
    model.state.status !== "waiting" &&
    model.state.status !== "verifying";

  const settle = useCallback(
    (result: Ceremony) => {
      setModel((m) =>
        result.ok
          ? { state: result.data, error: null, limitedUntil: null }
          : {
              state: { status: "idle" },
              error: result.error,
              limitedUntil: limitedUntil(result.error, client.now) ?? m.limitedUntil,
            },
      );
    },
    [client],
  );

  useEffect(() => {
    if (!autofillWanted || signedIn) return undefined;
    const attempt = autofillRun;
    const controller = new AbortController();
    conditional.current = controller;
    const { signal } = controller;
    const setAutofill = (autofill: PasskeyAutofill) => setPhase({ run: attempt, autofill });
    void (async () => {
      if (!(await conditionalMediationAvailable())) {
        if (!signal.aborted) setAutofill("unavailable");
        return;
      }
      if (signal.aborted) return;
      setAutofill("listening");
      const onAssertion = () => {
        // The check runs now: the button must not abort it.
        if (conditional.current === controller) conditional.current = null;
        setModel((m) => ({ ...m, state: { status: "verifying" } }));
      };
      const result = await passkeyCeremony(client, signal, true, onAssertion);
      if (signal.aborted) return;
      setAutofill("ended");
      // A dismissed autofill is not an error to show; the button stays.
      if (result === null || (!result.ok && result.error.code === "webauthn_cancelled")) return;
      settle(result);
      if (!result.ok && OFFER_AUTOFILL_AGAIN.has(result.error.code)) {
        setAutofillRun((count) => count + 1);
      }
    })();
    return () => {
      controller.abort();
      if (conditional.current === controller) conditional.current = null;
    };
  }, [client, autofillWanted, autofillRun, signedIn, settle]);

  const busy = model.state.status === "waiting" || model.state.status === "verifying";

  const signIn = useCallback(async () => {
    // A running autofill check finishes first; aborting it could lose a sign-in.
    if (busy) return;
    await run(async (signal) => {
      // The browser refuses a second request while the autofill request is pending.
      conditional.current?.abort();
      conditional.current = null;
      setModel((m) => ({ ...m, state: { status: "waiting" }, error: null }));
      const onAssertion = () => setModel((m) => ({ ...m, state: { status: "verifying" } }));
      const result = await passkeyCeremony(client, signal, false, onAssertion);
      if (signal.aborted) return;
      if (result === null) {
        setModel((m) => ({ ...m, state: { status: "idle" } }));
      } else {
        settle(result);
      }
      if (result === null || (!result.ok && OFFER_AFTER_BUTTON.has(result.error.code))) {
        setAutofillRun((count) => count + 1);
      }
    });
  }, [busy, client, run, settle]);

  const autofill: PasskeyAutofill = !autofillWanted
    ? "off"
    : !signedIn && !busy && phase?.run === autofillRun
      ? phase.autofill
      : "ended";

  return { state: model.state, autofill, error: model.error, retryAfter, signIn };
}

export type PasskeyEnrollmentState =
  | { status: "idle" }
  | { status: "waiting" }
  | { status: "verifying" }
  | { status: "registered"; credentialId: string };

export interface UsePasskeyEnrollment {
  state: PasskeyEnrollmentState;
  error: AuthHookError | null;
  retryAfter: number;
  /** Creates a passkey and registers it. From `idle`. */
  register(): Promise<void>;
}

export interface PasskeyEnrollmentOptions {
  /**
   * The enrollment token from the link of an invitation or a recovery. Without it, the session
   * cookie is the grant. The token stays out of the state.
   */
  enrollmentToken?: string | null;
}

/**
 * Adds a passkey to the account of the session, or of an enrollment token. A session needs a
 * fresh step-up for a second passkey: the error is then `step_up_required`.
 */
export function usePasskeyEnrollment(options: PasskeyEnrollmentOptions = {}): UsePasskeyEnrollment {
  const client = useAuthClient();
  const { run } = useTask();
  const tokenRef = useRef(options.enrollmentToken ?? undefined);
  const [model, setModel] = useState<{
    state: PasskeyEnrollmentState;
    error: AuthHookError | null;
    limitedUntil: number | null;
  }>({ state: { status: "idle" }, error: null, limitedUntil: null });
  const retryAfter = useSecondsUntil(model.limitedUntil, client.now);

  useEffect(() => {
    tokenRef.current = options.enrollmentToken ?? undefined;
  }, [options.enrollmentToken]);

  const register = useCallback(async () => {
    if (model.state.status !== "idle") return;
    await run(async (signal) => {
      const grant = tokenRef.current === undefined ? {} : { enrollmentToken: tokenRef.current };
      const fail = (error: AuthHookError) =>
        setModel((m) => ({
          state: { status: "idle" },
          error,
          limitedUntil: limitedUntil(error, client.now) ?? m.limitedUntil,
        }));
      setModel((m) => ({ ...m, state: { status: "waiting" }, error: null }));
      const started = await client.passkeyRegisterOptions(grant, { signal });
      if (signal.aborted) return;
      if (!started.ok) return fail(started.error);
      const created = await createCredential(started.data.options, { signal });
      if (signal.aborted) return;
      if (!created.ok) return fail(created.error);
      setModel((m) => ({ ...m, state: { status: "verifying" } }));
      const done = await client.passkeyRegisterVerify(
        { response: created.response, ...grant },
        { signal },
      );
      if (signal.aborted) return;
      if (!done.ok) return fail(done.error);
      setModel({
        state: { status: "registered", credentialId: done.data.credentialId },
        error: null,
        limitedUntil: null,
      });
    });
  }, [model.state.status, client, run]);

  return { state: model.state, error: model.error, retryAfter, register };
}
