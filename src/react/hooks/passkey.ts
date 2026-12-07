import type { SignInResponse } from "../../web/contract.js";
import { useCallback, useEffect, useRef, useState } from "react";
import type { AuthClient } from "../client.js";
import { useAuthClient } from "../context.js";
import { limitedUntil, steps, useSecondsUntil, useTask } from "../task.js";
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
  signIn: () => Promise<void>;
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

/** A failure says if it came from the check, which runs only after the person picked a passkey. */
type Ceremony =
  | { ok: true; data: SignInResponse }
  | { ok: false; error: AuthHookError; checked: boolean };

/**
 * Errors of the check after which autofill is offered again. Each one needs the person to
 * pick a passkey first, so a new request cannot loop. Any other error ends autofill until
 * the next mount; the button still works.
 */
const REJECTED: ReadonlySet<string> = new Set(["invalid_credential", "expired"]);

/**
 * A closed or failed browser request. After the button flow, autofill is offered again.
 */
const BROWSER_ENDED: ReadonlySet<string> = new Set(["webauthn_cancelled", "webauthn_failed"]);

/**
 * An autofill result that is no error to show: the person dismissed the autofill, or the
 * browser refuses the request (headless Chromium answers `NotSupportedError`). Every other
 * browser failure, such as `SecurityError` for a wrong relying party, still shows.
 */
function autofillEnded(error: AuthHookError): boolean {
  return (
    error.code === "webauthn_cancelled" ||
    (error.code === "webauthn_failed" && error.name === "NotSupportedError")
  );
}

function rejected(result: Ceremony): boolean {
  return !result.ok && result.checked && REJECTED.has(result.error.code);
}

const IDLE: PasskeySignInState = { status: "idle" };

/** A sign-in result. A late answer of the other flow must not replace it. */
function finished(state: PasskeySignInState): boolean {
  return state.status !== "idle" && state.status !== "waiting" && state.status !== "verifying";
}

/** Options, the browser's assertion, then the check. Null if `signal` aborted. */
async function passkeyCeremony(
  client: AuthClient,
  signal: AbortSignal,
  conditional: boolean,
  onAssertion: () => void,
  onRequest: () => void = () => {},
): Promise<Ceremony | null> {
  const options = await client.passkeySignInOptions({ signal });
  if (signal.aborted) return null;
  if (!options.ok) return { ok: false, error: options.error, checked: false };
  onRequest();
  const assertion = await getAssertion(options.data.options, { signal, conditional });
  if (signal.aborted) return null;
  if (!assertion.ok) {
    return assertion.error.code === "aborted"
      ? null
      : { ok: false, error: assertion.error, checked: false };
  }
  onAssertion();
  const verified = await client.passkeySignInVerify({ response: assertion.response }, { signal });
  if (signal.aborted) return null;
  return verified.ok ? verified : { ok: false, error: verified.error, checked: true };
}

/** The rate limit of the sign-in routes, for the button and for autofill. */
const SIGN_IN = "passkeySignIn";

/**
 * Passkey sign-in by button and, with `autofill`, by the browser's autofill. Unmount aborts
 * every browser request of the hook.
 */
export function usePasskeySignIn(options: PasskeySignInOptions = {}): UsePasskeySignIn {
  const autofillWanted = options.autofill === true;
  const client = useAuthClient();
  const conditional = useRef<AbortController | null>(null);
  // True while the handler checks a passkey from autofill. A ref, so a click in the same
  // frame, before `verifying` renders, sees it too.
  const checking = useRef<AbortController | null>(null);
  const [autofillRun, setAutofillRun] = useState(0);
  /** What the autofill request of run `run` reached. An older run renders as `ended`. */
  const [phase, setPhase] = useState<{ run: number; autofill: PasskeyAutofill } | null>(null);
  const [model, setModel] = useState<Model>({
    state: { status: "idle" },
    error: null,
    limitedUntil: null,
  });
  const { run, limit, heldFor } = useTask(client.now, setModel);
  const retryAfter = useSecondsUntil(model.limitedUntil, client.now);
  const signedIn = finished(model.state);

  const settle = useCallback(
    (result: Ceremony) => {
      if (!result.ok) limit(SIGN_IN, result.error);
      setModel((m) =>
        finished(m.state)
          ? m
          : result.ok
            ? { state: result.data, error: null, limitedUntil: null }
            : {
                state: { status: "idle" },
                error: result.error,
                limitedUntil: limitedUntil(result.error, client.now),
              },
      );
    },
    [client, limit],
  );

  useEffect(() => {
    if (!autofillWanted || signedIn) return undefined;
    // A hide and show by React Activity runs this again: a held sign-in must not go out.
    if (heldFor(SIGN_IN) > 0) return undefined;
    const attempt = autofillRun;
    const controller = new AbortController();
    conditional.current = controller;
    const { signal } = controller;
    const setAutofill = (autofill: PasskeyAutofill) => setPhase({ run: attempt, autofill });
    void (async () => {
      const release = () => {
        if (conditional.current === controller) conditional.current = null;
      };
      if (!(await conditionalMediationAvailable())) {
        release();
        if (!signal.aborted) setAutofill("unavailable");
        return;
      }
      if (signal.aborted) return;
      const onAssertion = () => {
        // The check runs now: the button must not abort it.
        release();
        checking.current = controller;
        setModel((m) => ({ ...m, state: { status: "verifying" } }));
      };
      const result = await passkeyCeremony(client, signal, true, onAssertion, () =>
        setAutofill("listening"),
      );
      const checked = checking.current === controller;
      if (checked) checking.current = null;
      release();
      if (signal.aborted) {
        // Hidden, not unmounted (React Activity): do not leave `verifying` behind.
        if (checked) setModel((m) => (m.state.status === "verifying" ? { ...m, state: IDLE } : m));
        return;
      }
      setAutofill("ended");
      // A dismissed or refused autofill shows no error; the button stays.
      if (result === null || (!result.ok && autofillEnded(result.error))) return;
      settle(result);
      if (rejected(result)) setAutofillRun((count) => count + 1);
    })();
    return () => {
      controller.abort();
      if (conditional.current === controller) conditional.current = null;
    };
  }, [client, autofillWanted, autofillRun, signedIn, settle, heldFor]);

  const busy = model.state.status === "waiting" || model.state.status === "verifying";

  const signIn = useCallback(async () => {
    // A running autofill check finishes first; aborting it could lose a sign-in. After a
    // sign-in result the hook is done.
    if (busy || signedIn || checking.current !== null) return;
    await run(
      async (signal) => {
        // The browser refuses a second request while the autofill request is pending.
        if (conditional.current !== null) {
          conditional.current.abort();
          conditional.current = null;
          setPhase((p) => (p?.autofill === "listening" ? { ...p, autofill: "ended" } : p));
        }
        const unlessFinished = (state: PasskeySignInState, error?: null) =>
          setModel((m) =>
            finished(m.state) ? m : { ...m, state, ...(error === undefined ? {} : { error }) },
          );
        unlessFinished({ status: "waiting" }, null);
        const result = await passkeyCeremony(client, signal, false, () =>
          unlessFinished({ status: "verifying" }),
        );
        if (signal.aborted) {
          // Hidden, not unmounted (React Activity): do not leave `waiting` behind.
          unlessFinished(IDLE);
          return;
        }
        if (result === null) {
          unlessFinished(IDLE);
        } else {
          settle(result);
        }
        if (
          result === null ||
          rejected(result) ||
          (!result.ok && BROWSER_ENDED.has(result.error.code))
        ) {
          setAutofillRun((count) => count + 1);
        }
      },
      { hold: SIGN_IN },
    );
  }, [busy, signedIn, client, run, settle]);

  // A browser without autofill stays `unavailable`; a new run cannot change that answer.
  const autofill: PasskeyAutofill = !autofillWanted
    ? "off"
    : phase?.autofill === "unavailable"
      ? "unavailable"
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
  register: () => Promise<void>;
  /** Back to `idle`, for example to add one more passkey. Cancels a running registration. */
  reset: () => void;
}

export interface PasskeyEnrollmentOptions {
  /**
   * The enrollment token from the link of an invitation or a recovery. Without it, the session
   * cookie is the grant. The token stays out of the state.
   */
  enrollmentToken?: string | null;
}

/** The rate limit of the registration routes. */
const REGISTER = "passkeyRegister";

/**
 * Adds a passkey to the account of the session, or of an enrollment token. A session needs a
 * fresh step-up for a second passkey: the error is then `step_up_required`.
 */
export function usePasskeyEnrollment(options: PasskeyEnrollmentOptions = {}): UsePasskeyEnrollment {
  const client = useAuthClient();
  const tokenRef = useRef(options.enrollmentToken ?? undefined);
  const [model, setModel] = useState<{
    state: PasskeyEnrollmentState;
    error: AuthHookError | null;
    limitedUntil: number | null;
  }>({ state: { status: "idle" }, error: null, limitedUntil: null });
  const { run, cancel, limit } = useTask(client.now, setModel);
  const retryAfter = useSecondsUntil(model.limitedUntil, client.now);

  useEffect(() => {
    tokenRef.current = options.enrollmentToken ?? undefined;
  }, [options.enrollmentToken]);

  const register = useCallback(async () => {
    if (model.state.status !== "idle") return;
    const step = steps(setModel, model.state);
    await run(
      async (signal) => {
        const grant = tokenRef.current === undefined ? {} : { enrollmentToken: tokenRef.current };
        const fail = (error: AuthHookError) => {
          limit(REGISTER, error);
          setModel({
            state: { status: "idle" },
            error,
            limitedUntil: limitedUntil(error, client.now),
          });
        };
        step.enter({ status: "waiting" });
        const started = await client.passkeyRegisterOptions(grant, { signal });
        if (signal.aborted) return;
        if (!started.ok) return fail(started.error);
        const created = await createCredential(started.data.options, { signal });
        if (signal.aborted) return;
        if (!created.ok) return fail(created.error);
        step.enter({ status: "verifying" });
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
      },
      { undo: step.undo, hold: REGISTER },
    );
  }, [model.state, client, run, limit]);

  const reset = useCallback(() => {
    cancel();
    setModel((m) => ({ ...m, state: { status: "idle" }, error: null }));
  }, [cancel]);

  return { state: model.state, error: model.error, retryAfter, register, reset };
}
