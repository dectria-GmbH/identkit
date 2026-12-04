import type { SignInResponse } from "@identkit/web/contract";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useAuthClient } from "../context.js";
import { heldLimit, limitedUntil, useSecondsUntil, useTask } from "../task.js";
import type { AuthHookError } from "../types.js";

export type LinkSignInState =
  /** No token, or the check failed; `error` says why. */
  | { status: "idle" }
  | { status: "inspecting" }
  | { status: "valid"; email: string; expiresAt: string }
  /** Used, expired, revoked or unknown. The page offers a new link. */
  | { status: "invalid" }
  | { status: "redeeming"; email: string; expiresAt: string }
  | SignInResponse;

export interface UseLinkSignIn {
  state: LinkSignInState;
  error: AuthHookError | null;
  retryAfter: number;
  /** Signs in with the link. From `valid`, after the person confirms with a button. */
  confirm: () => Promise<void>;
  /** Checks the link again, for example after a network error. Not while a limit runs. */
  inspect: () => void;
}

const RETRYABLE: ReadonlySet<AuthHookError["code"]> = new Set<AuthHookError["code"]>([
  "rate_limited",
  "network_error",
  "internal_error",
  "unexpected_response",
  "aborted",
]);

/**
 * Whether the same link can pass on a second try after this error: a limit, a network error or
 * a server error. Every other failure of the link is final. A screen can use it to offer a
 * second check.
 */
export function isRetryableLinkError(code: AuthHookError["code"]): boolean {
  return RETRYABLE.has(code);
}

interface Model {
  /**
   * The check that `state` belongs to: an empty object per token and check run, so the
   * state names the token without holding it. Another key renders `inspecting`.
   */
  key: object | null;
  /** True from `confirm()` on: `state` is its result and stays, whatever the token does. */
  confirmed: boolean;
  state: LinkSignInState;
  error: AuthHookError | null;
  limitedUntil: number | null;
}

/** The rate limit of each link route. */
const INSPECT = "linkInspect";
const REDEEM = "linkRedeem";

/**
 * The page that a sign-in link opens. It checks the token on mount without effect and signs
 * in only on `confirm()`, a POST that the person starts. The token stays out of the state.
 * Read it from the URL once in an effect, pass it on every render and remove it from the
 * address bar with `history.replaceState`. From `confirm()` on, the hook is bound to that
 * token: it checks no other token, and after a limit or a network error `confirm()` tries the
 * same token again.
 */
export function useLinkSignIn(token: string | null): UseLinkSignIn {
  const client = useAuthClient();
  // True from `confirm()` on: the token is used, a new check would only answer `invalid`.
  const bound = useRef(false);
  // The token of `confirm()` while a retry can still use it. A ref, never rendered.
  const confirmedToken = useRef<string | null>(null);
  const [inspectRun, setInspectRun] = useState(0);
  // If React drops this cache, the key changes and the hook only checks the token again.
  // The deps are the point: a new object for each token and check run.
  // oxlint-disable-next-line react/memo-dependencies, react-hooks/exhaustive-deps
  const inspectKey = useMemo(() => ({}), [token, inspectRun]);
  const [model, setModel] = useState<Model>({
    key: null,
    confirmed: false,
    state: { status: "idle" },
    error: null,
    limitedUntil: null,
  });
  const { run, limit, heldFor } = useTask(client.now, setModel);
  const retryAfter = useSecondsUntil(model.limitedUntil, client.now);
  const current = token !== null && model.key === inspectKey;

  /** Shows the limit on the check as the result of the check `key`, so it never waits. */
  const showHeld = useCallback(
    (key: object, left: number) => {
      setModel({
        key,
        confirmed: false,
        state: { status: "idle" },
        ...heldLimit(left, client.now),
      });
    },
    [client],
  );

  useEffect(() => {
    if (token === null || bound.current) return undefined;
    const key = inspectKey;
    const controller = new AbortController();
    const { signal } = controller;
    // A new token or a hide and show by React Activity runs this again. A held check does not
    // go out: the hook answers it with the limit, on the same path as an answer.
    const left = heldFor(INSPECT);
    const check = left > 0 ? Promise.resolve(null) : client.linkInspect({ token }, { signal });
    void check.then((result) => {
      // A hide and show by React Activity starts this check again while confirm() runs: its
      // late answer must not replace the result of confirm().
      if (signal.aborted || bound.current) return;
      if (result === null) return showHeld(key, left);
      if (!result.ok) limit(INSPECT, result.error);
      setModel((m) =>
        result.ok
          ? { ...m, key, state: result.data, error: null, limitedUntil: null }
          : {
              key,
              confirmed: false,
              state: { status: "idle" },
              error: result.error,
              limitedUntil: limitedUntil(result.error, client.now),
            },
      );
    });
    return () => controller.abort();
  }, [client, token, inspectKey, limit, heldFor, showHeld]);

  const state: LinkSignInState = model.confirmed
    ? model.state
    : token === null
      ? { status: "idle" }
      : current
        ? model.state
        : { status: "inspecting" };
  const error = model.confirmed || current ? model.error : null;

  const inspect = useCallback(() => {
    if (bound.current) return;
    const left = heldFor(INSPECT);
    if (left > 0) showHeld(inspectKey, left);
    else setInspectRun((count) => count + 1);
  }, [heldFor, showHeld, inspectKey]);

  const confirm = useCallback(async () => {
    if (model.state.status !== "valid" || !(model.confirmed || current)) return;
    const linkToken = model.confirmed ? confirmedToken.current : token;
    if (linkToken === null) return;
    const link = { email: model.state.email, expiresAt: model.state.expiresAt };
    await run(
      async (signal) => {
        bound.current = true;
        confirmedToken.current = linkToken;
        setModel((m) => ({
          ...m,
          confirmed: true,
          state: { status: "redeeming", ...link },
          error: null,
          limitedUntil: null,
        }));
        const result = await client.linkRedeem({ token: linkToken }, { signal });
        if (signal.aborted) {
          // Hidden, not unmounted (React Activity): offer confirm() again instead of
          // `redeeming`. A used token then answers `invalid`.
          setModel((m) => ({ ...m, state: { status: "valid", ...link } }));
          return;
        }
        if (result.ok) {
          confirmedToken.current = null;
          setModel((m) => ({ ...m, state: result.data, error: null, limitedUntil: null }));
          return;
        }
        const failure = result.error;
        limit(REDEEM, failure);
        // A limit, a network error or a server error leaves the link unused: `confirm()` can
        // try it again. Every other answer is final.
        const retry = isRetryableLinkError(failure.code);
        if (!retry) confirmedToken.current = null;
        setModel((m) => ({
          ...m,
          state: retry ? { status: "valid", ...link } : { status: "invalid" },
          error: failure,
          limitedUntil: limitedUntil(failure, client.now),
        }));
      },
      { hold: REDEEM },
    );
  }, [model, current, token, client, run, limit]);

  return { state, error, retryAfter, confirm, inspect };
}
