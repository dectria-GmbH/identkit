import type { SignInResponse } from "@identkit/web/contract";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useAuthClient } from "../context.js";
import { limitedUntil, useSecondsUntil, useTask } from "../task.js";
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
  confirm(): Promise<void>;
  /** Checks the link again, for example after a network error. */
  inspect(): void;
}

interface Model {
  /**
   * The check that `state` belongs to: an empty object per token and check run, so the
   * state names the token without holding it. Another key renders `inspecting`.
   */
  key: object | null;
  state: LinkSignInState;
  error: AuthHookError | null;
  limitedUntil: number | null;
}

/**
 * The page that a sign-in link opens. It checks the token on mount without effect and signs
 * in only on `confirm()`, a POST that the person starts. The token stays out of the state.
 * Read it from the URL once (for example in a `useState` initializer), pass it on every
 * render and remove it from the address bar with `history.replaceState`. Once `confirm()`
 * runs, its result stays even if the token changes.
 */
export function useLinkSignIn(token: string | null): UseLinkSignIn {
  const client = useAuthClient();
  const { run } = useTask();
  // True from `confirm()` on: the token is used, a new check would only answer `invalid`.
  const redeemed = useRef(false);
  const [inspectRun, setInspectRun] = useState(0);
  // If React drops this cache, the key changes and the hook only checks the token again.
  // The deps are the point: a new object for each token and check run.
  // oxlint-disable-next-line react/memo-dependencies, react-hooks/exhaustive-deps
  const inspectKey = useMemo(() => ({}), [token, inspectRun]);
  const [model, setModel] = useState<Model>({
    key: null,
    state: { status: "idle" },
    error: null,
    limitedUntil: null,
  });
  const retryAfter = useSecondsUntil(model.limitedUntil, client.now);
  const current = token !== null && model.key === inspectKey;
  const settled =
    model.state.status === "redeeming" ||
    model.state.status === "signed_in" ||
    model.state.status === "second_factor_required";

  useEffect(() => {
    if (token === null || redeemed.current) return undefined;
    const key = inspectKey;
    const controller = new AbortController();
    const { signal } = controller;
    void client.linkInspect({ token }, { signal }).then((result) => {
      if (signal.aborted) return;
      setModel((m) =>
        result.ok
          ? { ...m, key, state: result.data, error: null }
          : {
              key,
              state: { status: "idle" },
              error: result.error,
              limitedUntil: limitedUntil(result.error, client.now) ?? m.limitedUntil,
            },
      );
    });
    return () => controller.abort();
  }, [client, token, inspectKey]);

  const state: LinkSignInState = settled
    ? model.state
    : token === null
      ? { status: "idle" }
      : current
        ? model.state
        : { status: "inspecting" };
  const error = settled || current ? model.error : null;

  const inspect = useCallback(() => {
    if (!redeemed.current) setInspectRun((count) => count + 1);
  }, []);

  const confirm = useCallback(async () => {
    const key = model.key;
    const linkToken = token;
    if (!current || key === null || model.state.status !== "valid" || linkToken === null) return;
    const link = { email: model.state.email, expiresAt: model.state.expiresAt };
    await run(async (signal) => {
      redeemed.current = true;
      setModel((m) => ({ ...m, state: { status: "redeeming", ...link }, error: null }));
      const result = await client.linkRedeem({ token: linkToken }, { signal });
      if (signal.aborted) return;
      if (result.ok) {
        setModel({ key, state: result.data, error: null, limitedUntil: null });
        return;
      }
      const failure = result.error;
      const gone = failure.code === "invalid_link" || failure.code === "expired";
      // A limit or a network error leaves the link unused: it can be confirmed again.
      if (!gone) redeemed.current = false;
      setModel((m) => ({
        key,
        state: gone ? { status: "invalid" } : { status: "valid", ...link },
        error: failure,
        limitedUntil: limitedUntil(failure, client.now) ?? m.limitedUntil,
      }));
    });
  }, [model, current, token, client, run]);

  return { state, error, retryAfter, confirm, inspect };
}
