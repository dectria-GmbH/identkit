import type { SignInResponse } from "@identkit/web/contract";
import { useCallback, useEffect, useRef, useState } from "react";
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
  /** The token and check run that `state` belongs to. Another key renders `inspecting`. */
  key: { token: string; run: number } | null;
  state: LinkSignInState;
  error: AuthHookError | null;
  limitedUntil: number | null;
}

/**
 * The page that a sign-in link opens. It checks the token on mount without effect and signs
 * in only on `confirm()`, a POST that the person starts. The token stays out of the state;
 * pass it from the URL on every render and remove it from the address bar after reading.
 */
export function useLinkSignIn(token: string | null): UseLinkSignIn {
  const client = useAuthClient();
  const { run } = useTask();
  const tokenRef = useRef(token);
  const [inspectRun, setInspectRun] = useState(0);
  const [model, setModel] = useState<Model>({
    key: null,
    state: { status: "idle" },
    error: null,
    limitedUntil: null,
  });
  const retryAfter = useSecondsUntil(model.limitedUntil, client.now);
  const current = token !== null && model.key?.token === token && model.key.run === inspectRun;

  useEffect(() => {
    tokenRef.current = token;
    if (token === null) return undefined;
    const key = { token, run: inspectRun };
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
  }, [client, token, inspectRun]);

  const state: LinkSignInState =
    token === null ? { status: "idle" } : current ? model.state : { status: "inspecting" };
  const error = current ? model.error : null;

  const inspect = useCallback(() => setInspectRun((count) => count + 1), []);

  const confirm = useCallback(async () => {
    const key = model.key;
    const linkToken = tokenRef.current;
    if (!current || key === null || model.state.status !== "valid" || linkToken === null) return;
    const link = { email: model.state.email, expiresAt: model.state.expiresAt };
    await run(async (signal) => {
      setModel((m) => ({ ...m, state: { status: "redeeming", ...link }, error: null }));
      const result = await client.linkRedeem({ token: linkToken }, { signal });
      if (signal.aborted) return;
      if (result.ok) {
        setModel({ key, state: result.data, error: null, limitedUntil: null });
        return;
      }
      const failure = result.error;
      const gone = failure.code === "invalid_link" || failure.code === "expired";
      setModel((m) => ({
        key,
        state: gone ? { status: "invalid" } : { status: "valid", ...link },
        error: failure,
        limitedUntil: limitedUntil(failure, client.now) ?? m.limitedUntil,
      }));
    });
  }, [model, current, client, run]);

  return { state, error, retryAfter, confirm, inspect };
}
