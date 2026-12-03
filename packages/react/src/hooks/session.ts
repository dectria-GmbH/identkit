import type { SessionInfo } from "@identkit/web/contract";
import { useCallback, useEffect, useRef, useState } from "react";
import { useAuthClient } from "../context.js";
import { useTask } from "../task.js";
import type { AuthHookError } from "../types.js";

export type SessionState =
  | { status: "loading" }
  | { status: "signed_in"; session: SessionInfo }
  | { status: "signed_out" }
  /** The first read failed; `error` says why. */
  | { status: "unknown" };

export interface UseSession {
  state: SessionState;
  error: AuthHookError | null;
  /** Reads the session again. The state keeps its value until the answer arrives. */
  refresh(): Promise<void>;
}

interface Model {
  state: SessionState;
  error: AuthHookError | null;
}

/**
 * Reads the session once on mount and on `refresh()`. Each call of the hook reads on its own;
 * there is no shared store. Read it high in the tree and pass the state down if many
 * components need it.
 */
export function useSession(): UseSession {
  const client = useAuthClient();
  const { run } = useTask();
  const [model, setModel] = useState<Model>({ state: { status: "loading" }, error: null });

  // The newest read wins: a refresh aborts the read before it, so an older answer cannot
  // land last.
  const latest = useRef<AbortController | null>(null);

  const read = useCallback(
    async (outer: AbortSignal) => {
      latest.current?.abort();
      const controller = new AbortController();
      latest.current = controller;
      outer.addEventListener("abort", () => controller.abort(), { once: true });
      const { signal } = controller;
      await client.session({ signal }).then((result) => {
        if (signal.aborted) return;
        setModel((previous) =>
          result.ok
            ? { state: result.data, error: null }
            : {
                state: previous.state.status === "loading" ? { status: "unknown" } : previous.state,
                error: result.error,
              },
        );
      });
    },
    [client],
  );

  useEffect(() => {
    const controller = new AbortController();
    void read(controller.signal);
    return () => controller.abort();
  }, [read]);

  const refresh = useCallback(() => run(read), [run, read]);

  return { state: model.state, error: model.error, refresh };
}

export type SignOutState =
  { status: "idle" } | { status: "signing_out" } | { status: "signed_out" };

export interface UseSignOut {
  state: SignOutState;
  error: AuthHookError | null;
  /** Ends the session on the server and clears every cookie of the handler. */
  signOut(): Promise<void>;
}

export function useSignOut(): UseSignOut {
  const client = useAuthClient();
  const { run } = useTask();
  const [state, setState] = useState<SignOutState>({ status: "idle" });
  const [error, setError] = useState<AuthHookError | null>(null);

  const signOut = useCallback(
    () =>
      run(async (signal) => {
        setState({ status: "signing_out" });
        setError(null);
        const result = await client.signOut({ signal });
        if (signal.aborted) return;
        if (result.ok) {
          setState({ status: "signed_out" });
        } else {
          setState({ status: "idle" });
          setError(result.error);
        }
      }),
    [client, run],
  );

  return { state, error, signOut };
}
