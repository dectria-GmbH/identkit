import { useCallback, useEffect, useState } from "react";
import { useAuthClient } from "../context.js";
import { limitedUntil, steps, useSecondsUntil, useTask } from "../task.js";
import type { AuthHookError } from "../types.js";

export type OidcSignInState =
  | { status: "idle" }
  | { status: "starting" }
  /** The browser leaves for the provider. */
  | { status: "redirecting" };

export interface UseOidcSignIn {
  state: OidcSignInState;
  error: AuthHookError | null;
  retryAfter: number;
  /** Starts the sign-in with `provider` and sends the browser to it. */
  begin(provider: string, loginHint?: string): Promise<void>;
}

export interface OidcSignInOptions {
  /** Default `(url) => window.location.assign(url)`. */
  navigate?: (url: string) => void;
}

/** Only an `https` URL leaves the page; anything else is not an authorization URL. */
function isHttps(url: string): boolean {
  try {
    return new URL(url).protocol === "https:";
  } catch {
    return false;
  }
}

/**
 * Sign-in with an OpenID Connect provider. The handler keeps the sealed transaction in an
 * `HttpOnly` cookie and, after the provider, redirects to the paths of its `oidc` option.
 */
export function useOidcSignIn(options: OidcSignInOptions = {}): UseOidcSignIn {
  const client = useAuthClient();
  const { navigate } = options;
  const [model, setModel] = useState<{
    state: OidcSignInState;
    error: AuthHookError | null;
    limitedUntil: number | null;
  }>({ state: { status: "idle" }, error: null, limitedUntil: null });
  const { run, limit } = useTask(client.now, setModel);
  const retryAfter = useSecondsUntil(model.limitedUntil, client.now);

  const begin = useCallback(
    (provider: string, loginHint?: string) => {
      const step = steps(setModel, model.state);
      return run(
        async (signal) => {
          step.enter({ status: "starting" });
          const body = loginHint === undefined ? { provider } : { provider, loginHint };
          const result = await client.oidcBegin(body, { signal });
          if (signal.aborted) return;
          if (!result.ok || !isHttps(result.data.authorizationUrl)) {
            const error: AuthHookError = result.ok
              ? { code: "unexpected_response", status: 200 }
              : result.error;
            limit("oidcBegin", error);
            setModel((m) => ({
              state: { status: "idle" },
              error,
              limitedUntil: limitedUntil(error, client.now) ?? m.limitedUntil,
            }));
            return;
          }
          setModel((m) => ({ ...m, state: { status: "redirecting" } }));
          try {
            (navigate ?? ((url: string) => globalThis.location.assign(url)))(
              result.data.authorizationUrl,
            );
          } catch (error) {
            setModel((m) => ({ ...m, state: { status: "idle" } }));
            throw error;
          }
        },
        { undo: step.undo, hold: "oidcBegin" },
      );
    },
    [model.state, client, run, limit, navigate],
  );

  // Back from the provider through the back-forward cache, the page is restored as it was
  // left: `redirecting`. Offer the buttons again.
  useEffect(() => {
    const restored = (event: PageTransitionEvent) => {
      if (event.persisted) setModel((m) => ({ ...m, state: { status: "idle" } }));
    };
    globalThis.addEventListener("pageshow", restored);
    return () => globalThis.removeEventListener("pageshow", restored);
  }, []);

  return { state: model.state, error: model.error, retryAfter, begin };
}
