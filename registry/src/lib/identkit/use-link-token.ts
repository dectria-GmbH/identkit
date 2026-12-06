import { useEffect, useRef, useState } from "react";

/**
 * Reads the token of a sign-in link from the query once and removes it from the address bar,
 * so it does not stay in the history or reach a later `Referer`. Answers undefined until the
 * effect ran (also during server rendering), then the token or null.
 */
export function useLinkToken(param = "token"): string | null | undefined {
  const [token, setToken] = useState<string | null | undefined>(undefined);
  // React runs an effect twice in development: the first run already removed the token.
  const read = useRef(false);
  useEffect(() => {
    if (read.current) return;
    read.current = true;
    const url = new URL(window.location.href);
    const value = url.searchParams.get(param);
    if (value !== null) {
      url.searchParams.delete(param);
      window.history.replaceState(window.history.state, "", url);
    }
    setToken(value);
  }, [param]);
  return token;
}
