import {
  useCallback,
  useEffect,
  useReducer,
  useRef,
  useState,
  type Dispatch,
  type SetStateAction,
} from "react";
import type { AuthHookError } from "./types.js";

export interface RunOptions {
  /** Runs if the action ends aborted: unmount, `cancel()`, or a hide by React `<Activity>`. */
  undo?: () => void;
  /**
   * The rate limit that the action's route answers: the route name, and for a mail also the
   * address. While `limit()` holds this key, the action sends nothing.
   */
  hold?: string;
}

/**
 * One running action per hook. `start` answers null while an action runs, so a double click
 * does not send twice. Unmount aborts the running action; its result is then dropped.
 * `<Activity mode="hidden">` aborts it too; `undo` then takes back its transient state, so
 * the hook works again when it shows.
 */
export function useTask(now: () => number = Date.now) {
  const running = useRef<AbortController | null>(null);
  // False after unmount, so a late callback cannot start a request that nothing aborts.
  // The effect sets it again when StrictMode mounts the hook a second time.
  const mounted = useRef(true);
  // The end of each rate limit (ms, client clock) by key. State, so a hook can render it.
  const [holds, setHolds] = useState<ReadonlyMap<string, number>>(() => new Map());

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
      running.current?.abort();
      running.current = null;
    };
  }, []);

  const start = useCallback((): AbortSignal | null => {
    if (!mounted.current || running.current !== null) return null;
    const controller = new AbortController();
    running.current = controller;
    return controller.signal;
  }, []);

  const finish = useCallback((signal: AbortSignal) => {
    if (running.current?.signal === signal) running.current = null;
  }, []);

  /** The end of the rate limit on `key`, or null if none runs. */
  const heldUntil = useCallback(
    (key: string): number | null => {
      const until = holds.get(key);
      return until !== undefined && until > now() ? until : null;
    },
    [holds, now],
  );

  /** Holds `key` until a `rate_limited` error with `retryAfter` ends. Other errors do nothing. */
  const limit = useCallback(
    (key: string, error: AuthHookError) => {
      const until = limitedUntil(error, now);
      if (until !== null) setHolds((current) => new Map(current).set(key, until));
    },
    [now],
  );

  /**
   * Runs `action` as the hook's one action. Does nothing while another action runs or while
   * its `hold` key is held.
   */
  const run = useCallback(
    async (
      action: (signal: AbortSignal) => Promise<void>,
      options: RunOptions = {},
    ): Promise<void> => {
      const { hold, undo } = options;
      if (hold !== undefined && heldUntil(hold) !== null) return;
      const signal = start();
      if (signal === null) return;
      try {
        await action(signal);
      } finally {
        finish(signal);
        if (signal.aborted) undo?.();
      }
    },
    [start, finish, heldUntil],
  );

  const cancel = useCallback(() => {
    running.current?.abort();
    running.current = null;
  }, []);

  return { run, cancel, limit, heldUntil };
}

/**
 * Whole seconds from `now()` until `until`, at least 0. The hook renders again at each
 * second boundary while time is left.
 */
export function useSecondsUntil(until: number | null, now: () => number): number {
  const [, tick] = useReducer((count: number) => count + 1, 0);
  const left = until === null ? 0 : Math.max(0, until - now());

  useEffect(() => {
    if (left <= 0) return undefined;
    const timer = setTimeout(tick, left % 1000 || 1000);
    return () => clearTimeout(timer);
  });

  return Math.ceil(left / 1000);
}

/**
 * The transient states of one action. `enter` shows one and clears the error; `undo` brings
 * back `before` if the hook still shows a state that this action entered. Pass `undo` to
 * `run`, so an aborted action does not leave the hook busy.
 */
export function steps<M extends { state: object; error: AuthHookError | null }>(
  setModel: Dispatch<SetStateAction<M>>,
  before: M["state"],
) {
  const entered = new Set<M["state"]>();
  return {
    enter: (state: M["state"]): void => {
      entered.add(state);
      setModel((m) => ({ ...m, state, error: null }));
    },
    undo: (): void => {
      setModel((m) => (entered.has(m.state) ? { ...m, state: before } : m));
    },
  };
}

/** The time until which a `rate_limited` error asks to wait, or null. */
export function limitedUntil(error: AuthHookError, now: () => number): number | null {
  return error.code === "rate_limited" && error.retryAfter !== null
    ? now() + error.retryAfter * 1000
    : null;
}
