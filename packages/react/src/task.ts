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
   * address. While `limit()` holds this key, the action sends nothing and shows the limit.
   */
  hold?: string;
}

/** The part of a hook's model that shows a rate limit. */
export interface Limited {
  error: AuthHookError | null;
  limitedUntil: number | null;
}

/**
 * One running action per hook. `start` answers null while an action runs, so a double click
 * does not send twice. Unmount aborts the running action; its result is then dropped.
 * `<Activity mode="hidden">` aborts it too; `undo` then takes back its transient state, so
 * the hook works again when it shows. Pass `setModel` to show a held call as a
 * `rate_limited` error with the time left.
 */
export function useTask<M extends Limited = Limited>(
  now: () => number = Date.now,
  setModel?: Dispatch<SetStateAction<M>>,
) {
  const running = useRef<AbortController | null>(null);
  // False after unmount, so a late callback cannot start a request that nothing aborts.
  // The effect sets it again when StrictMode mounts the hook a second time.
  const mounted = useRef(true);
  // The end of each rate limit (ms, client clock) by key. State, so a hook can render it,
  // and a ref with the same map, so an effect can read it without depending on it.
  const [holds, setHolds] = useState<ReadonlyMap<string, number>>(() => new Map());
  const holdsRef = useRef<ReadonlyMap<string, number>>(holds);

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

  const update = useCallback((change: (next: Map<string, number>) => void) => {
    const next = new Map(holdsRef.current);
    change(next);
    holdsRef.current = next;
    setHolds(next);
  }, []);

  /** The end of the rate limit on `key`, or null if none runs. For render. */
  const heldUntil = useCallback(
    (key: string): number | null => {
      const until = holds.get(key);
      return until !== undefined && until > now() ? until : null;
    },
    [holds, now],
  );

  /** Milliseconds left on the rate limit of `key`, 0 if none. Stable, for effects. */
  const heldFor = useCallback(
    (key: string): number => Math.max(0, (holdsRef.current.get(key) ?? 0) - now()),
    [now],
  );

  /** Holds `key` until a `rate_limited` error with `retryAfter` ends. Other errors do nothing. */
  const limit = useCallback(
    (key: string, error: AuthHookError) => {
      const until = limitedUntil(error, now);
      if (until !== null) update((next) => next.set(key, until));
    },
    [now, update],
  );

  /** Ends the hold on `key`, for example when a new flow replaces the one that was locked. */
  const release = useCallback(
    (key: string) => {
      if (holdsRef.current.has(key)) update((next) => next.delete(key));
    },
    [update],
  );

  /**
   * True if `key` is held. The hook then shows the limit as a `rate_limited` error, so a held
   * call is never silent.
   */
  const refuse = useCallback(
    (key: string): boolean => {
      const left = heldFor(key);
      if (left === 0) return false;
      const held = heldLimit(left, now);
      setModel?.((m) => ({ ...m, ...held }));
      return true;
    },
    [heldFor, now, setModel],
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
      // A running action owns the error: a held call then shows nothing.
      if (running.current !== null) return;
      if (hold !== undefined && refuse(hold)) return;
      const signal = start();
      if (signal === null) return;
      try {
        await action(signal);
      } finally {
        finish(signal);
        if (signal.aborted) undo?.();
      }
    },
    [start, finish, refuse],
  );

  const cancel = useCallback(() => {
    running.current?.abort();
    running.current = null;
  }, []);

  return { run, cancel, limit, release, refuse, heldUntil, heldFor };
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
 * The transient states of one action. `enter` shows one and clears the error and its limit;
 * `undo` brings back `before` if the hook still shows a state that this action entered. Pass
 * `undo` to `run`, so an aborted action does not leave the hook busy.
 */
export function steps<M extends Limited & { state: object }>(
  setModel: Dispatch<SetStateAction<M>>,
  before: M["state"],
) {
  const entered = new Set<M["state"]>();
  return {
    enter: (state: M["state"]): void => {
      entered.add(state);
      setModel((m) => ({ ...m, state, error: null, limitedUntil: null }));
    },
    undo: (): void => {
      setModel((m) => (entered.has(m.state) ? { ...m, state: before } : m));
    },
  };
}

/** The `rate_limited` error that a held call shows, with `left` milliseconds to wait. */
export function heldLimit(left: number, now: () => number): Limited {
  return {
    error: { code: "rate_limited", status: 429, retryAfter: Math.ceil(left / 1000) },
    limitedUntil: now() + left,
  };
}

/**
 * True if the handler ended the flow of a code check, so its cookie is gone: the code
 * expired, or a lock answered with `flowEnded`. A host rate limit keeps the flow.
 */
export function endsFlow(error: AuthHookError): boolean {
  return error.code === "expired" || (error.code === "rate_limited" && error.flowEnded === true);
}

/** The time until which a `rate_limited` error asks to wait, or null. */
export function limitedUntil(error: AuthHookError, now: () => number): number | null {
  return error.code === "rate_limited" && error.retryAfter !== null
    ? now() + error.retryAfter * 1000
    : null;
}
