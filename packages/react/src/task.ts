import { useCallback, useEffect, useReducer, useRef } from "react";
import type { AuthHookError } from "./types.js";

/**
 * One running action per hook. `start` answers null while an action runs, so a double click
 * does not send twice. Unmount aborts the running action; its result is then dropped.
 */
export function useTask() {
  const running = useRef<AbortController | null>(null);
  // False after unmount, so a late callback cannot start a request that nothing aborts.
  // The effect sets it again when StrictMode mounts the hook a second time.
  const mounted = useRef(true);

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

  /** Runs `action` as the hook's one action. Does nothing while another action runs. */
  const run = useCallback(
    async (action: (signal: AbortSignal) => Promise<void>): Promise<void> => {
      const signal = start();
      if (signal === null) return;
      try {
        await action(signal);
      } finally {
        finish(signal);
      }
    },
    [start, finish],
  );

  const cancel = useCallback(() => {
    running.current?.abort();
    running.current = null;
  }, []);

  return { run, cancel };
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

/** The time until which a `rate_limited` error asks to wait, or null. */
export function limitedUntil(error: AuthHookError, now: () => number): number | null {
  return error.code === "rate_limited" && error.retryAfter !== null
    ? now() + error.retryAfter * 1000
    : null;
}

/** Milliseconds since the epoch of an ISO time from the handler, or null. */
export function timeOf(iso: string): number | null {
  const time = Date.parse(iso);
  return Number.isNaN(time) ? null : time;
}
