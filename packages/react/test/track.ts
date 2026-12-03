import { act, renderHook } from "@testing-library/react";
import type { Page } from "./harness.js";

/**
 * Starts `action` inside a synchronous `act`, so the state that it sets before its first
 * request renders on its own. Await the result inside `act` for the rest.
 */
export function start(action: () => Promise<void>): Promise<void> {
  let pending: Promise<void> = Promise.resolve();
  act(() => {
    pending = action();
  });
  return pending;
}

/** Every render of every tracked hook in the running test, serialised. */
export const renders: string[] = [];

/**
 * Renders `hook` on the page and records each render: the serialised value for the secret
 * scan, and the order of `state.status` values without repeats.
 */
export function track<T extends { state: { status: string } }>(
  page: Page,
  hook: () => T,
  options: { strict?: boolean } = {},
) {
  const statuses: string[] = [];
  const view = renderHook(
    () => {
      const value = hook();
      renders.push(JSON.stringify(value));
      if (statuses.at(-1) !== value.state.status) statuses.push(value.state.status);
      return value;
    },
    { wrapper: page.wrapper, reactStrictMode: options.strict === true },
  );
  return { ...view, statuses };
}
