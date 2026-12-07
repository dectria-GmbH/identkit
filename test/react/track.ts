import { act, renderHook } from "@testing-library/react";
import { Activity, createElement, type ReactNode } from "react";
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
 * scan, and the order of `state.status` values without repeats. The hook renders inside a
 * React `<Activity>`; `hide()` and `show()` switch its mode.
 */
export function track<T extends { state: { status: string } }>(
  page: Page,
  hook: () => T,
  options: { strict?: boolean } = {},
) {
  const statuses: string[] = [];
  let mode: "visible" | "hidden" = "visible";
  const wrapper = ({ children }: { children: ReactNode }) =>
    // The types of `createElement` want the children of `<Activity>` in its props.
    // oxlint-disable-next-line react/no-children-prop
    createElement(page.wrapper, null, createElement(Activity, { mode, children }));
  const view = renderHook(
    () => {
      const value = hook();
      renders.push(JSON.stringify(value));
      if (statuses.at(-1) !== value.state.status) statuses.push(value.state.status);
      return value;
    },
    { wrapper, reactStrictMode: options.strict === true },
  );
  const setMode = (next: typeof mode) => {
    mode = next;
    act(() => view.rerender());
  };
  return { ...view, statuses, hide: () => setMode("hidden"), show: () => setMode("visible") };
}
