import { useEffect, useRef } from "react";

/**
 * Moves focus to the returned element each time `step` changes, but not on mount: the first
 * render does not take focus. A step that a page reaches after load does, for example the
 * answer of a check that runs on load. Use it on the heading or the first field of each step,
 * so a screen reader and the keyboard follow the flow.
 */
export function useFocusOnChange<T extends HTMLElement>(step: unknown) {
  const ref = useRef<T | null>(null);
  const previous = useRef(step);
  useEffect(() => {
    if (Object.is(previous.current, step)) return;
    previous.current = step;
    ref.current?.focus();
  }, [step]);
  return ref;
}
