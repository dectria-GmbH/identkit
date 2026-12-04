import { useEffect, useRef } from "react";

/**
 * Moves focus to the returned element each time `step` changes, but not on mount, so a page
 * load does not take focus. Use it on the heading or the first field of each step, so a screen
 * reader and the keyboard follow the flow.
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
