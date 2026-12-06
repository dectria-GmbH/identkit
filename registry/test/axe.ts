import { axe } from "jest-axe";
import { expect } from "vitest";

/** Runs axe-core on `element` and fails with the id, help text and targets of each violation. */
export async function expectNoAxeViolations(element: Element): Promise<void> {
  const { violations } = await axe(element);
  const found = violations.map(
    (v) => `${v.id}: ${v.help} (${v.nodes.map((n) => JSON.stringify(n.target)).join(", ")})`,
  );
  expect(found).toEqual([]);
}
