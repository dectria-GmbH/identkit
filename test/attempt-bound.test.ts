import { describe, expect, it } from "vitest";
import { maxClientChecks } from "../src/attempt-bound.js";
import { applyThrottle, type ThrottleState } from "../src/storage/throttle-logic.js";
import type { ThrottleRule } from "../src/storage/types.js";

/**
 * Checks that pass `applyThrottle` within `span` seconds for one client that tries again at
 * every opening. With `spareLocks`, it stops at `maxFailures` in a window until the consecutive
 * limit, so its locks start short.
 */
function simulate(rule: ThrottleRule, span: number, spareLocks: boolean): number {
  let state: ThrottleState | null = null;
  let now = 0;
  let passed = 0;
  while (now < span) {
    const windowEnd = state ? state.windowStart.getTime() / 1000 + rule.windowSeconds : 0;
    const spare =
      spareLocks &&
      state !== null &&
      state.lockedUntil === null &&
      state.consecutiveFailures < rule.maxConsecutiveFailures &&
      state.attempts >= rule.maxFailures &&
      now < windowEnd;
    if (spare) {
      now = windowEnd;
      continue;
    }
    const { next, result } = applyThrottle(state, new Date(now * 1000), rule);
    state = next;
    if (result.allowed) passed += 1;
    else now = (result.lockedUntil?.getTime() ?? 0) / 1000;
  }
  return passed;
}

const rules: ThrottleRule[] = [];
for (const maxFailures of [1, 3, 5, 10]) {
  for (const maxConsecutiveFailures of [maxFailures, 10, 50, 100]) {
    for (const windowSeconds of [60, 900, 86_400]) {
      for (const lockSeconds of [60, 900, 3600]) {
        for (const maxLockSeconds of [lockSeconds, 3600, 86_400, 30 * 86_400]) {
          if (maxConsecutiveFailures < maxFailures || maxLockSeconds < lockSeconds) continue;
          rules.push({
            maxFailures,
            windowSeconds,
            maxConsecutiveFailures,
            lockSeconds,
            maxLockSeconds,
          });
        }
      }
    }
  }
}

describe("maxClientChecks: the most checks of one client in a span", () => {
  it("no timing of one client gets more checks through applyThrottle than the bound", () => {
    expect(rules.length).toBeGreaterThan(500);
    for (const span of [3600, 86_400]) {
      for (const rule of rules) {
        const bound = maxClientChecks(rule, span);
        const label = `${JSON.stringify(rule)} in ${span} s`;
        expect(simulate(rule, span, false), label).toBeLessThanOrEqual(bound);
        expect(simulate(rule, span, true), label).toBeLessThanOrEqual(bound);
        // All consecutive checks fit into one window: the bound is reached.
        if (rule.maxFailures === rule.maxConsecutiveFailures) {
          expect(simulate(rule, span, false), label).toBe(bound);
        }
      }
    }
  });

  it("the README values: 10 consecutive checks and 6 lock ends in a day", () => {
    const rule = {
      maxFailures: 5,
      windowSeconds: 900,
      maxConsecutiveFailures: 10,
      lockSeconds: 900,
      maxLockSeconds: 86_400,
    };
    expect(maxClientChecks(rule, 86_400)).toBe(16);
    // A client that spares its locks reaches the bound; one that guesses at once gets 15.
    expect(simulate(rule, 86_400, true)).toBe(16);
    expect(simulate(rule, 86_400, false)).toBe(15);
  });
});
