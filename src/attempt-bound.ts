import { lockDuration } from "./storage/throttle-logic.js";
import type { ThrottleRule } from "./storage/types.js";

/**
 * The most code checks that one client can get past `rule` within `spanSeconds`, for any
 * timing of its attempts and any earlier state of its counter. Derived from `applyThrottle`:
 *
 * - Until `maxConsecutiveFailures` checks since the last success, at most that many pass in
 *   total. Only a success resets the count.
 * - From then on, only the end of a lock lets one check through, and the attempt after it
 *   starts the next lock. Lock `k` lasts `lockDuration(rule, k)`, which never shrinks. So the
 *   densest span starts with all consecutive checks at once, followed by lock 0, 1, 2 and so
 *   on, and holds every lock end before the span ends.
 *
 * The bound is reached when `maxFailures` equals `maxConsecutiveFailures`; otherwise the
 * consecutive checks need several failure windows and fewer fit into the span.
 */
export function maxClientChecks(rule: ThrottleRule, spanSeconds: number): number {
  let lockEnds = 0;
  let elapsed = lockDuration(rule, 0);
  while (elapsed < spanSeconds) {
    lockEnds += 1;
    elapsed += lockDuration(rule, lockEnds);
  }
  return rule.maxConsecutiveFailures + lockEnds;
}
