import { windowStartAt } from "./clock.js";
import type { Context } from "./context.js";
import { attemptBudgetKey, budgetExhaustedKey } from "./otp-keys.js";

type CodePurpose = "sign_in" | "step_up";

/**
 * The attempt budget of an address: every code check of the address and purpose, from any
 * client, counts in a fixed window. A success never resets it; only an unlock does. It bounds
 * the guesses of an attacker with many clients, whose failures the client lockout spreads.
 *
 * The first refusal of a window, a code request or a code check, writes the audit event
 * `address.attempts_exhausted`.
 */
export interface AddressBudget {
  /** False if the current window's budget is spent. Counts nothing. */
  available(purpose: CodePurpose, addressDigest: string): Promise<boolean>;
  /** Counts one code check. False if the budget is spent; the check then compares nothing. */
  reserve(purpose: CodePurpose, addressDigest: string): Promise<boolean>;
  /** Deletes the budget of the address for both purposes. */
  reset(addressDigest: string): Promise<void>;
}

export function createAddressBudget(ctx: Context): AddressBudget {
  const { max, windowSeconds } = ctx.config.emailOtp.addressAttempts;
  const counts = ctx.store.windowCounts;
  const windowStart = () => windowStartAt(ctx.clock.now(), windowSeconds);

  /**
   * A counter with a max of one per window: of all refusals in a window, across instances,
   * exactly one reserves it and writes the event.
   */
  async function refused(purpose: CodePurpose, addressDigest: string): Promise<false> {
    const first = await counts.reserve([
      { key: budgetExhaustedKey(purpose, addressDigest), windowStart: windowStart(), max: 1 },
    ]);
    if (first === "reserved") {
      await ctx.emit({ type: "address.attempts_exhausted", addressDigest, purpose });
    }
    return false;
  }

  return {
    async available(purpose, addressDigest) {
      const stored = await counts.get(attemptBudgetKey(purpose, addressDigest));
      // A window that started later (an instance with a faster clock) is the current one too.
      const spent =
        stored !== null &&
        stored.windowStart.getTime() >= windowStart().getTime() &&
        stored.count >= max;
      return spent ? refused(purpose, addressDigest) : true;
    },

    async reserve(purpose, addressDigest) {
      const reserved = await counts.reserve([
        { key: attemptBudgetKey(purpose, addressDigest), windowStart: windowStart(), max },
      ]);
      return reserved === "reserved" ? true : refused(purpose, addressDigest);
    },

    async reset(addressDigest) {
      for (const purpose of ["sign_in", "step_up"] as const) {
        await counts.reset(attemptBudgetKey(purpose, addressDigest));
        await counts.reset(budgetExhaustedKey(purpose, addressDigest));
      }
    },
  };
}
