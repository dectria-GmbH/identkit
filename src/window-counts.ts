import { addSeconds } from "./clock.js";
import type { Context } from "./context.js";

/**
 * The longest fixed window in `windowCounts`: send limits, the attempt budget of e-mail codes and
 * the OAuth registration limit all count in windows of at most one day.
 */
export const MAX_WINDOW_SECONDS = 86_400;

/**
 * Deletes at most `limit` counters whose window started more than `MAX_WINDOW_SECONDS` ago.
 * Such a window ended for every counter, whatever its key, so this never resets a running one.
 * Returns how many it deleted.
 */
export function purgeEndedWindows(ctx: Context, limit: number): Promise<number> {
  const before = addSeconds(ctx.clock.now(), -MAX_WINDOW_SECONDS);
  return ctx.store.windowCounts.purge({ before, limit });
}
