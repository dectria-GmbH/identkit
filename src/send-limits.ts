import { z } from "zod";
import { addSeconds, secondsUntil } from "./clock.js";
import type { Context } from "./context.js";
import { InvalidArgumentError, NotConfiguredError } from "./errors.js";
import { isRecord } from "./records.js";
import type { IdentkitStore } from "./storage/types.js";
import { boundedLimit } from "./token-parts.js";

const DAY_SECONDS = 86_400;
const MAX_CLIENT_KEY_LENGTH = 256;
const DEFAULT_PURGE_LIMIT = 1000;
const MAX_PURGE_LIMIT = 10_000;

/** At most `max` mails per window of `windowSeconds`. */
const windowLimitSchema = z
  .object({
    max: z.number().int().min(1).max(10_000),
    windowSeconds: z.number().int().min(60).max(DAY_SECONDS),
  })
  .strict();

/**
 * Options of `createIdentkit({ sendLimits })`. Every value has a default; `null` turns a limit
 * off. See the README section "Configuration".
 */
export const sendLimitOptionsSchema = z
  .object({
    /**
     * Sign-in mails per `clientKey` and fixed window. Applies only when a call passes a
     * `clientKey`. Default 30 per 900 seconds.
     */
    perClient: windowLimitSchema.nullable().default({ max: 30, windowSeconds: 900 }),
  })
  .strict();

export type SendLimitOptions = z.input<typeof sendLimitOptionsSchema>;
type SendLimitSettings = z.output<typeof sendLimitOptionsSchema>;
type WindowCounts = NonNullable<IdentkitStore["windowCounts"]>;

export interface SendLimits {
  /**
   * Administrative. Deletes send counters whose window started more than one day ago, at most
   * `limit` (default 1000, at most 10000). Returns how many. Call it on a schedule.
   */
  purge(options?: { limit?: number }): Promise<number>;
}

/** The per-client limit of sign-in mails, as the sign-in calls use it. */
export interface ClientSendLimit {
  /**
   * Counts one sign-in mail for the client. Throws `InvalidArgumentError` for a key that is not
   * a string of 1 to 256 characters. Without a `clientKey`, or with the limit off, it counts
   * nothing.
   */
  reserve(
    clientKey: unknown,
  ): Promise<{ status: "reserved" } | { status: "refused"; retryAfterSeconds: number }>;
}

export function parseSendLimitOptions(options: unknown): SendLimitSettings {
  const parsed = sendLimitOptionsSchema.safeParse(options ?? {});
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    const detail = issue ? `${issue.path.join(".")} ${issue.message}`.trim() : "invalid options";
    throw new InvalidArgumentError(`sendLimits: ${detail}`);
  }
  return parsed.data;
}

/** Windows start at multiples of their length since the epoch, so every instance agrees. */
function windowStartAt(now: Date, windowSeconds: number): Date {
  const length = windowSeconds * 1000;
  return new Date(Math.floor(now.getTime() / length) * length);
}

function checkClientKey(value: unknown): string | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== "string" || value.length === 0 || value.length > MAX_CLIENT_KEY_LENGTH) {
    throw new InvalidArgumentError("clientKey must be a string of 1 to 256 characters");
  }
  return value;
}

/**
 * The send limits. Throws `NotConfiguredError("store.windowCounts")` if a limit is on and the
 * store has no `windowCounts`.
 */
export function createSendLimits(
  ctx: Context,
  settings: SendLimitSettings,
): { sendLimits: SendLimits; clientLimit: ClientSendLimit } {
  const counts = ctx.store.windowCounts ?? null;
  if (settings.perClient !== null && counts === null) {
    throw new NotConfiguredError("store.windowCounts");
  }
  const requireCounts = (): WindowCounts => {
    if (counts === null) throw new NotConfiguredError("store.windowCounts");
    return counts;
  };

  const clientLimit: ClientSendLimit = {
    async reserve(clientKey) {
      const key = checkClientKey(clientKey);
      const rule = settings.perClient;
      if (key === undefined || rule === null) return { status: "reserved" };
      const now = ctx.clock.now();
      const windowStart = windowStartAt(now, rule.windowSeconds);
      const counterKey = `mail:client:${await ctx.hasher.digest("send-client-key", key)}`;
      const reserved = await requireCounts().reserve([
        { key: counterKey, windowStart, max: rule.max },
      ]);
      if (reserved === "reserved") return { status: "reserved" };
      // The end of this instance's window. If a faster clock already started the next window, the
      // store counts this request there and the wait can be up to one window too short.
      const windowEnd = addSeconds(windowStart, rule.windowSeconds);
      return { status: "refused", retryAfterSeconds: secondsUntil(now, windowEnd) };
    },
  };

  const sendLimits: SendLimits = {
    async purge(options) {
      if (options !== undefined && !isRecord(options)) {
        throw new InvalidArgumentError("purge options must be an object");
      }
      const limit = boundedLimit(options?.limit, DEFAULT_PURGE_LIMIT, MAX_PURGE_LIMIT);
      // Windows last at most one day, so a running window never started this long ago.
      const before = addSeconds(ctx.clock.now(), -DAY_SECONDS);
      return requireCounts().purge({ before, limit });
    },
  };

  return { sendLimits, clientLimit };
}
