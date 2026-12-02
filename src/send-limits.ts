import { z } from "zod";
import { addSeconds, secondsUntil } from "./clock.js";
import type { Context } from "./context.js";
import { InvalidArgumentError, NotConfiguredError } from "./errors.js";
import { isRecord } from "./records.js";
import type { IdentkitStore } from "./storage/types.js";
import { boundedLimit } from "./token-parts.js";

const DAY_SECONDS = 86_400;
const MAX_SEND_KEY_LENGTH = 256;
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
    /** Sign-in mails per `clientKey` and fixed window. Default 30 per 900 seconds. */
    perClient: windowLimitSchema.nullable().default({ max: 30, windowSeconds: 900 }),
    /**
     * Invitation mails (`create` and `resend`) per `limitKey` and fixed window. Applies only when
     * a call passes a `limitKey`. Default 50 per 3600 seconds.
     */
    invitationsPerLimitKey: windowLimitSchema.nullable().default({ max: 50, windowSeconds: 3600 }),
    /**
     * Invitation mails per `ref` and fixed window. Applies only to an invitation with a `ref`.
     * Default 200 per 3600 seconds.
     */
    invitationsPerRef: windowLimitSchema.nullable().default({ max: 200, windowSeconds: 3600 }),
    /** All invitation mails of the deployment per fixed window. Default null (off). */
    invitationsCap: windowLimitSchema.nullable().default(null),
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

/** The limits of invitation mails, as `invitations.create` and `invitations.resend` use them. */
export interface InvitationSendLimit {
  /**
   * Counts one invitation mail: per `limitKey` (if given), per `ref` (if not null), then the
   * deployment cap (if on), in this order. A refusal keeps the counts of the earlier keys.
   * Pass a `limitKey` checked with `checkSendKey`.
   */
  reserve(input: { limitKey: string | undefined; ref: string | null }): Promise<
    | { status: "reserved" }
    | {
        status: "refused";
        reason: "limit_key_limit" | "ref_limit" | "invitations_limit";
        retryAfterSeconds: number;
      }
  >;
}

/** The per-client limit of sign-in mails, as the sign-in calls use it. */
export interface ClientSendLimit {
  /**
   * Counts one sign-in mail for the client. Pass a key checked with `requireClientKey`. With
   * the limit off it counts nothing.
   */
  reserve(
    clientKey: string,
  ): Promise<{ status: "reserved" } | { status: "refused"; retryAfterSeconds: number }>;
}

export function parseSendLimitOptions(options: unknown): SendLimitSettings {
  const parsed = sendLimitOptionsSchema.safeParse(options ?? {});
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    const detail = issue
      ? `${issue.path.map(String).join(".")} ${issue.message}`.trim()
      : "invalid options";
    throw new InvalidArgumentError(`sendLimits: ${detail}`);
  }
  return parsed.data;
}

/** Windows start at multiples of their length since the epoch, so every instance agrees. */
function windowStartAt(now: Date, windowSeconds: number): Date {
  const length = windowSeconds * 1000;
  return new Date(Math.floor(now.getTime() / length) * length);
}

/** A `clientKey` or `limitKey`: undefined, or a string of 1 to 256 characters. */
export function checkSendKey(value: unknown, name: "clientKey" | "limitKey"): string | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== "string" || value.length === 0 || value.length > MAX_SEND_KEY_LENGTH) {
    throw new InvalidArgumentError(`${name} must be a string of 1 to 256 characters`);
  }
  return value;
}

/** A `clientKey`: required, a string of 1 to 256 characters. */
export function requireClientKey(value: unknown): string {
  const key = checkSendKey(value, "clientKey");
  if (key === undefined) {
    throw new InvalidArgumentError("clientKey must be a string of 1 to 256 characters");
  }
  return key;
}

type WindowRule = z.output<typeof windowLimitSchema>;

/** One counter of a `reserve` call, with the rule that sets its window. */
interface Counter<R extends string> {
  key: string;
  rule: WindowRule;
  reason: R;
}

/**
 * Counts one mail on each counter, in order. Returns the reason and the wait of the first
 * counter at its max, or null when every counter took the mail.
 */
async function reserveCounters<R extends string>(
  counts: WindowCounts,
  now: Date,
  counters: readonly Counter<R>[],
): Promise<{ reason: R; retryAfterSeconds: number } | null> {
  if (counters.length === 0) return null;
  const windows = counters.map((counter) => ({
    ...counter,
    windowStart: windowStartAt(now, counter.rule.windowSeconds),
  }));
  const reserved = await counts.reserve(
    windows.map(({ key, windowStart, rule }) => ({ key, windowStart, max: rule.max })),
  );
  if (reserved === "reserved") return null;
  const refused = windows.find((window) => window.key === reserved.limitReached);
  if (!refused) throw new Error("the store refused a key that the call did not pass");
  // The end of this instance's window. If a faster clock already started the next window, the
  // store counts this request there and the wait can be up to one window too short.
  const windowEnd = addSeconds(refused.windowStart, refused.rule.windowSeconds);
  return { reason: refused.reason, retryAfterSeconds: secondsUntil(now, windowEnd) };
}

/**
 * The send limits. Throws `NotConfiguredError("store.windowCounts")` if a limit is on and the
 * store has no `windowCounts`; the invitation limits count only with `invitations` true.
 */
export function createSendLimits(
  ctx: Context,
  settings: SendLimitSettings,
  scope: { invitations: boolean },
): { sendLimits: SendLimits; clientLimit: ClientSendLimit; invitationLimit: InvitationSendLimit } {
  const counts = ctx.store.windowCounts ?? null;
  const invitationRules = [
    settings.invitationsPerLimitKey,
    settings.invitationsPerRef,
    settings.invitationsCap,
  ];
  const limitOn =
    settings.perClient !== null ||
    (scope.invitations && invitationRules.some((rule) => rule !== null));
  if (limitOn && counts === null) throw new NotConfiguredError("store.windowCounts");
  const requireCounts = (): WindowCounts => {
    if (counts === null) throw new NotConfiguredError("store.windowCounts");
    return counts;
  };

  const clientLimit: ClientSendLimit = {
    async reserve(clientKey) {
      const rule = settings.perClient;
      if (rule === null) return { status: "reserved" };
      const counterKey = `mail:client:${await ctx.hasher.digest("send-client-key", clientKey)}`;
      const refused = await reserveCounters(requireCounts(), ctx.clock.now(), [
        { key: counterKey, rule, reason: "client_limit" },
      ]);
      return refused
        ? { status: "refused", retryAfterSeconds: refused.retryAfterSeconds }
        : { status: "reserved" };
    },
  };

  const invitationLimit: InvitationSendLimit = {
    async reserve({ limitKey, ref }) {
      const { invitationsPerLimitKey, invitationsPerRef, invitationsCap } = settings;
      type Reason = "limit_key_limit" | "ref_limit" | "invitations_limit";
      const counters: Counter<Reason>[] = [];
      // Hashed, so the store holds no inviter id and no ref of the host.
      if (limitKey !== undefined && invitationsPerLimitKey !== null) {
        const digest = await ctx.hasher.digest("send-client-key", limitKey);
        counters.push({
          key: `mail:invite-key:${digest}`,
          rule: invitationsPerLimitKey,
          reason: "limit_key_limit",
        });
      }
      if (ref !== null && invitationsPerRef !== null) {
        const digest = await ctx.hasher.digest("send-client-key", ref);
        counters.push({
          key: `mail:invite-ref:${digest}`,
          rule: invitationsPerRef,
          reason: "ref_limit",
        });
      }
      if (invitationsCap !== null) {
        counters.push({
          key: "mail:invitations",
          rule: invitationsCap,
          reason: "invitations_limit",
        });
      }
      if (counters.length === 0) return { status: "reserved" };
      const refused = await reserveCounters(requireCounts(), ctx.clock.now(), counters);
      return refused ? { status: "refused", ...refused } : { status: "reserved" };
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

  return { sendLimits, clientLimit, invitationLimit };
}
