import { z } from "zod";
import { toAccountView } from "./account-view.js";
import { addSeconds } from "./clock.js";
import type { IdentkitConfig, SignInPolicy } from "./config.js";
import type { Context } from "./context.js";
import { randomId, randomToken } from "./crypto.js";
import { cleanupStep, CleanupStepError, runAll, unwrapCleanup } from "./first-error.js";
import {
  InvalidArgumentError,
  MethodNotAllowedError,
  NotConfiguredError,
  RecoveryCodeNotifyError,
} from "./errors.js";
import { codeNormalizer, randomCode, type CodeFormat } from "./otp-code.js";
import { enrolledSecondFactors, factorChangeStepUp, hasFreshStepUp } from "./second-factor.js";
import type { SessionInternals, Sessions } from "./sessions.js";
import type { IdentkitStore, RecoveryCodeSetSummary, SessionRecord } from "./storage/types.js";
import { recoveryCodeThrottleKey } from "./throttle-keys.js";

/** What the hook `notify` receives. Never a code. `remaining`: unused codes after the call. */
export interface RecoveryCodeNotice {
  accountId: string;
  kind: "generated" | "redeemed";
  remaining: number;
}

export type RecoveryCodeNotifyHook = (notice: RecoveryCodeNotice) => void | Promise<void>;

/** Options of `createIdentkit({ recoveryCodes })`. See the README section "Recovery codes". */
export const recoveryCodeOptionsSchema = z
  .object({
    /**
     * Required. Called after every `generate` and every redemption, after the audit event: tell
     * the account owner, for example by mail. If it throws, the call throws
     * `RecoveryCodeNotifyError` and returns no codes and no enrollment token.
     */
    notify: z.custom<RecoveryCodeNotifyHook>((value) => typeof value === "function", {
      message: "notify must be a function",
    }),
  })
  .strict();

export type RecoveryCodeOptions = z.input<typeof recoveryCodeOptionsSchema>;

/** Checks the `recoveryCodes` option. Throws `InvalidArgumentError` for invalid options. */
export function parseRecoveryCodeOptions(options: unknown): RecoveryCodeOptions {
  const parsed = recoveryCodeOptionsSchema.safeParse(options);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    const detail = issue
      ? `${issue.path.map(String).join(".")} ${issue.message}`.trim()
      : "invalid options";
    throw new InvalidArgumentError(`recoveryCodes: ${detail}`);
  }
  return parsed.data;
}

/** The grant of a redemption: a pending sign-in after a first factor, or a full session. */
export type RecoveryGrant = { pendingToken: string } | { sessionToken: string };

export type GenerateRecoveryCodesResult =
  | { status: "ok"; codes: string[]; setId: string; createdAt: Date }
  | {
      status: "denied";
      reason: "no_session" | "step_up_required" | "no_second_factor" | "not_allowed" | "superseded";
    };

export type RedeemRecoveryCodeResult =
  | { status: "enrollment_granted"; enrollmentToken: string; expiresAt: Date; remaining: number }
  | { status: "failed"; reason: "invalid" | "locked" };

export interface RecoveryCodeStatus {
  remaining: number;
  total: number;
  createdAt: Date;
}

export interface RecoveryCodes {
  /**
   * Generates a new set of codes for the session's account and returns them, the only time they
   * are visible. Deletes the earlier set. Needs a full session, a second factor and a fresh
   * step-up with the strongest factor of the account (passkey, else TOTP). Calls `notify`.
   * Denies with `superseded` if a concurrent `generate` replaced this set, or a `revoke` or a
   * last-factor removal deleted it, also while `notify` runs: the codes of this call are then
   * dead and none is shown.
   */
  generate(sessionToken: string): Promise<GenerateRecoveryCodesResult>;
  /** The state of the session's code set, or null without a session or without codes. */
  remaining(sessionToken: string): Promise<RecoveryCodeStatus | null>;
  /**
   * Spends one code and returns a single-use enrollment token, which only
   * `passkeys.startRegistration` and `finishRegistration` accept. The grant proves the first
   * factor. Gives no session, no step-up and no approval. Revokes a pending session, ends every
   * earlier enrollment token of the account, and calls `notify`.
   */
  redeem(grant: RecoveryGrant, input: { code: string }): Promise<RedeemRecoveryCodeResult>;
  /** Administrative: takes a bare id. The state of the account's code set, or null. */
  status(accountId: string): Promise<RecoveryCodeStatus | null>;
  /**
   * Administrative: deletes the account's codes and ends its enrollment tokens, so a token that a
   * redemption produced dies with the codes. Returns how many codes it deleted.
   */
  revoke(accountId: string): Promise<number>;
}

/**
 * What the passkey and TOTP calls tell the recovery codes about the account's second factors.
 * `removed` runs after a removal. When no second factor is left, it deletes the account's codes
 * and ends its enrollment tokens, so a token or printed codes never outlive the last factor.
 * `activating` runs right before a factor becomes active. If the account has no other active
 * second factor, it deletes codes that an earlier failed cleanup left behind, so they never
 * come back with a later factor.
 */
export interface SecondFactorHooks {
  removed(accountId: string): Promise<void>;
  /**
   * `removed` for a step in `runAll`: the error of a failed store step carries the cleanup flag
   * (`CleanupStepError`), so that a sink error cannot hide it. Pass the error on to
   * `finishThenRunHook` or to `unwrapCleanup`.
   */
  removedStep(accountId: string): Promise<void>;
  activating(accountId: string): Promise<void>;
}

type RecoverySettings = NonNullable<IdentkitConfig["recoveryCodes"]>;
type RecoveryCodeStore = NonNullable<IdentkitStore["recoveryCodes"]>;

const GROUP_LENGTH = 4;

/** The code in groups of four, for reading aloud and typing; `redeem` accepts both forms. */
const grouped = (code: string) =>
  code.match(new RegExp(`.{1,${GROUP_LENGTH}}`, "g"))?.join("-") ?? code;

const toStatus = (summary: RecoveryCodeSetSummary | null): RecoveryCodeStatus | null =>
  summary && { remaining: summary.unused, total: summary.total, createdAt: summary.createdAt };

type RecoveryMode = NonNullable<SignInPolicy["recoveryCodes"]>;

function grantOf(grant: unknown): { token: string; state: SessionRecord["state"] } {
  if (typeof grant === "object" && grant !== null) {
    if ("pendingToken" in grant && typeof grant.pendingToken === "string") {
      return { token: grant.pendingToken, state: "pending_second_factor" };
    }
    if ("sessionToken" in grant && typeof grant.sessionToken === "string") {
      return { token: grant.sessionToken, state: "complete" };
    }
  }
  throw new InvalidArgumentError(
    "recoveryCodes.redeem: grant must be { pendingToken } or { sessionToken }",
  );
}

export function createRecoveryCodes(
  ctx: Context,
  sessions: Sessions,
  internals: SessionInternals,
  options: RecoveryCodeOptions,
): { recoveryCodes: RecoveryCodes; factorHooks: SecondFactorHooks } {
  const { store, hasher, clock } = ctx;
  if (!ctx.config.recoveryCodes) throw new NotConfiguredError("config.recoveryCodes");
  if (!store.recoveryCodes) throw new NotConfiguredError("store.recoveryCodes");
  const settings: RecoverySettings = ctx.config.recoveryCodes;
  const codes: RecoveryCodeStore = store.recoveryCodes;
  const notify = options.notify;
  const format: CodeFormat = { alphabet: "base32", length: settings.length };
  const normalize = codeNormalizer(format);

  /** Bound to the account, so a code of one account never matches another. */
  const digestOf = (accountId: string, code: string) =>
    hasher.digest("recovery-code", `${accountId}\u0000${code}`);

  /** The policy value. Under `off`, `generate` and `redeem` throw before any other step. */
  async function allowedMode(): Promise<Exclude<RecoveryMode, "off">> {
    const mode = (await ctx.getPolicy()).recoveryCodes ?? "all";
    if (mode === "off") throw new MethodNotAllowedError("recovery_code");
    return mode;
  }

  /** Under `non_privileged`, only accounts that `isPrivilegedAccount` calls not privileged. */
  async function allowedFor(mode: Exclude<RecoveryMode, "off">, accountId: string) {
    if (mode === "all") return true;
    const account = await store.accounts.findById(accountId);
    return account !== null && !(await ctx.isPrivilegedAccount(toAccountView(account)));
  }

  /** The generate grant: a live full session and the factor-change step-up of a second factor. */
  async function generateGrant(
    sessionId: string,
  ): Promise<"ok" | "no_session" | "no_second_factor" | "step_up_required"> {
    const live = await internals.loadById(sessionId, "complete");
    if (!live) return "no_session";
    const enrolled = await enrolledSecondFactors(ctx, live.accountId);
    if (enrolled.length === 0) return "no_second_factor";
    const fresh = await hasFreshStepUp(ctx, live, factorChangeStepUp(enrolled));
    return fresh ? "ok" : "step_up_required";
  }

  /**
   * Ends the account's enrollment tokens, deletes its codes, ends the tokens again, and records
   * both. The tokens go first: a registration that runs with one of them fails its check after
   * the insert. The second pass ends a token that a redemption issued between the first pass
   * and the delete: that redemption still saw its set. An error from the sink does not skip the
   * other event. Returns how many codes it deleted.
   */
  async function lockDown(
    accountId: string,
    reasons: { codes: string; tokens: string },
  ): Promise<number> {
    const tokensEvent = { type: "enrollment.revoked", accountId, reason: reasons.tokens } as const;
    let tokens = await cleanupStep(() =>
      store.enrollment.revokeAllForAccount(accountId, clock.now()),
    );
    let deleted: number;
    try {
      deleted = await codes.deleteAllForAccount(accountId);
    } catch (error) {
      if (tokens > 0) await ctx.emit(tokensEvent).catch(() => undefined);
      throw new CleanupStepError(error);
    }
    // The codes are gone and a retry cannot record that, so each of the steps below runs also
    // after an earlier one failed.
    await runAll(
      async () => {
        if (deleted > 0) {
          await ctx.emit({
            type: "recovery_codes.revoked",
            accountId,
            reason: reasons.codes,
            count: deleted,
          });
        }
      },
      async () => {
        try {
          tokens += await store.enrollment.revokeAllForAccount(accountId, clock.now());
        } catch (error) {
          if (tokens > 0) await ctx.emit(tokensEvent).catch(() => undefined);
          throw new CleanupStepError(error);
        }
        if (tokens > 0) await ctx.emit(tokensEvent);
      },
    );
    return deleted;
  }

  async function failRedeem(
    result: "invalid" | "locked",
    reason: string,
    record?: SessionRecord,
  ): Promise<RedeemRecoveryCodeResult> {
    await ctx.emit({
      type: "recovery_code.redeem_failed",
      reason,
      ...(record ? { accountId: record.accountId, sessionId: record.id } : {}),
    });
    return { status: "failed", reason: result };
  }

  /** Checks a code under the account's lockout and spends it. */
  async function spend(
    record: SessionRecord,
    input: unknown,
  ): Promise<{ id: string; setId: string } | RedeemRecoveryCodeResult> {
    const { accountId } = record;
    const key = recoveryCodeThrottleKey(accountId);
    const now = clock.now();
    if (await store.throttle.peek(key, now)) return failRedeem("locked", "locked", record);
    const code = normalize(input);
    // A malformed input spends no attempt, as for TOTP.
    if (code === null) return failRedeem("invalid", "malformed", record);
    // Counted before the comparison, so concurrent guesses cannot exceed the limit.
    const throttle = await store.throttle.reserve(key, now, settings.lockout);
    if (!throttle.allowed) {
      if (throttle.lockedNow) await ctx.emit({ type: "recovery_code.locked", accountId });
      return failRedeem("locked", "locked", record);
    }
    // One conditional write in the store: of concurrent redemptions of one code, one wins.
    const consumed = await codes.consume(accountId, await digestOf(accountId, code), now);
    if (!consumed) {
      const left = (await codes.summary(accountId))?.unused ?? 0;
      return failRedeem("invalid", left > 0 ? "wrong_code" : "no_codes", record);
    }
    await store.throttle.reset(key);
    return consumed;
  }

  /** The redemption still holds after its writes: grant session, active account, a factor. */
  async function redemptionHolds(record: SessionRecord, setId: string): Promise<boolean> {
    if (!(await internals.loadById(record.id, record.state))) return false;
    // A revocation or a regeneration that ran meanwhile removed the spent code's set.
    if ((await codes.summary(record.accountId))?.setId !== setId) return false;
    return (await enrolledSecondFactors(ctx, record.accountId)).length > 0;
  }

  const recoveryCodes: RecoveryCodes = {
    async generate(sessionToken) {
      const mode = await allowedMode();
      const loaded = await internals.load(sessionToken, "complete");
      if (!loaded) return { status: "denied", reason: "no_session" };
      const { record } = loaded;
      const { accountId } = record;
      if (!(await allowedFor(mode, accountId))) return { status: "denied", reason: "not_allowed" };
      const grant = await generateGrant(record.id);
      if (grant !== "ok") return { status: "denied", reason: grant };

      const setId = randomId();
      const createdAt = clock.now();
      const plain = Array.from({ length: settings.count }, () => randomCode(format));
      const rows = await Promise.all(
        plain.map(async (code) => ({
          id: randomId(),
          accountId,
          setId,
          codeDigest: await digestOf(accountId, code),
          createdAt,
          usedAt: null,
        })),
      );
      const replaced = await codes.replaceSet(accountId, rows);
      // Again after the write: a factor removal or a revocation that ran meanwhile may have
      // missed this set. Without the grant, the set goes and no code is shown.
      const after = await generateGrant(record.id);
      if (after !== "ok") {
        await codes.deleteSet(accountId, setId);
        return { status: "denied", reason: after };
      }
      // A concurrent `generate` may have replaced this set already. Its codes are dead, and
      // the other call owns the stored set, so this call deletes nothing and shows nothing.
      if ((await codes.summary(accountId))?.setId !== setId) {
        return { status: "denied", reason: "superseded" };
      }
      if (replaced > 0) {
        await ctx.emit({
          type: "recovery_codes.revoked",
          accountId,
          sessionId: record.id,
          reason: "regenerated",
          count: replaced,
        });
      }
      await ctx.emit({
        type: "recovery_codes.generated",
        accountId,
        sessionId: record.id,
        setId,
        count: settings.count,
      });
      try {
        await notify({ accountId, kind: "generated", remaining: settings.count });
      } catch (cause) {
        // Codes the owner was not told about are never shown, and none stay usable. Only this
        // call's set goes: a concurrent `generate` owns its own.
        const deleted = await codes.deleteSet(accountId, setId).catch(() => 0);
        if (deleted > 0) {
          await ctx
            .emit({
              type: "recovery_codes.revoked",
              accountId,
              reason: "notify_failed",
              count: deleted,
            })
            .catch(() => undefined);
        }
        throw new RecoveryCodeNotifyError(accountId, "generated", { cause });
      }
      // The notice took time: a generate or a revoke that ran meanwhile removed this set.
      if ((await codes.summary(accountId))?.setId !== setId) {
        return { status: "denied", reason: "superseded" };
      }
      return { status: "ok", codes: plain.map(grouped), setId, createdAt };
    },

    async remaining(sessionToken) {
      const loaded = await internals.load(sessionToken, "complete");
      if (!loaded) return null;
      return toStatus(await codes.summary(loaded.record.accountId));
    },

    async redeem(grant, input) {
      const { token, state } = grantOf(grant);
      const mode = await allowedMode();
      const loaded = await internals.load(token, state);
      if (!loaded) return failRedeem("invalid", "no_session");
      const { record } = loaded;
      const { accountId } = record;
      if (!(await allowedFor(mode, accountId))) {
        return failRedeem("invalid", "not_allowed", record);
      }
      if ((await enrolledSecondFactors(ctx, accountId)).length === 0) {
        return failRedeem("invalid", "no_second_factor", record);
      }
      const spent = await spend(record, input.code);
      if ("status" in spent) return spent;

      const enrollmentToken = randomToken();
      const now = clock.now();
      const expiresAt = addSeconds(now, settings.enrollmentTtlSeconds);
      // Ends every earlier enrollment token of the account.
      await store.enrollment.issue({
        tokenDigest: await hasher.digest("enrollment-token", enrollmentToken),
        accountId,
        createdAt: now,
        expiresAt,
        consumedAt: null,
        revokedAt: null,
      });
      // Again after the writes: a factor removal, a revocation or a disable that ran meanwhile
      // ends the redemption. The code stays spent; the token was never shown.
      if (!(await redemptionHolds(record, spent.setId))) {
        await store.enrollment.revokeAllForAccount(accountId, clock.now());
        return failRedeem("invalid", "factor_removed", record);
      }
      if (record.state === "pending_second_factor") {
        await sessions.revokeById(record.id, "recovery_code");
      }
      const remaining = (await codes.summary(accountId))?.unused ?? 0;
      await ctx.emit({
        type: "recovery_code.redeemed",
        accountId,
        sessionId: record.id,
        setId: spent.setId,
        recoveryCodeId: spent.id,
        remaining,
      });
      await ctx.emit({ type: "enrollment.issued", accountId, reason: "recovery_code" });
      try {
        await notify({ accountId, kind: "redeemed", remaining });
      } catch (cause) {
        // A redemption the owner was not told about yields no token.
        const revoked = await store.enrollment
          .revokeAllForAccount(accountId, clock.now())
          .catch(() => 0);
        if (revoked > 0) {
          await ctx
            .emit({ type: "enrollment.revoked", accountId, reason: "notify_failed" })
            .catch(() => undefined);
        }
        throw new RecoveryCodeNotifyError(accountId, "redeemed", { cause });
      }
      return { status: "enrollment_granted", enrollmentToken, expiresAt, remaining };
    },

    async status(accountId) {
      return toStatus(await codes.summary(accountId));
    },

    async revoke(accountId) {
      try {
        return await lockDown(accountId, {
          codes: "administrative",
          tokens: "recovery_codes_revoked",
        });
      } catch (error) {
        throw unwrapCleanup(error);
      }
    },
  };

  const factorHooks: SecondFactorHooks = {
    async removedStep(accountId) {
      const enrolled = await cleanupStep(() => enrolledSecondFactors(ctx, accountId));
      if (enrolled.length > 0) return;
      await lockDown(accountId, { codes: "last_factor_removed", tokens: "last_factor_removed" });
    },
    async removed(accountId) {
      try {
        await factorHooks.removedStep(accountId);
      } catch (error) {
        throw unwrapCleanup(error);
      }
    },
    async activating(accountId) {
      if ((await enrolledSecondFactors(ctx, accountId)).length > 0) return;
      // Codes can only be left over here if an earlier cleanup failed.
      const deleted = await codes.deleteAllForAccount(accountId);
      if (deleted > 0) {
        await ctx.emit({
          type: "recovery_codes.revoked",
          accountId,
          reason: "stale_before_first_factor",
          count: deleted,
        });
      }
    },
  };

  return { recoveryCodes, factorHooks };
}

const notConfigured = () => Promise.reject(new NotConfiguredError("recoveryCodes"));

export function unconfiguredRecoveryCodes(): RecoveryCodes {
  return {
    generate: notConfigured,
    remaining: notConfigured,
    redeem: notConfigured,
    status: notConfigured,
    revoke: notConfigured,
  };
}

/** Without the option, a factor change leaves the table alone: it may not exist. */
export const noRecoveryCodeCleanup: SecondFactorHooks = {
  removed: () => Promise.resolve(),
  removedStep: () => Promise.resolve(),
  activating: () => Promise.resolve(),
};
