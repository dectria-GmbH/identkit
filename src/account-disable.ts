import { emitAgentsRevoked, revokeAllAgents } from "./agents.js";
import { emitApiTokensRevoked, revokeAllApiTokens } from "./api-tokens.js";
import type { Context } from "./context.js";
import { emitOAuthGrantsEnded, endAllOAuthGrants } from "./oauth/grant-end.js";
import type { OAuthGrantRecord } from "./storage/types.js";

const REASON = "account_disabled";

/**
 * What the disables of one account ended. A caller keeps one across its retries: a retry finds
 * the ended access gone, and the events of every attempt must still be recorded.
 */
export interface EndedAccess {
  tokenIds: string[];
  grants: OAuthGrantRecord[];
  agentIds: string[];
  /** How many passkey enrollment tokens the attempts revoked. */
  enrollmentTokens: number;
}

/** The store error of each step of `endAccountAccess`, or null if the step succeeded. */
export interface EndAccessFailures {
  tokens: { error: unknown } | null;
  grants: { error: unknown } | null;
  agents: { error: unknown } | null;
  enrollment: { error: unknown } | null;
}

export function noEndedAccess(): EndedAccess {
  return { tokenIds: [], grants: [], agentIds: [], enrollmentTokens: 0 };
}

/** The first store error in step order, or null. */
export function firstFailure(failures: EndAccessFailures): { error: unknown } | null {
  return failures.tokens ?? failures.grants ?? failures.agents ?? failures.enrollment;
}

/** Runs one step of `endAccountAccess` and returns its error instead of throwing it. */
async function step(run: () => Promise<void>): Promise<{ error: unknown } | null> {
  try {
    await run();
    return null;
  } catch (error) {
    return { error };
  }
}

/**
 * The side effects of an account disable, after its status was set: revokes the API tokens, ends
 * the OAuth grants and codes, revokes the agents and the passkey enrollment tokens, in this
 * order. Each step runs also when an earlier one throws, because each closes another way back in
 * after a re-enable. Adds what it ended to `ended` and returns the store errors.
 */
export async function endAccountAccess(
  ctx: Context,
  accountId: string,
  ended: EndedAccess,
): Promise<EndAccessFailures> {
  return {
    tokens: await step(async () => {
      ended.tokenIds.push(...(await revokeAllApiTokens(ctx, accountId, REASON)));
    }),
    grants: await step(async () => {
      ended.grants.push(...(await endAllOAuthGrants(ctx, accountId)));
    }),
    agents: await step(async () => {
      ended.agentIds.push(...(await revokeAllAgents(ctx, accountId, REASON)));
    }),
    enrollment: await step(async () => {
      ended.enrollmentTokens += await ctx.store.enrollment.revokeAllForAccount(
        accountId,
        ctx.clock.now(),
      );
    }),
  };
}

/**
 * Records what `endAccountAccess` ended: `api_token.revoked`, `oauth.grant_ended` and
 * `agent.revoked` per item, and one `enrollment.revoked` if any enrollment token went, all with
 * reason `account_disabled`. A throwing sink does not skip the other events; the first error
 * goes up after all of them.
 */
export async function emitEndedAccess(
  ctx: Context,
  accountId: string,
  ended: EndedAccess,
): Promise<void> {
  const failures: { error: unknown }[] = [];
  const record = async (emit: () => Promise<void>) => {
    try {
      await emit();
    } catch (error) {
      failures.push({ error });
    }
  };
  await record(() => emitApiTokensRevoked(ctx, accountId, ended.tokenIds, REASON));
  await record(() => emitOAuthGrantsEnded(ctx, accountId, ended.grants, REASON));
  await record(() => emitAgentsRevoked(ctx, accountId, ended.agentIds, REASON));
  if (ended.enrollmentTokens > 0) {
    await record(() => ctx.emit({ type: "enrollment.revoked", accountId, reason: REASON }));
  }
  const [first] = failures;
  if (first) throw first.error;
}
