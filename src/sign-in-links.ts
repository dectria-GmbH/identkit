import { z } from "zod";
import type { Context } from "./context.js";
import { digestsEqual, randomToken } from "./crypto.js";
import { signInLinkDigest } from "./email-otp.js";
import { InvalidArgumentError } from "./errors.js";
import { parseIdToken } from "./id-tokens.js";
import type { OtpFlowRecord } from "./storage/types.js";

/** Options of `createIdentkit({ signInLinks })`. See the README section "Sign-in links". */
export const signInLinkOptionsSchema = z
  .object({
    /** Lifetime of a link in seconds: 60 to 600 (at most 10 minutes, as a code). Default 600. */
    ttlSeconds: z.number().int().min(60).max(600).default(600),
  })
  .strict();

export type SignInLinkOptions = z.input<typeof signInLinkOptionsSchema>;
export type SignInLinkSettings = z.output<typeof signInLinkOptionsSchema>;

/** Checks the `signInLinks` option. Throws `InvalidArgumentError` for invalid options. */
export function parseSignInLinkOptions(options: unknown): SignInLinkSettings {
  const parsed = signInLinkOptionsSchema.safeParse(options);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    const detail = issue ? `${issue.path.join(".")} ${issue.message}`.trim() : "invalid options";
    throw new InvalidArgumentError(`signInLinks: ${detail}`);
  }
  return parsed.data;
}

export type RequestSignInLinkResult =
  | { status: "sent"; expiresAt: Date; resendAfter: Date }
  | { status: "cooldown"; retryAfterSeconds: number }
  | { status: "rate_limited"; retryAfterSeconds: number };

export type InspectSignInLinkResult =
  { status: "valid"; email: string; expiresAt: Date } | { status: "invalid" };

export type LinkCheck =
  { status: "verified"; flow: OtpFlowRecord } | { status: "failed"; reason: "invalid" | "expired" };

type FoundLink =
  | {
      status: "invalid";
      reason: "malformed_token" | "unknown_flow" | "flow_mismatch" | "wrong_token";
      flow: OtpFlowRecord | null;
    }
  | { status: "match"; flow: OtpFlowRecord };

/**
 * Finds the link of a token and compares its secret in constant time, before anything looks at
 * the flow's state. Hashes once on every path, also for a malformed token. Writes nothing.
 */
async function findLink(ctx: Context, token: unknown): Promise<FoundLink> {
  const parsed = parseIdToken(token);
  const flow = parsed ? await ctx.store.otp.findById(parsed.id) : null;
  const link = flow?.purpose === "sign_in_link" ? flow : null;
  const digest = await signInLinkDigest(ctx, {
    id: parsed?.id ?? "",
    addressDigest: link?.addressDigest ?? "",
    secret: parsed?.secret ?? randomToken(),
  });
  if (!parsed) return { status: "invalid", reason: "malformed_token", flow: null };
  if (!flow) return { status: "invalid", reason: "unknown_flow", flow: null };
  if (!link) return { status: "invalid", reason: "flow_mismatch", flow };
  if (!digestsEqual(digest, link.codeDigest)) {
    return { status: "invalid", reason: "wrong_token", flow: link };
  }
  return { status: "match", flow: link };
}

const isOpen = (flow: OtpFlowRecord, now: Date) =>
  flow.consumedAt === null &&
  flow.supersededAt === null &&
  flow.attempts < flow.maxAttempts &&
  now.getTime() < flow.expiresAt.getTime();

/** Read only: whether the link can be redeemed, and its address. */
export async function inspectLink(ctx: Context, token: unknown): Promise<InspectSignInLinkResult> {
  const found = await findLink(ctx, token);
  if (found.status !== "match" || !isOpen(found.flow, ctx.clock.now())) {
    return { status: "invalid" };
  }
  return { status: "valid", email: found.flow.email, expiresAt: found.flow.expiresAt };
}

/**
 * Redeems a link: secret, lifetime, then the single attempt and the consume. A wrong secret
 * writes nothing, so a known link id (the `flowId` of its events) cannot end the link.
 */
export async function checkLink(ctx: Context, token: unknown): Promise<LinkCheck> {
  async function fail(
    reason: "invalid" | "expired",
    detail: string,
    flow: OtpFlowRecord | null,
  ): Promise<LinkCheck> {
    await ctx.emit({
      type: "otp.verify_failed",
      ...(flow
        ? { flowId: flow.id, addressDigest: flow.addressDigest, purpose: flow.purpose }
        : {}),
      reason: detail,
    });
    return { status: "failed", reason };
  }

  const found = await findLink(ctx, token);
  if (found.status === "invalid") return fail("invalid", found.reason, found.flow);
  const { flow } = found;
  const now = ctx.clock.now();
  if (now.getTime() >= flow.expiresAt.getTime()) return fail("expired", "expired", flow);
  const attempt = await ctx.store.otp.reserveAttempt(flow.id, now);
  if (attempt.status !== "reserved") return fail("invalid", "not_open", flow);
  if (!(await ctx.store.otp.consume(flow.id, now))) return fail("invalid", "not_open", flow);
  await ctx.emit({
    type: "otp.verified",
    flowId: flow.id,
    addressDigest: flow.addressDigest,
    purpose: flow.purpose,
  });
  return { status: "verified", flow };
}
