import { newAccountRecord, type AccountView } from "./accounts.js";
import type { SecondFactorMethod } from "./config.js";
import type { Context } from "./context.js";
import { normalizeEmail } from "./email.js";
import { completeFirstFactor } from "./first-factor.js";
import {
  assertMethodAllowed,
  type CodeFailure,
  type Delivery,
  type OtpEngine,
  type RequestCodeResult,
} from "./email-otp.js";
import type { ClientSendLimit } from "./send-limits.js";
import type { IssuedSession, SessionInternals } from "./sessions.js";
import type { AccountRecord } from "./storage/types.js";

export type EmailSignInResult =
  | ({ status: "signed_in"; account: AccountView; accountCreated: boolean } & IssuedSession)
  | {
      status: "second_factor_required";
      pendingToken: string;
      expiresAt: Date;
      /** Methods that can complete this sign-in: enrolled and allowed by the policy. */
      methods: SecondFactorMethod[];
    }
  /**
   * A second factor is due but none can be used: the account is privileged and has none
   * (`enrolment_required`), or it has one that the policy does not allow (`method_not_allowed`).
   * Only the holder of a valid code sees this answer.
   */
  | { status: "second_factor_unavailable"; reason: "enrolment_required" | "method_not_allowed" }
  | CodeFailure;

/**
 * `rate_limited`: the send limit of the `clientKey` refused the request. The same for every
 * address. Answer it with HTTP 429.
 */
export type RequestSignInCodeResult =
  RequestCodeResult | { status: "rate_limited"; retryAfterSeconds: number };

export interface EmailSignIn {
  /**
   * Sends a sign-in code to the address. With the policy `signInMailRecipients: "known"`, only
   * to an active account. The result is the same for every address. `clientKey` identifies the
   * caller for the per-client send limit (for example the client IP); 1 to 256 characters, else
   * `InvalidArgumentError`. Throws `MethodNotAllowedError` if the policy does not allow e-mail
   * codes.
   */
  requestCode(input: { email: string; clientKey?: string }): Promise<RequestSignInCodeResult>;
  /** Verifies the code of a flow. A code works once, only for the flow that requested it. */
  verifyCode(input: { flowId: string; code: string }): Promise<EmailSignInResult>;
}

export function createEmailSignIn(
  ctx: Context,
  otp: OtpEngine,
  internals: SessionInternals,
  clientLimit: ClientSendLimit,
): EmailSignIn {
  const { store, clock, hasher } = ctx;

  /** The recipient policy `known`: one account read for every address, then the decision. */
  const toActiveAccounts: Delivery = async ({ email }) => {
    const account = await store.accounts.findByEmail(email);
    return account !== null && account.status === "active" ? "send" : "not_eligible";
  };

  async function accountFor(
    email: string,
    allowCreate: boolean,
  ): Promise<{ account: AccountRecord; created: boolean } | null> {
    const existing = await store.accounts.findByEmail(email);
    if (existing) return { account: existing, created: false };
    if (!allowCreate) return null;
    const record = newAccountRecord(email, clock.now());
    if ((await store.accounts.insert(record)) === "inserted") {
      await ctx.emit({ type: "account.created", accountId: record.id, reason: "first_sign_in" });
      return { account: record, created: true };
    }
    // Another request created the account for this address in the meantime.
    const raced = await store.accounts.findByEmail(email);
    return raced ? { account: raced, created: false } : null;
  }

  return {
    async requestCode(input) {
      const policy = await ctx.getPolicy();
      assertMethodAllowed(policy.signInMethods, "email_otp");
      const email = normalizeEmail(input.email);
      // Before any account read and any write: the refusal cannot depend on the account, and a
      // refused request leaves no flow, no send gate and no mail.
      const limited = await clientLimit.reserve(input.clientKey);
      if (limited.status === "refused") {
        await ctx.emit({
          type: "otp.send_refused",
          addressDigest: await hasher.digest("address", email),
          purpose: "sign_in",
          reason: "client_limit",
        });
        return { status: "rate_limited", retryAfterSeconds: limited.retryAfterSeconds };
      }
      return otp.issue({
        kind: "code",
        gate: "sign_in",
        email,
        ...(policy.signInMailRecipients === "known" ? { deliver: toActiveAccounts } : {}),
      });
    },

    async verifyCode(input) {
      const policy = await ctx.getPolicy();
      assertMethodAllowed(policy.signInMethods, "email_otp");
      const checked = await otp.check({ ...input, purpose: "sign_in", sessionId: null });
      if (checked.status !== "verified") return checked;

      const found = await accountFor(checked.flow.email, policy.createAccountOnFirstSignIn);
      if (!found || found.account.status !== "active") {
        // Only the holder of a valid code reaches this point; the answer stays generic.
        await ctx.emit({
          type: "otp.verify_failed",
          flowId: checked.flow.id,
          addressDigest: checked.flow.addressDigest,
          purpose: "sign_in",
          reason: found ? "account_disabled" : "no_account",
        });
        return { status: "failed", reason: "invalid" };
      }
      const { account, created } = found;
      const result = await completeFirstFactor(ctx, internals, {
        account,
        policy,
        method: "email_otp",
        stepUp: { method: "email_otp", at: clock.now() },
      });
      return result.status === "signed_in" ? { ...result, accountCreated: created } : result;
    },
  };
}
