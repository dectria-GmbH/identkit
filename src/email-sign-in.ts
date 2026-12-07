import type { AccountView } from "./account-view.js";
import type { SecondFactorMethod, SignInPolicy } from "./config.js";
import type { Context } from "./context.js";
import { normalizeEmail } from "./email.js";
import { InvalidArgumentError, NotConfiguredError } from "./errors.js";
import { completeFirstFactor } from "./first-factor.js";
import {
  assertMethodAllowed,
  flowFields,
  type CodeFailure,
  type MailLimited,
  type OtpEngine,
  type RequestCodeResult,
} from "./email-otp.js";
import type { InvitationStore } from "./invitation-records.js";
import { addSeconds } from "./clock.js";
import { SIGN_IN_LOCKOUT_PREFIX } from "./otp-keys.js";
import { isRecord } from "./records.js";
import { boundedLimit } from "./token-parts.js";
import { requireClientKey, type ClientSendLimit } from "./send-limits.js";
import { accountForSignIn, knownRecipients } from "./sign-in-account.js";
import type { IssuedSession, SessionInternals } from "./sessions.js";
import {
  checkLink,
  inspectLink,
  type InspectSignInLinkResult,
  type RequestSignInLinkResult,
  type SignInLinkSettings,
} from "./sign-in-links.js";
import type { OtpFlowRecord } from "./storage/types.js";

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
 * address. Answer it with HTTP 429. `mail_limited`: a mail cap of the address refused it; it
 * has no end time.
 */
export type RequestSignInCodeResult =
  | RequestCodeResult
  | MailLimited
  | { status: "rate_limited"; retryAfterSeconds: number };

export interface EmailSignIn {
  /**
   * Sends a sign-in code to the address. With the policy `signInMailRecipients: "known"`, only
   * to an active account, or to an address without an account that has an open invitation. The
   * result is the same for every address. `clientKey` (required, 1 to 256 characters, else
   * `InvalidArgumentError`) identifies the caller, for example the client IP: the send limit,
   * the cooldown, the code lockout and the supersede of an earlier code apply per client.
   * Throws `MethodNotAllowedError` if the policy does not allow e-mail codes. `context` goes to
   * `mail.sendCode` unchanged (see `MailSender`).
   */
  requestCode(input: {
    email: string;
    clientKey: string;
    context?: unknown;
  }): Promise<RequestSignInCodeResult>;
  /** Verifies the code of a flow. A code works once, only for the flow that requested it. */
  verifyCode(input: { flowId: string; code: string }): Promise<EmailSignInResult>;
  /**
   * Sends a single-use sign-in link: the same recipient rule, cooldown and client limit as a
   * code (one sign-in mail per address, client and cooldown, code or link). Returns no token
   * and no flow id. Throws `NotConfiguredError` without the option `signInLinks`. `context` goes
   * to `mail.sendSignInLink` unchanged.
   */
  requestLink(input: {
    email: string;
    clientKey: string;
    context?: unknown;
  }): Promise<RequestSignInLinkResult>;
  /**
   * Read only: whether the link can be redeemed, and its address, for a page that asks "Sign
   * in as ...?". Never consumes and never writes. Without `email_otp` in the policy it throws
   * `MethodNotAllowedError`, as `redeemLink` does.
   */
  inspectLink(token: string): Promise<InspectSignInLinkResult>;
  /**
   * Redeems a link. The device that calls this gets the session: call it only from a POST that
   * the person starts. A link works once.
   */
  redeemLink(input: { token: string }): Promise<EmailSignInResult>;
  /**
   * Deletes what e-mail codes and links leave behind: flows that expired more than a day ago
   * (sign-in and step-up), send gates last used more than a day ago, and sign-in failure
   * counters whose window started and whose lock ended more than a day plus
   * `emailOtp.lockout.windowSeconds` ago. A running window or lock is never deleted. At most
   * `limit` rows per table (default 1000, at most 10000). Returns how many of each. Call it on
   * a schedule.
   */
  purge(options?: { limit?: number }): Promise<EmailSignInPurgeResult>;
}

/** What `emailSignIn.purge` deleted. */
export interface EmailSignInPurgeResult {
  flows: number;
  sendGates: number;
  throttles: number;
}

const DAY_SECONDS = 86_400;
const DEFAULT_PURGE_LIMIT = 1000;
const MAX_PURGE_LIMIT = 10_000;

/** What e-mail sign-in uses besides the engine. Null members are not configured. */
export interface EmailSignInParts {
  clientLimit: ClientSendLimit;
  /** The invitation store if invitations are configured. */
  invitations: InvitationStore | null;
  signInLinks: SignInLinkSettings | null;
}

export function createEmailSignIn(
  ctx: Context,
  otp: OtpEngine,
  internals: SessionInternals,
  parts: EmailSignInParts,
): EmailSignIn {
  const { clock, hasher } = ctx;
  const { clientLimit, invitations, signInLinks } = parts;
  const toKnownRecipients = knownRecipients(ctx, invitations);

  /**
   * The per-client send limit, before any account read and any write: the refusal cannot depend
   * on the account, and a refused request leaves no flow, no send gate and no mail.
   */
  async function reserveClient(
    email: string,
    clientKey: string,
    purpose: "sign_in" | "sign_in_link",
  ): Promise<{ status: "rate_limited"; retryAfterSeconds: number } | null> {
    const limited = await clientLimit.reserve(clientKey);
    if (limited.status === "reserved") return null;
    await ctx.emit({
      type: "otp.send_refused",
      addressDigest: await hasher.digest("address", email),
      purpose,
      clientDigest: await hasher.digest("otp-client-key", clientKey),
      reason: "client_limit",
    });
    return { status: "rate_limited", retryAfterSeconds: limited.retryAfterSeconds };
  }

  /** The first factor of a verified code or redeemed link. */
  async function signInWith(flow: OtpFlowRecord, policy: SignInPolicy): Promise<EmailSignInResult> {
    const found = await accountForSignIn(
      ctx,
      flow.email,
      policy.createAccountOnFirstSignIn,
      invitations,
    );
    if (!found || found.account.status !== "active") {
      // Only the holder of a valid code or link reaches this point; the answer stays generic.
      await ctx.emit({
        type: "otp.verify_failed",
        ...flowFields(flow),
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
  }

  function requireLinks(): SignInLinkSettings {
    if (!signInLinks) throw new NotConfiguredError("signInLinks");
    return signInLinks;
  }

  return {
    async requestCode(input) {
      const policy = await ctx.getPolicy();
      assertMethodAllowed(policy.signInMethods, "email_otp");
      const email = normalizeEmail(input.email);
      const clientKey = requireClientKey(input.clientKey);
      const limited = await reserveClient(email, clientKey, "sign_in");
      if (limited) return limited;
      return otp.issueSignInCode({
        email,
        clientDigest: await hasher.digest("otp-client-key", clientKey),
        ...(policy.signInMailRecipients === "known" ? { deliver: toKnownRecipients } : {}),
        context: input.context,
      });
    },

    async verifyCode(input) {
      const policy = await ctx.getPolicy();
      assertMethodAllowed(policy.signInMethods, "email_otp");
      const checked = await otp.check({ ...input, purpose: "sign_in", sessionId: null });
      if (checked.status !== "verified") return checked;
      return signInWith(checked.flow, policy);
    },

    async requestLink(input) {
      const { ttlSeconds } = requireLinks();
      const policy = await ctx.getPolicy();
      assertMethodAllowed(policy.signInMethods, "email_otp");
      const email = normalizeEmail(input.email);
      const clientKey = requireClientKey(input.clientKey);
      const limited = await reserveClient(email, clientKey, "sign_in_link");
      if (limited) return limited;
      return otp.issueLink({
        email,
        clientDigest: await hasher.digest("otp-client-key", clientKey),
        ttlSeconds,
        ...(policy.signInMailRecipients === "known" ? { deliver: toKnownRecipients } : {}),
        context: input.context,
      });
    },

    async inspectLink(token) {
      requireLinks();
      const policy = await ctx.getPolicy();
      assertMethodAllowed(policy.signInMethods, "email_otp");
      return inspectLink(ctx, token);
    },

    async redeemLink(input) {
      requireLinks();
      const policy = await ctx.getPolicy();
      assertMethodAllowed(policy.signInMethods, "email_otp");
      const { token } = isRecord(input) ? input : { token: undefined };
      const checked = await checkLink(ctx, token);
      if (checked.status !== "verified") return checked;
      return signInWith(checked.flow, policy);
    },

    async purge(options) {
      if (options !== undefined && !isRecord(options)) {
        throw new InvalidArgumentError("purge options must be an object");
      }
      const limit = boundedLimit(options?.limit, DEFAULT_PURGE_LIMIT, MAX_PURGE_LIMIT);
      // Codes and cooldowns last at most a day; a lock is checked on its own.
      const before = addSeconds(clock.now(), -DAY_SECONDS);
      const { flows, sendGates } = await ctx.store.otp.purge({ before, limit });
      // A counter goes only when its last failure window ended more than a day ago, so no
      // address budget window (at most a day) holds checks from before and after the purge.
      const throttles = await ctx.store.throttle.purge({
        prefix: SIGN_IN_LOCKOUT_PREFIX,
        before: addSeconds(before, -ctx.config.emailOtp.lockout.windowSeconds),
        limit,
      });
      return { flows, sendGates, throttles };
    },
  };
}
