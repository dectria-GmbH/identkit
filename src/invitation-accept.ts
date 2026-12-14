import { toAccountView, type AccountView } from "./account-view.js";
import { newAccountRecord } from "./accounts.js";
import type { SecondFactorMethod } from "./config.js";
import type { Context } from "./context.js";
import { digestsEqual } from "./crypto.js";
import { InvalidArgumentError, InvitationHookError } from "./errors.js";
import { completeFirstFactor } from "./first-factor.js";
import {
  checkInvitationToken,
  endInvitation,
  isExpired,
  isUnended,
  toInvitationView,
  type InvitationAcceptedEvent,
  type InvitationSettings,
  type InvitationStore,
  type InvitationView,
} from "./invitation-records.js";
import { isRecord } from "./records.js";
import type { IssuedSession, SessionInternals } from "./sessions.js";
import type { AccountRecord, InvitationRecord } from "./storage/types.js";

export type AcceptInvitationResult =
  /** New account, and the policy allows `email_otp`: a session without a step-up. */
  | ({
      status: "signed_in";
      account: AccountView;
      accountCreated: true;
      invitation: InvitationView;
    } & IssuedSession)
  | {
      status: "second_factor_required";
      pendingToken: string;
      expiresAt: Date;
      methods: SecondFactorMethod[];
      invitation: InvitationView;
    }
  | {
      status: "second_factor_unavailable";
      reason: "enrolment_required" | "method_not_allowed";
      invitation: InvitationView;
    }
  /** New account, but the policy does not allow `email_otp`: no session. */
  | { status: "accepted"; account: AccountView; invitation: InvitationView }
  /**
   * An account holds the address. Nothing was written. Keep the token, sign the person in as
   * usual, then call `acceptForSession` with the session and the token.
   */
  | { status: "sign_in_required" }
  | { status: "failed"; reason: "invalid" | "expired" };

export type AcceptForSessionResult =
  | { status: "accepted"; invitation: InvitationView }
  | { status: "no_session" }
  | { status: "failed"; reason: "invalid" | "expired" };

type FailureReason =
  | "malformed_token"
  | "unknown"
  | "wrong_token"
  | "not_open"
  | "expired"
  | "account_disabled"
  | "address_mismatch"
  | "race";

export interface InvitationAccept {
  accept(input: { token: string }): Promise<AcceptInvitationResult>;
  acceptForSession(input: { sessionToken: string; token: string }): Promise<AcceptForSessionResult>;
}

function requireInput(input: unknown, call: string): Record<string, unknown> {
  if (!isRecord(input)) throw new InvalidArgumentError(`${call} input must be an object`);
  return input;
}

/**
 * Accepting invitations. Both calls handle only the invitation of the presented token: an id
 * alone never accepts one, and a sign-in accepts none.
 */
export function createInvitationAccept(
  ctx: Context,
  store: InvitationStore,
  internals: SessionInternals,
  settings: InvitationSettings,
): InvitationAccept {
  const { clock } = ctx;

  async function failed(
    reason: FailureReason,
    invitationId: string | undefined,
  ): Promise<{ status: "failed"; reason: "invalid" | "expired" }> {
    await ctx.emit({
      type: "invitation.accept_failed",
      ...(invitationId === undefined ? {} : { invitationId }),
      reason,
    });
    return { status: "failed", reason: reason === "expired" ? "expired" : "invalid" };
  }

  /**
   * Records the winning accept, then runs the hook. The event comes first, so it exists also if
   * the hook throws; the hook runs only in the call whose store step won.
   */
  async function recordAccepted(
    event: InvitationAcceptedEvent,
    method: "invitation_link" | "session",
  ): Promise<void> {
    await ctx.emit({
      type: "invitation.accepted",
      invitationId: event.invitation.id,
      accountId: event.account.id,
      method,
    });
    if (!settings.onAccepted) return;
    try {
      await settings.onAccepted(event);
    } catch (cause) {
      throw new InvitationHookError(event.account.id, event.invitation.id, { cause });
    }
  }

  /**
   * The new account accepted the invitation: events and hook first, right after the committed
   * insert, so a later error (the policy source, the first factor) cannot drop them. A retry
   * finds the invitation accepted and cannot run them again.
   */
  async function finishNewAccount(
    account: AccountRecord,
    accepted: InvitationRecord,
  ): Promise<AcceptInvitationResult> {
    await ctx.emit({ type: "account.created", accountId: account.id, reason: "invitation" });
    const invitation = toInvitationView(accepted, clock.now());
    const accountView = toAccountView(account);
    // Before the first factor, so a role that the hook grants counts in `isPrivilegedAccount`.
    await recordAccepted(
      { invitation, account: accountView, accountCreated: true },
      "invitation_link",
    );
    const policy = await ctx.getPolicy();
    if (!policy.signInMethods.includes("email_otp")) {
      return { status: "accepted", account: accountView, invitation };
    }
    // No step-up: an invitation lives days, longer than a step-up may prove.
    const result = await completeFirstFactor(ctx, internals, {
      account,
      policy,
      method: "email_otp",
      stepUp: null,
    });
    if (result.status === "signed_in") return { ...result, accountCreated: true, invitation };
    return { ...result, invitation };
  }

  return {
    async accept(input) {
      const { token } = requireInput(input, "accept");
      const checked = await checkInvitationToken(ctx, store, token);
      if (checked.status === "invalid") return failed(checked.reason, checked.invitationId);
      const { invitation, digest } = checked;
      if (!isUnended(invitation)) return failed("not_open", invitation.id);
      if (isExpired(invitation, clock.now())) return failed("expired", invitation.id);

      let account = await ctx.store.accounts.findByEmail(invitation.email);
      if (!account) {
        const created = newAccountRecord(invitation.email, clock.now());
        const inserted = await store.insertInvitedAccount(created, clock.now(), {
          id: invitation.id,
          tokenDigest: digest,
        });
        if (inserted.status === "inserted") {
          if (!inserted.invitation) throw new Error("the store accepted no invitation");
          return finishNewAccount(created, inserted.invitation);
        }
        if (inserted.status !== "email_taken") return failed("not_open", invitation.id);
        // An account took the address since the read: enter the branch once more with it.
        account = await ctx.store.accounts.findByEmail(invitation.email);
        if (!account) return failed("race", invitation.id);
      }
      // An existing account: no write and no session. A mail scanner may open this page, and a
      // session from its click would make the invitation a credential that lives for days.
      if (account.status === "active") return { status: "sign_in_required" };
      await endInvitation(ctx, store, invitation.id, "account_disabled");
      return failed("account_disabled", invitation.id);
    },

    async acceptForSession(input) {
      const { sessionToken, token } = requireInput(input, "acceptForSession");
      const loaded =
        typeof sessionToken === "string" ? await internals.load(sessionToken, "complete") : null;
      if (!loaded) return { status: "no_session" };
      const accountId = loaded.record.accountId;

      const checked = await checkInvitationToken(ctx, store, token);
      if (checked.status === "invalid") return failed(checked.reason, checked.invitationId);
      const { invitation, digest } = checked;
      const now = clock.now();
      // A second submit by the same person: the same answer, no second event.
      if (invitation.acceptedAccountId === accountId) {
        return { status: "accepted", invitation: toInvitationView(invitation, now) };
      }
      if (!isUnended(invitation)) return failed("not_open", invitation.id);
      if (isExpired(invitation, now)) return failed("expired", invitation.id);

      const account = await ctx.store.accounts.findById(accountId);
      if (!account || account.status !== "active") return { status: "no_session" };
      const address = await ctx.hasher.digest("address", account.email);
      if (!digestsEqual(address, invitation.addressDigest)) {
        return failed("address_mismatch", invitation.id);
      }

      // Guarded by an active account in the store: a disable since the session load loses here.
      if (!(await store.accept(invitation.id, digest, accountId, now))) {
        const current = await ctx.store.accounts.findById(accountId);
        if (!current || current.status !== "active") return { status: "no_session" };
        const again = await store.findById(invitation.id);
        if (again?.acceptedAccountId === accountId) {
          return { status: "accepted", invitation: toInvitationView(again, clock.now()) };
        }
        return failed("not_open", invitation.id);
      }
      const view = toInvitationView(
        { ...invitation, acceptedAt: now, acceptedAccountId: accountId },
        now,
      );
      await recordAccepted(
        { invitation: view, account: toAccountView(account), accountCreated: false },
        "session",
      );
      return { status: "accepted", invitation: view };
    },
  };
}
