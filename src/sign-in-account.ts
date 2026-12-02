import { newAccountRecord } from "./accounts.js";
import type { Context } from "./context.js";
import type { Delivery } from "./email-otp.js";
import type { InvitationStore } from "./invitation-records.js";
import type { AccountRecord } from "./storage/types.js";

/** The account of a first-factor e-mail sign-in, and whether this sign-in created it. */
export type SignInAccount = { account: AccountRecord; created: boolean };

/**
 * The account that an e-mail sign-in of `email` signs in to. Null if none exists and none may be
 * created. With `allowCreate`, a missing account is created. Without it, but with
 * `invitations`, a missing account is created only if the address has an open invitation; the
 * sign-in accepts no invitation. If another request creates the account in the meantime, that
 * account is used.
 */
export async function accountForSignIn(
  ctx: Context,
  email: string,
  allowCreate: boolean,
  invitations: InvitationStore | null,
): Promise<SignInAccount | null> {
  const { store, clock } = ctx;
  const existing = await store.accounts.findByEmail(email);
  if (existing) return { account: existing, created: false };
  const record = newAccountRecord(email, clock.now());
  let inserted: boolean;
  if (allowCreate) {
    inserted = (await store.accounts.insert(record)) === "inserted";
  } else if (invitations) {
    // Every other answer re-reads below: an accept of the address's last open invitation can
    // create the account between the read and this insert, and the store then answers
    // `not_invited`, not `email_taken`.
    inserted =
      (await invitations.insertInvitedAccount(record, clock.now(), null)).status === "inserted";
  } else {
    return null;
  }
  if (inserted) {
    await ctx.emit({
      type: "account.created",
      accountId: record.id,
      reason: allowCreate ? "first_sign_in" : "invitation",
    });
    return { account: record, created: true };
  }
  // Another request created the account for this address in the meantime, or none exists.
  const raced = await store.accounts.findByEmail(email);
  return raced ? { account: raced, created: false } : null;
}

/**
 * The recipient policy `known`: a mail goes to an active account, or to an address without an
 * account that has an open invitation. Every address runs the same reads in the same order, so
 * the store calls do not show which read decided.
 */
export function knownRecipients(ctx: Context, invitations: InvitationStore | null): Delivery {
  return async ({ email, addressDigest }) => {
    const account = await ctx.store.accounts.findByEmail(email);
    const invited = invitations
      ? (await invitations.listOpenByAddress(addressDigest, ctx.clock.now())).length > 0
      : false;
    if (account) return account.status === "active" ? "send" : "not_eligible";
    return invited ? "send" : "not_eligible";
  };
}
