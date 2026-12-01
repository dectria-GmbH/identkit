import { newAccountRecord } from "./accounts.js";
import type { Context } from "./context.js";
import type { AccountRecord } from "./storage/types.js";

/** The account of a first-factor e-mail sign-in, and whether this sign-in created it. */
export type SignInAccount = { account: AccountRecord; created: boolean };

/**
 * The account that an e-mail sign-in of `email` signs in to. Null if none exists and none may be
 * created. With `allowCreate`, a missing account is created; if another request creates it in
 * the meantime, that account is used.
 */
export async function accountForSignIn(
  ctx: Context,
  email: string,
  allowCreate: boolean,
): Promise<SignInAccount | null> {
  const { store, clock } = ctx;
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
