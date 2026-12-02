/**
 * Store keys of the e-mail code rules. Sign-in failures count per address and requesting
 * client, so one client's wrong codes never lock another client out. Step-up failures count per
 * address: the session is the client.
 */

/** The prefix of every sign-in failure counter, also of the per-address keys before 0.6.0. */
export const SIGN_IN_LOCKOUT_PREFIX = "otp:sign_in:";

/** The prefix of every sign-in failure counter of an address, one per client. */
export function clientLockoutPrefix(addressDigest: string): string {
  return `${SIGN_IN_LOCKOUT_PREFIX}${addressDigest}:client:`;
}

/**
 * The failure counter (`store.throttle`) of a code. A sign-in flow of a release before 0.6.0
 * has no client digest and counts in the client bucket `none`.
 */
export function lockoutKey(
  purpose: "sign_in" | "step_up",
  addressDigest: string,
  clientDigest: string | null,
): string {
  return purpose === "sign_in"
    ? `${clientLockoutPrefix(addressDigest)}${clientDigest ?? "none"}`
    : `otp:step_up:${addressDigest}`;
}

/** The attempt budget (`store.windowCounts`) of an address and purpose, for every client. */
export function attemptBudgetKey(purpose: "sign_in" | "step_up", addressDigest: string): string {
  return `otp-attempts:${purpose}:${addressDigest}`;
}

/** Counts the first refusal of the attempt budget in a window, so its event is written once. */
export function budgetExhaustedKey(purpose: "sign_in" | "step_up", addressDigest: string): string {
  return `otp-attempts-exhausted:${purpose}:${addressDigest}`;
}

/**
 * The send cooldown gate (`otp.claimSendSlot`). Sign-in codes and links share it per address
 * and client; step-up has one per address.
 */
export function sendGateKey(
  gate: "sign_in" | "step_up",
  addressDigest: string,
  clientDigest: string | null,
): string {
  return clientDigest === null
    ? `${gate}:${addressDigest}`
    : `${gate}:${addressDigest}:${clientDigest}`;
}
