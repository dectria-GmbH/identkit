import { randomBytes } from "node:crypto";
import type { SessionRecord } from "../src/storage/types.js";

/** A token of the shape `randomToken` gives: 43 base64url characters. */
export const token43 = () => randomBytes(32).toString("base64url");

/**
 * A device session row as `devices.create` writes it, for tests that put one into a store
 * directly. `tokenDigest` decides which token finds it.
 */
export function deviceRow(
  accountId: string,
  tokenDigest: string,
  at: Date,
  overrides: Partial<SessionRecord> = {},
): SessionRecord {
  return {
    id: randomBytes(16).toString("base64url"),
    accountId,
    tokenDigest,
    state: "complete",
    authMethods: ["email_otp"],
    createdAt: at,
    lastSeenAt: at,
    absoluteExpiresAt: new Date(at.getTime() + 72 * 3600 * 1000),
    stepUp: null,
    revokedAt: null,
    revokeReason: null,
    kind: "device",
    device: {
      id: `device-${randomBytes(6).toString("hex")}`,
      name: null,
      platform: null,
      publicKey: null,
      keyAlgorithm: null,
      chainStartedAt: at,
      previousTokenDigest: null,
      tokenUsedAt: null,
      refreshedAt: null,
      discardedTokenDigest: null,
    },
    ...overrides,
  };
}
