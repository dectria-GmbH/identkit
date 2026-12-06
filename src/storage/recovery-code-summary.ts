import type { RecoveryCodeRecord, RecoveryCodeSetSummary } from "./types.js";

/** The summary of an account's recovery codes, or null for none. Every store reads it this way. */
export function summarizeRecoveryCodes(
  codes: readonly Pick<RecoveryCodeRecord, "setId" | "createdAt" | "usedAt">[],
): RecoveryCodeSetSummary | null {
  const first = codes[0];
  if (!first) return null;
  return {
    setId: first.setId,
    createdAt: new Date(first.createdAt),
    total: codes.length,
    unused: codes.filter((code) => code.usedAt === null).length,
  };
}
