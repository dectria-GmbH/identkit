import { describe, expect, it } from "vitest";
import { finishThenRunHook, noRevocation, type Revocation } from "../src/sessions.js";

const withAuditFailure = (hookCalls: unknown[]): Revocation => ({
  ...noRevocation,
  runHook: async (options) => {
    hookCalls.push(options);
  },
  auditFailure: { error: new Error("sink down") },
});

describe("finishThenRunHook", () => {
  it("throws both errors, the revocation's first, and runs the hook with the first", async () => {
    const hookCalls: unknown[] = [];
    const revocation = withAuditFailure(hookCalls);
    const error = await finishThenRunHook(revocation, async () => {
      throw new Error("cleanup down");
    }).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(AggregateError);
    expect((error as AggregateError).errors.map((e: Error) => e.message)).toEqual([
      "sink down",
      "cleanup down",
    ]);
    expect(hookCalls).toHaveLength(1);
  });

  it("throws the revocation's error as it is if the events succeed", async () => {
    const revocation = withAuditFailure([]);
    await expect(finishThenRunHook(revocation, async () => undefined)).rejects.toThrow("sink down");
  });

  it("throws the events' error as it is if the revocation's events succeeded", async () => {
    await expect(
      finishThenRunHook(noRevocation, async () => {
        throw new Error("cleanup down");
      }),
    ).rejects.toThrow("cleanup down");
  });
});
