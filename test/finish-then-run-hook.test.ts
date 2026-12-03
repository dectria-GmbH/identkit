import { describe, expect, it } from "vitest";
import { markSinkError } from "../src/first-error.js";
import { finishThenRunHook, noRevocation, type Revocation } from "../src/sessions.js";

const sinkError = (message: string) => {
  const error = new Error(message);
  markSinkError(error);
  return error;
};

const withAuditFailure = (hookCalls: unknown[]): Revocation => ({
  ...noRevocation,
  runHook: async (options) => {
    hookCalls.push(options);
  },
  auditFailure: { error: sinkError("sink down") },
});

describe("finishThenRunHook", () => {
  it("throws the first sink error if only sink errors occurred", async () => {
    const hookCalls: Array<{ auditError: unknown } | undefined> = [];
    const revocation = withAuditFailure(hookCalls);
    const error = await finishThenRunHook(revocation, async () => {
      throw sinkError("second sink error");
    }).catch((e: unknown) => e);
    expect((error as Error).message).toBe("sink down");
    expect(error).not.toBeInstanceOf(AggregateError);
    expect(hookCalls[0]?.auditError).toBe(error);
  });

  it("throws both errors, the sink's first, if the events failed otherwise", async () => {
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
