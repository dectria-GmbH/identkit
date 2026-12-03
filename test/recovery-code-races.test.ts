/**
 * Races between a recovery code call and a concurrent change. A wrapped store runs the change
 * at the exact point where it would hurt.
 */
import { describe, expect, it } from "vitest";
import {
  createMemoryStore,
  RecoveryCodeNotifyError,
  type RecoveryCodeNotice,
} from "../src/index.js";
import type { IdentkitStore } from "../src/storage/types.js";
import { mfaPolicy, setup, testConfig, testRecoveryCodeConfig } from "./helpers.js";

function hookedRecoveryStore() {
  const inner = createMemoryStore();
  const codes = inner.recoveryCodes;
  if (!codes) throw new Error("store has no recoveryCodes");
  const hooks: {
    /** Runs once, right before a set is replaced. */
    beforeReplaceSet: (() => Promise<void>) | null;
    /** Runs once, right after a set was replaced. */
    afterReplaceSet: (() => Promise<void>) | null;
    /** Runs once, right before an enrollment token is issued. */
    beforeEnrollmentIssue: (() => Promise<void>) | null;
    /** Runs once, right after an enrollment token was issued. */
    afterEnrollmentIssue: (() => Promise<void>) | null;
  } = {
    beforeReplaceSet: null,
    afterReplaceSet: null,
    beforeEnrollmentIssue: null,
    afterEnrollmentIssue: null,
  };
  const take = <K extends keyof typeof hooks>(key: K) => {
    const hook = hooks[key];
    hooks[key] = null;
    return hook;
  };
  const store: IdentkitStore = {
    ...inner,
    enrollment: {
      ...inner.enrollment,
      issue: async (token) => {
        await take("beforeEnrollmentIssue")?.();
        await inner.enrollment.issue(token);
        await take("afterEnrollmentIssue")?.();
      },
    },
    recoveryCodes: {
      ...codes,
      replaceSet: async (accountId, rows) => {
        await take("beforeReplaceSet")?.();
        const replaced = await codes.replaceSet(accountId, rows);
        await take("afterReplaceSet")?.();
        return replaced;
      },
    },
  };
  return { store, hooks };
}

function raceSetup(custom?: IdentkitStore) {
  const { store: hooked, hooks } = hookedRecoveryStore();
  const store = custom ?? hooked;
  /** Runs inside `notify`, with the notice. */
  const notifier: { current: ((notice: RecoveryCodeNotice) => Promise<void>) | null } = {
    current: null,
  };
  const enrollmentTokens: string[] = [];
  const t = setup({
    store,
    policy: mfaPolicy,
    config: { ...testConfig, recoveryCodes: testRecoveryCodeConfig },
    recoveryCodes: { notify: (notice) => notifier.current?.(notice) },
    wrapHasher: (hasher) => ({
      digest: async (purpose, value) => {
        if (purpose === "enrollment-token") enrollmentTokens.push(value);
        return hasher.digest(purpose, value);
      },
    }),
  });

  async function passkeyUser(email: string) {
    const user = await t.userWithPasskey(email);
    const start = await t.ik.stepUp.startPasskey(user.token);
    if (start.status !== "ok") throw new Error("step-up denied");
    const stepped = await t.ik.stepUp.finishPasskey(
      user.token,
      t.authenticator.assert(start.options),
    );
    if (stepped.status !== "granted") throw new Error(stepped.status);
    return { accountId: user.account.id, token: stepped.token, credentialId: user.credentialId };
  }

  /** An e-mail code sign-in, after the resend cooldown, that waits for its second factor. */
  async function pendingSignIn(email: string) {
    t.clock.advanceSeconds(testConfig.emailOtp.resendCooldownSeconds);
    const { flowId, code } = await t.codeFor(email);
    const result = await t.ik.emailSignIn.verifyCode({ flowId, code });
    if (result.status !== "second_factor_required") throw new Error(result.status);
    return result.pendingToken;
  }

  async function generated(token: string) {
    const result = await t.ik.recoveryCodes.generate(token);
    if (result.status !== "ok") throw new Error(result.reason);
    return result;
  }

  return { ...t, hooks, notifier, enrollmentTokens, passkeyUser, pendingSignIn, generated };
}

describe("recovery code races", () => {
  it("20 concurrent redemptions of one code: exactly one gets a token", async () => {
    const t = raceSetup();
    const user = await t.passkeyUser("person@example.org");
    const { codes } = await t.generated(user.token);
    const code = codes[0] ?? "";
    const pending: string[] = [];
    for (let i = 0; i < 4; i += 1) pending.push(await t.pendingSignIn("person@example.org"));
    const results = await Promise.all(
      Array.from({ length: 20 }, (_, i) =>
        t.ik.recoveryCodes.redeem({ pendingToken: pending[i % 4] ?? "" }, { code }),
      ),
    );
    expect(results.filter((r) => r.status === "enrollment_granted")).toHaveLength(1);
    expect((await t.ik.recoveryCodes.status(user.accountId))?.remaining).toBe(9);
  });

  it("concurrent redemptions of distinct codes all succeed and count down", async () => {
    const t = raceSetup();
    const user = await t.passkeyUser("person@example.org");
    const { codes } = await t.generated(user.token);
    const pending: string[] = [];
    for (let i = 0; i < 3; i += 1) pending.push(await t.pendingSignIn("person@example.org"));
    const results = await Promise.all(
      pending.map((pendingToken, i) =>
        t.ik.recoveryCodes.redeem({ pendingToken }, { code: codes[i] ?? "" }),
      ),
    );
    expect(results.map((r) => r.status)).toEqual(Array(3).fill("enrollment_granted"));
    expect((await t.ik.recoveryCodes.status(user.accountId))?.remaining).toBe(7);
  });

  it("a last-factor removal during a redemption leaves no usable token", async () => {
    const t = raceSetup();
    const user = await t.passkeyUser("person@example.org");
    const { codes } = await t.generated(user.token);
    const pending = await t.pendingSignIn("person@example.org");
    t.hooks.afterEnrollmentIssue = async () => {
      expect(await t.ik.passkeys.remove(user.token, user.credentialId)).toEqual({
        status: "removed",
      });
    };
    const before = t.enrollmentTokens.length;
    expect(
      await t.ik.recoveryCodes.redeem({ pendingToken: pending }, { code: codes[0] ?? "" }),
    ).toEqual({ status: "failed", reason: "invalid" });
    const issued = t.enrollmentTokens.slice(before);
    expect(issued).toHaveLength(1);
    expect(await t.ik.passkeys.startRegistration({ enrollmentToken: issued[0] ?? "" })).toEqual({
      status: "denied",
      reason: "invalid_enrollment",
    });
    expect(t.audit.ofType("recovery_code.redeem_failed").at(-1)).toMatchObject({
      reason: "factor_removed",
    });
  });

  it("a last-factor removal during a generate leaves no codes", async () => {
    const t = raceSetup();
    const user = await t.passkeyUser("person@example.org");
    t.hooks.beforeReplaceSet = async () => {
      expect(await t.ik.passkeys.remove(user.token, user.credentialId)).toEqual({
        status: "removed",
      });
    };
    expect(await t.ik.recoveryCodes.generate(user.token)).toEqual({
      status: "denied",
      reason: "no_second_factor",
    });
    expect(await t.ik.recoveryCodes.status(user.accountId)).toBeNull();
  });

  it("a revoke between the spend and the token leaves no usable token", async () => {
    const t = raceSetup();
    const user = await t.passkeyUser("person@example.org");
    const { codes } = await t.generated(user.token);
    const pending = await t.pendingSignIn("person@example.org");
    t.hooks.beforeEnrollmentIssue = async () => {
      expect(await t.ik.recoveryCodes.revoke(user.accountId)).toBe(10);
    };
    const before = t.enrollmentTokens.length;
    expect(
      await t.ik.recoveryCodes.redeem({ pendingToken: pending }, { code: codes[0] ?? "" }),
    ).toEqual({ status: "failed", reason: "invalid" });
    const issued = t.enrollmentTokens.slice(before);
    expect(issued).toHaveLength(1);
    expect(await t.ik.passkeys.startRegistration({ enrollmentToken: issued[0] ?? "" })).toEqual({
      status: "denied",
      reason: "invalid_enrollment",
    });
  });

  it("a revoke that deletes codes after the redeem check still ends the token", async () => {
    const inner = createMemoryStore();
    const codes = inner.recoveryCodes;
    if (!codes) throw new Error("store has no recoveryCodes");
    const gate = { armed: false, tokensRevoked: Promise.withResolvers<void>() };
    const redeemDone = Promise.withResolvers<void>();
    let beforeIssue: (() => Promise<void>) | null = null;
    const store: IdentkitStore = {
      ...inner,
      enrollment: {
        ...inner.enrollment,
        issue: async (token) => {
          const hook = beforeIssue;
          beforeIssue = null;
          await hook?.();
          await inner.enrollment.issue(token);
        },
        revokeAllForAccount: async (accountId, at) => {
          const count = await inner.enrollment.revokeAllForAccount(accountId, at);
          if (gate.armed) gate.tokensRevoked.resolve();
          return count;
        },
      },
      recoveryCodes: {
        ...codes,
        deleteAllForAccount: async (accountId) => {
          if (gate.armed) await redeemDone.promise;
          return codes.deleteAllForAccount(accountId);
        },
      },
    };
    const t = raceSetup(store);
    const user = await t.passkeyUser("person@example.org");
    const { codes: plain } = await t.generated(user.token);
    const pending = await t.pendingSignIn("person@example.org");
    const before = t.enrollmentTokens.length;
    const revoking: Array<Promise<number>> = [];
    beforeIssue = async () => {
      gate.armed = true;
      revoking.push(t.ik.recoveryCodes.revoke(user.accountId));
      await gate.tokensRevoked.promise;
    };
    const result = await t.ik.recoveryCodes.redeem(
      { pendingToken: pending },
      { code: plain[0] ?? "" },
    );
    redeemDone.resolve();
    await Promise.all(revoking);
    expect(await t.ik.recoveryCodes.status(user.accountId)).toBeNull();
    const issued = t.enrollmentTokens.slice(before);
    expect(issued).toHaveLength(1);
    // Whether the redemption answered a token or not, the token no longer registers a passkey.
    expect(result.status).toBe("enrollment_granted");
    expect(await t.ik.passkeys.startRegistration({ enrollmentToken: issued[0] ?? "" })).toEqual({
      status: "denied",
      reason: "invalid_enrollment",
    });
  });

  it("a generate replaced by another generate during notify is superseded", async () => {
    const t = raceSetup();
    const user = await t.passkeyUser("person@example.org");
    let other: Awaited<ReturnType<typeof t.generated>> | null = null;
    t.notifier.current = async () => {
      t.notifier.current = null;
      other = await t.generated(user.token);
    };
    expect(await t.ik.recoveryCodes.generate(user.token)).toEqual({
      status: "denied",
      reason: "superseded",
    });
    const stored = other as Awaited<ReturnType<typeof t.generated>> | null;
    if (!stored) throw new Error("no concurrent generate");
    expect(await t.store.recoveryCodes?.summary(user.accountId)).toMatchObject({
      setId: stored.setId,
      unused: 10,
    });
  });

  it("a generate whose set a revoke removed during notify is superseded", async () => {
    const t = raceSetup();
    const user = await t.passkeyUser("person@example.org");
    t.notifier.current = async () => {
      t.notifier.current = null;
      expect(await t.ik.recoveryCodes.revoke(user.accountId)).toBe(10);
    };
    expect(await t.ik.recoveryCodes.generate(user.token)).toEqual({
      status: "denied",
      reason: "superseded",
    });
    expect(await t.ik.recoveryCodes.status(user.accountId)).toBeNull();
  });

  it("two concurrent generates leave one whole set", async () => {
    const t = raceSetup();
    const user = await t.passkeyUser("person@example.org");
    const [a, b] = await Promise.all([t.generated(user.token), t.generated(user.token)]);
    const status = await t.ik.recoveryCodes.status(user.accountId);
    expect(status).toMatchObject({ total: 10, remaining: 10 });
    const kept = [a, b].filter(
      (set) => set.setId === t.audit.ofType("recovery_codes.generated").at(-1)?.setId,
    );
    expect(kept).toHaveLength(1);
    // Only the stored set's codes work.
    const pending = await t.pendingSignIn("person@example.org");
    const other = kept[0] === a ? b : a;
    expect(
      await t.ik.recoveryCodes.redeem({ pendingToken: pending }, { code: other.codes[0] ?? "" }),
    ).toEqual({ status: "failed", reason: "invalid" });
  });

  it("a redemption during a regeneration spends a code of the earlier set", async () => {
    const t = raceSetup();
    const user = await t.passkeyUser("person@example.org");
    const earlier = await t.generated(user.token);
    const pending = await t.pendingSignIn("person@example.org");
    let redeemed: Awaited<ReturnType<typeof t.ik.recoveryCodes.redeem>> | null = null;
    t.hooks.beforeReplaceSet = async () => {
      redeemed = await t.ik.recoveryCodes.redeem(
        { pendingToken: pending },
        { code: earlier.codes[0] ?? "" },
      );
    };
    const next = await t.generated(user.token);
    expect(redeemed).toMatchObject({ status: "enrollment_granted", remaining: 9 });
    // The success carries the earlier set's id, not the new one's.
    expect(t.audit.ofType("recovery_code.redeemed").at(-1)).toMatchObject({
      setId: earlier.setId,
    });
    // The earlier set is gone: only the new set is stored, whole and unused.
    const summary = await t.store.recoveryCodes?.summary(user.accountId);
    expect(summary).toMatchObject({ setId: next.setId, total: 10, unused: 10 });
    expect(next.setId).not.toBe(earlier.setId);
    expect(next.codes).not.toContain(earlier.codes[0]);
  });

  it("a generate that a concurrent generate replaced is denied as superseded", async () => {
    const t = raceSetup();
    const user = await t.passkeyUser("person@example.org");
    let other: Awaited<ReturnType<typeof t.generated>> | null = null;
    t.hooks.afterReplaceSet = async () => {
      other = await t.generated(user.token);
    };
    expect(await t.ik.recoveryCodes.generate(user.token)).toEqual({
      status: "denied",
      reason: "superseded",
    });
    // The other call's set stands, whole and usable; this call's codes were never shown.
    const stored = other as Awaited<ReturnType<typeof t.generated>> | null;
    if (!stored) throw new Error("no concurrent generate");
    expect(await t.store.recoveryCodes?.summary(user.accountId)).toMatchObject({
      setId: stored.setId,
      total: 10,
      unused: 10,
    });
    expect(t.audit.ofType("recovery_codes.generated")).toHaveLength(1);
    const redeemed = await t.ik.recoveryCodes.redeem(
      { pendingToken: await t.pendingSignIn("person@example.org") },
      { code: stored.codes[0] ?? "" },
    );
    expect(redeemed.status).toBe("enrollment_granted");
  });

  it("a notify failure on generate deletes only its own set", async () => {
    const t = raceSetup();
    const user = await t.passkeyUser("person@example.org");
    let other: Awaited<ReturnType<typeof t.generated>> | null = null;
    t.notifier.current = async () => {
      t.notifier.current = null;
      // A concurrent generate stores its own set while this call's notify runs, then this fails.
      other = await t.generated(user.token);
      throw new Error("mail down");
    };
    await expect(t.ik.recoveryCodes.generate(user.token)).rejects.toThrow(RecoveryCodeNotifyError);
    const stored = other as Awaited<ReturnType<typeof t.generated>> | null;
    if (!stored) throw new Error("no concurrent generate");
    expect(await t.store.recoveryCodes?.summary(user.accountId)).toMatchObject({
      setId: stored.setId,
      total: 10,
    });
  });

  it("a failed re-check on generate deletes only its own set", async () => {
    const t = raceSetup();
    const user = await t.passkeyUser("person@example.org");
    let other: Awaited<ReturnType<typeof t.generated>> | null = null;
    t.hooks.afterReplaceSet = async () => {
      // A concurrent generate stores its own set, then this call's step-up runs out.
      other = await t.generated(user.token);
      t.clock.advanceSeconds(testConfig.stepUp.validitySeconds);
    };
    expect(await t.ik.recoveryCodes.generate(user.token)).toEqual({
      status: "denied",
      reason: "step_up_required",
    });
    const stored = other as Awaited<ReturnType<typeof t.generated>> | null;
    if (!stored) throw new Error("no concurrent generate");
    expect(await t.store.recoveryCodes?.summary(user.accountId)).toMatchObject({
      setId: stored.setId,
      total: 10,
    });
  });
});
