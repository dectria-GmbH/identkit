/**
 * Races between a recovery code call and a concurrent change. A wrapped store runs the change
 * at the exact point where it would hurt.
 */
import { describe, expect, it } from "vitest";
import { createMemoryStore } from "../src/index.js";
import type { IdentkitStore } from "../src/storage/types.js";
import { mfaPolicy, setup, testConfig, testRecoveryCodeConfig } from "./helpers.js";

function hookedRecoveryStore() {
  const inner = createMemoryStore();
  const codes = inner.recoveryCodes;
  if (!codes) throw new Error("store has no recoveryCodes");
  const hooks: {
    /** Runs once, right before a set is replaced. */
    beforeReplaceSet: (() => Promise<void>) | null;
    /** Runs once, right after an enrollment token was issued. */
    afterEnrollmentIssue: (() => Promise<void>) | null;
  } = { beforeReplaceSet: null, afterEnrollmentIssue: null };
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
        await inner.enrollment.issue(token);
        await take("afterEnrollmentIssue")?.();
      },
    },
    recoveryCodes: {
      ...codes,
      replaceSet: async (accountId, rows) => {
        await take("beforeReplaceSet")?.();
        return codes.replaceSet(accountId, rows);
      },
    },
  };
  return { store, hooks };
}

function raceSetup() {
  const { store, hooks } = hookedRecoveryStore();
  const enrollmentTokens: string[] = [];
  const t = setup({
    store,
    policy: mfaPolicy,
    config: { ...testConfig, recoveryCodes: testRecoveryCodeConfig },
    recoveryCodes: { notify: () => undefined },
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

  return { ...t, hooks, enrollmentTokens, passkeyUser, pendingSignIn, generated };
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

  it("a redemption during a regeneration spends a code of the earlier set at most", async () => {
    const t = raceSetup();
    const user = await t.passkeyUser("person@example.org");
    const { codes } = await t.generated(user.token);
    const pending = await t.pendingSignIn("person@example.org");
    const [redeemed, next] = await Promise.all([
      t.ik.recoveryCodes.redeem({ pendingToken: pending }, { code: codes[0] ?? "" }),
      t.generated(user.token),
    ]);
    expect(["enrollment_granted", "failed"]).toContain(redeemed.status);
    const status = await t.ik.recoveryCodes.status(user.accountId);
    expect(status).toMatchObject({ total: 10, remaining: 10 });
    expect(next.codes).not.toContain(codes[0]);
  });
});
