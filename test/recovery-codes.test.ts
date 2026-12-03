import { describe, expect, it } from "vitest";
import {
  createHmacHasher,
  createIdentkit,
  createMemoryStore,
  identkitConfigSchema,
  InvalidArgumentError,
  MethodNotAllowedError,
  NotConfiguredError,
  RecoveryCodeNotifyError,
  SessionsNotRevokedError,
  type AuditEventType,
  type RecoveryCodeNotice,
  type SignInPolicy,
} from "../src/index.js";
import type { IdentkitStore } from "../src/storage/types.js";
import {
  createRecordingAuditSink,
  createRecordingMailSender,
  createTestSealer,
  type RecordingAuditSink,
} from "../src/testing/index.js";
import {
  emailFirstPolicy,
  hookedTotpStore,
  mfaPolicy,
  setup,
  STEP,
  testConfig,
  testRecoveryCodeConfig,
  type SetupOptions,
} from "./helpers.js";

const recoveryConfig = { ...testConfig, recoveryCodes: testRecoveryCodeConfig };
const CODE_SHAPE = /^[0-9A-HJKMNP-TV-Z]{4}(-[0-9A-HJKMNP-TV-Z]{4}){5}$/;

/** A setup with recovery codes on, a recorded `notify`, and the secrets the hasher saw. */
function recoverySetup(options: SetupOptions = {}) {
  const notices: RecoveryCodeNotice[] = [];
  const notifier = { fail: false };
  /** Every enrollment token identkit digested, also one it never returned. */
  const enrollmentTokens: string[] = [];
  /** Every recovery code digest identkit computed. */
  const codeDigests: string[] = [];
  const t = setup({
    policy: mfaPolicy,
    config: recoveryConfig,
    recoveryCodes: {
      notify: (notice) => {
        notices.push(notice);
        if (notifier.fail) throw new Error("mail down");
      },
    },
    wrapHasher: (hasher) => ({
      digest: async (purpose, value) => {
        const digest = await hasher.digest(purpose, value);
        if (purpose === "enrollment-token") enrollmentTokens.push(value);
        if (purpose === "recovery-code") codeDigests.push(digest);
        return digest;
      },
    }),
    ...options,
  });

  /** A passkey step-up on the session; returns the rotated token. */
  async function passkeyStepUp(token: string) {
    const start = await t.ik.stepUp.startPasskey(token);
    if (start.status !== "ok") throw new Error("step-up denied");
    const finish = await t.ik.stepUp.finishPasskey(token, t.authenticator.assert(start.options));
    if (finish.status !== "granted") throw new Error(`step-up failed: ${finish.status}`);
    return finish.token;
  }

  /** An account with a passkey and a fresh set of codes. */
  async function userWithCodes(email: string) {
    const user = await t.userWithPasskey(email);
    const token = await passkeyStepUp(user.token);
    const generated = await t.ik.recoveryCodes.generate(token);
    if (generated.status !== "ok") throw new Error(`generate denied: ${generated.reason}`);
    return {
      accountId: user.account.id,
      credentialId: user.credentialId,
      token,
      codes: generated.codes,
      setId: generated.setId,
    };
  }

  /** An e-mail code sign-in, after the resend cooldown, that waits for its second factor. */
  async function pendingSignIn(email: string) {
    t.clock.advanceSeconds(testConfig.emailOtp.resendCooldownSeconds);
    const { flowId, code } = await t.codeFor(email);
    const result = await t.ik.emailSignIn.verifyCode({ flowId, code });
    if (result.status !== "second_factor_required") throw new Error(result.status);
    return result.pendingToken;
  }

  return {
    ...t,
    notices,
    notifier,
    enrollmentTokens,
    codeDigests,
    passkeyStepUp,
    userWithCodes,
    pendingSignIn,
  };
}

const withMode = (mode: SignInPolicy["recoveryCodes"]): SignInPolicy => ({
  ...mfaPolicy,
  recoveryCodes: mode,
});

/** createIdentkit options with recovery codes configured, without the option itself. */
const identkitOptions = () => ({
  config: recoveryConfig,
  store: createMemoryStore(),
  hasher: createHmacHasher(new Uint8Array(32).fill(7)),
  mail: createRecordingMailSender(),
  audit: createRecordingAuditSink(),
  policy: mfaPolicy,
  sealer: createTestSealer(),
  isPrivilegedAccount: () => false,
});

const parsesRecoveryConfig = (patch: object) =>
  identkitConfigSchema.safeParse({
    ...testConfig,
    recoveryCodes: { ...testRecoveryCodeConfig, ...patch },
  }).success;

const firstOf = (codes: string[]) => {
  const code = codes[0];
  if (code === undefined) throw new Error("no code");
  return code;
};

describe("recovery codes: generate", () => {
  it("returns the configured count of distinct grouped codes and stores only digests", async () => {
    const t = recoverySetup();
    const { accountId, codes, setId } = await t.userWithCodes("person@example.org");
    expect(codes).toHaveLength(testRecoveryCodeConfig.count);
    expect(new Set(codes).size).toBe(codes.length);
    for (const code of codes) expect(code).toMatch(CODE_SHAPE);
    expect(await t.ik.recoveryCodes.status(accountId)).toEqual({
      remaining: 10,
      total: 10,
      createdAt: t.clock.now(),
    });
    expect(t.audit.ofType("recovery_codes.generated")).toEqual([
      expect.objectContaining({ accountId, setId, count: 10 }),
    ]);
    expect(t.notices).toEqual([{ accountId, kind: "generated", remaining: 10 }]);
  });

  it("needs a passkey step-up when the account has a passkey", async () => {
    const t = recoverySetup();
    const user = await t.userWithPasskey("person@example.org");
    // The sign-in's e-mail step-up is fresh, but weaker than the passkey.
    expect(await t.ik.recoveryCodes.generate(user.token)).toEqual({
      status: "denied",
      reason: "step_up_required",
    });
    const { secret } = await t.enrolTotp(await t.passkeyStepUp(user.token));
    // A TOTP step-up does not count on an account with a passkey.
    const pending = await t.pendingSignIn("person@example.org");
    const viaTotp = await t.ik.totp.verifySecondFactor(pending, { code: t.totpCode(secret) });
    if (viaTotp.status !== "signed_in") throw new Error(viaTotp.status);
    expect(await t.ik.recoveryCodes.generate(viaTotp.token)).toEqual({
      status: "denied",
      reason: "step_up_required",
    });
    expect((await t.ik.recoveryCodes.generate(await t.passkeyStepUp(viaTotp.token))).status).toBe(
      "ok",
    );
  });

  it("is refused without a second factor and without a session", async () => {
    const t = recoverySetup();
    const user = await t.signIn("person@example.org");
    expect(await t.ik.recoveryCodes.generate(user.token)).toEqual({
      status: "denied",
      reason: "no_second_factor",
    });
    expect(await t.ik.recoveryCodes.generate("not-a-session")).toEqual({
      status: "denied",
      reason: "no_session",
    });
    expect(await t.ik.recoveryCodes.status(user.account.id)).toBeNull();
  });

  it("replaces the earlier set: its codes stop working", async () => {
    const t = recoverySetup();
    const { accountId, token, codes } = await t.userWithCodes("person@example.org");
    const again = await t.ik.recoveryCodes.generate(token);
    if (again.status !== "ok") throw new Error(again.reason);
    expect(again.codes.some((code) => codes.includes(code))).toBe(false);
    expect(t.audit.ofType("recovery_codes.revoked")).toEqual([
      expect.objectContaining({ accountId, reason: "regenerated", count: 10 }),
    ]);
    const pending = await t.pendingSignIn("person@example.org");
    expect(
      await t.ik.recoveryCodes.redeem({ pendingToken: pending }, { code: firstOf(codes) }),
    ).toEqual({ status: "failed", reason: "invalid" });
    const redeemed = await t.ik.recoveryCodes.redeem(
      { pendingToken: pending },
      { code: firstOf(again.codes) },
    );
    expect(redeemed.status).toBe("enrollment_granted");
  });
});

describe("recovery codes: redeem", () => {
  it("a code and a pending sign-in yield a token that registers a passkey", async () => {
    const t = recoverySetup();
    const { accountId, codes } = await t.userWithCodes("person@example.org");
    const pending = await t.pendingSignIn("person@example.org");
    const redeemed = await t.ik.recoveryCodes.redeem(
      { pendingToken: pending },
      { code: firstOf(codes).toLowerCase().replaceAll("-", " ") },
    );
    if (redeemed.status !== "enrollment_granted") throw new Error(redeemed.status);
    expect(redeemed.remaining).toBe(9);
    expect(redeemed.expiresAt).toEqual(new Date(t.clock.now().getTime() + 600_000));
    // The pending sign-in is spent: it completes no second factor any more.
    expect(await t.ik.passkeys.startSecondFactor(pending)).toEqual({
      status: "denied",
      reason: "no_pending_session",
    });
    expect(t.notices.at(-1)).toEqual({ accountId, kind: "redeemed", remaining: 9 });
    expect(t.audit.ofType("recovery_code.redeemed")).toEqual([
      expect.objectContaining({ accountId, remaining: 9 }),
    ]);
    expect(t.audit.ofType("enrollment.issued").at(-1)).toMatchObject({
      accountId,
      reason: "recovery_code",
    });

    const grant = { enrollmentToken: redeemed.enrollmentToken };
    const start = await t.ik.passkeys.startRegistration(grant);
    if (start.status !== "ok") throw new Error(start.reason);
    const finish = await t.ik.passkeys.finishRegistration(
      grant,
      t.authenticator.register(start.options),
    );
    expect(finish).toMatchObject({ status: "registered" });
    // The earlier passkey stays: a code never removes a factor.
    expect(await t.ik.passkeys.list(accountId)).toHaveLength(2);
  });

  it("a full session works as the grant for accounts without a second-factor sign-in", async () => {
    const t = recoverySetup({ policy: emailFirstPolicy });
    const { codes } = await t.userWithCodes("person@example.org");
    t.clock.advanceSeconds(testConfig.emailOtp.resendCooldownSeconds);
    const session = await t.signIn("person@example.org");
    const redeemed = await t.ik.recoveryCodes.redeem(
      { sessionToken: session.token },
      { code: firstOf(codes) },
    );
    expect(redeemed.status).toBe("enrollment_granted");
    // The full session stays.
    expect(await t.ik.sessions.validate(session.token)).not.toBeNull();
  });

  it("a code works once", async () => {
    const t = recoverySetup();
    const { codes } = await t.userWithCodes("person@example.org");
    const code = firstOf(codes);
    const first = await t.ik.recoveryCodes.redeem(
      { pendingToken: await t.pendingSignIn("person@example.org") },
      { code },
    );
    expect(first.status).toBe("enrollment_granted");
    const second = await t.ik.recoveryCodes.redeem(
      { pendingToken: await t.pendingSignIn("person@example.org") },
      { code },
    );
    expect(second).toEqual({ status: "failed", reason: "invalid" });
    expect(t.audit.ofType("recovery_code.redeem_failed").at(-1)).toMatchObject({
      reason: "wrong_code",
    });
  });

  it("refuses a wrong code, a malformed code and a code of another account", async () => {
    const t = recoverySetup();
    const { codes } = await t.userWithCodes("person@example.org");
    const other = await t.userWithCodes("other@example.org");
    const pending = await t.pendingSignIn("person@example.org");
    const redeem = (code: string) => t.ik.recoveryCodes.redeem({ pendingToken: pending }, { code });
    const invalid = { status: "failed", reason: "invalid" };
    expect(await redeem(firstOf(other.codes))).toEqual(invalid);
    expect(await redeem("0".repeat(24))).toEqual(invalid);
    expect(await redeem("short")).toEqual(invalid);
    expect(await redeem(`${firstOf(codes)}X`)).toEqual(invalid);
    expect(t.audit.ofType("recovery_code.redeem_failed").map((event) => event.reason)).toEqual([
      "wrong_code",
      "wrong_code",
      "malformed",
      "malformed",
    ]);
    // The other account's set is untouched.
    expect((await t.ik.recoveryCodes.status(other.accountId))?.remaining).toBe(10);
    expect((await redeem(firstOf(codes))).status).toBe("enrollment_granted");
  });

  it("refuses without a pending sign-in, and without codes", async () => {
    const t = recoverySetup();
    const { codes, accountId } = await t.userWithCodes("person@example.org");
    expect(
      await t.ik.recoveryCodes.redeem({ pendingToken: "not-a-token" }, { code: firstOf(codes) }),
    ).toEqual({ status: "failed", reason: "invalid" });
    // A full session is not a pending one.
    const full = await t.userWithCodes("second@example.org");
    expect(
      await t.ik.recoveryCodes.redeem({ pendingToken: full.token }, { code: firstOf(full.codes) }),
    ).toEqual({ status: "failed", reason: "invalid" });
    await t.ik.recoveryCodes.revoke(accountId);
    expect(
      await t.ik.recoveryCodes.redeem(
        { pendingToken: await t.pendingSignIn("person@example.org") },
        { code: firstOf(codes) },
      ),
    ).toEqual({ status: "failed", reason: "invalid" });
    expect(t.audit.ofType("recovery_code.redeem_failed").map((event) => event.reason)).toEqual([
      "no_session",
      "no_session",
      "no_codes",
    ]);
    await expect(
      t.ik.recoveryCodes.redeem({ token: "x" } as never, { code: firstOf(codes) }),
    ).rejects.toThrow(InvalidArgumentError);
  });

  it("locks after the configured failures, also for the right code; unlock lifts it", async () => {
    const t = recoverySetup();
    const { codes, accountId } = await t.userWithCodes("person@example.org");
    const pending = await t.pendingSignIn("person@example.org");
    const redeem = (code: string) => t.ik.recoveryCodes.redeem({ pendingToken: pending }, { code });
    for (let i = 0; i < testRecoveryCodeConfig.lockout.maxFailures; i += 1) {
      expect(await redeem("0".repeat(24))).toEqual({ status: "failed", reason: "invalid" });
    }
    expect(await redeem(firstOf(codes))).toEqual({ status: "failed", reason: "locked" });
    expect(t.audit.ofType("recovery_code.locked")).toEqual([
      expect.objectContaining({ accountId }),
    ]);
    // The locked attempt spent no code.
    expect((await t.ik.recoveryCodes.status(accountId))?.remaining).toBe(10);
    expect(await t.ik.accounts.unlock(accountId)).toBe(true);
    expect((await redeem(firstOf(codes))).status).toBe("enrollment_granted");
  });

  it("malformed input spends no attempt", async () => {
    const t = recoverySetup();
    const { codes } = await t.userWithCodes("person@example.org");
    const pending = await t.pendingSignIn("person@example.org");
    for (let i = 0; i < testRecoveryCodeConfig.lockout.maxFailures + 5; i += 1) {
      await t.ik.recoveryCodes.redeem({ pendingToken: pending }, { code: "nope" });
    }
    const redeemed = await t.ik.recoveryCodes.redeem(
      { pendingToken: pending },
      { code: firstOf(codes) },
    );
    expect(redeemed.status).toBe("enrollment_granted");
  });

  it("the enrollment token is no session, no step-up and no approval grant", async () => {
    // A full session as the grant: the token it yields still has none of the session's rights.
    const t = recoverySetup({ policy: emailFirstPolicy });
    const { codes } = await t.userWithCodes("person@example.org");
    t.clock.advanceSeconds(testConfig.emailOtp.resendCooldownSeconds);
    const session = await t.signIn("person@example.org");
    const redeemed = await t.ik.recoveryCodes.redeem(
      { sessionToken: session.token },
      { code: firstOf(codes) },
    );
    if (redeemed.status !== "enrollment_granted") throw new Error(redeemed.status);
    const token = redeemed.enrollmentToken;
    expect(await t.ik.sessions.validate(token)).toBeNull();
    expect(await t.ik.stepUp.startPasskey(token)).toEqual({
      status: "denied",
      reason: "no_session",
    });
    expect(await t.ik.totp.startEnrolment(token)).toEqual({
      status: "denied",
      reason: "no_session",
    });
    expect(await t.ik.recoveryCodes.generate(token)).toEqual({
      status: "denied",
      reason: "no_session",
    });
    expect(await t.ik.passkeys.startRegistration({ sessionToken: token })).toEqual({
      status: "denied",
      reason: "no_session",
    });
    expect(
      (await t.ik.approvals.start({ sessionToken: token, payloadHash: "a".repeat(64) })).status,
    ).toBe("denied");
    expect((await t.ik.passkeys.startRegistration({ enrollmentToken: token })).status).toBe("ok");
  });
});

describe("recovery codes: policy", () => {
  it("off: generate and redeem throw, and no code is spent", async () => {
    const t = recoverySetup();
    const { codes, token, accountId } = await t.userWithCodes("person@example.org");
    const pending = await t.pendingSignIn("person@example.org");
    t.policy.current = withMode("off");
    await expect(t.ik.recoveryCodes.generate(token)).rejects.toThrow(MethodNotAllowedError);
    await expect(
      t.ik.recoveryCodes.redeem({ pendingToken: pending }, { code: firstOf(codes) }),
    ).rejects.toThrow(MethodNotAllowedError);
    expect((await t.ik.recoveryCodes.status(accountId))?.remaining).toBe(10);
    t.policy.current = withMode("all");
    expect(
      (await t.ik.recoveryCodes.redeem({ pendingToken: pending }, { code: firstOf(codes) })).status,
    ).toBe("enrollment_granted");
  });

  it("non_privileged: a privileged account can neither generate nor redeem", async () => {
    const t = recoverySetup();
    // The account holds codes from before it became privileged.
    const admin = await t.userWithCodes("admin@example.org");
    const person = await t.userWithCodes("person@example.org");
    t.privileged.add("admin@example.org");
    t.policy.current = withMode("non_privileged");
    expect(await t.ik.recoveryCodes.generate(admin.token)).toEqual({
      status: "denied",
      reason: "not_allowed",
    });
    expect(
      await t.ik.recoveryCodes.redeem(
        { pendingToken: await t.pendingSignIn("admin@example.org") },
        { code: firstOf(admin.codes) },
      ),
    ).toEqual({ status: "failed", reason: "invalid" });
    expect(t.audit.ofType("recovery_code.redeem_failed").at(-1)).toMatchObject({
      reason: "not_allowed",
    });
    expect((await t.ik.recoveryCodes.status(admin.accountId))?.remaining).toBe(10);
    expect((await t.ik.recoveryCodes.generate(person.token)).status).toBe("ok");
  });
});

/** A TOTP-only account with codes; returns a session with a fresh TOTP step-up. */
async function totpUserWithCodes(t: ReturnType<typeof recoverySetup>) {
  const user = await t.signIn("person@example.org");
  const { secret } = await t.enrolTotp(user.token);
  t.clock.advanceSeconds(STEP);
  const stepped = await t.ik.stepUp.verifyTotp(user.token, { code: t.totpCode(secret) });
  if (stepped.status !== "granted") throw new Error(stepped.status);
  expect((await t.ik.recoveryCodes.generate(stepped.token)).status).toBe("ok");
  return { accountId: user.account.id, token: stepped.token };
}

describe("recovery codes: factor removal", () => {
  it("removing the last passkey deletes the codes", async () => {
    const t = recoverySetup();
    const user = await t.userWithCodes("person@example.org");
    const [passkey] = await t.ik.passkeys.list(user.accountId);
    if (!passkey) throw new Error("no passkey");
    expect(await t.ik.passkeys.remove(user.token, passkey.id)).toEqual({ status: "removed" });
    expect(await t.ik.recoveryCodes.status(user.accountId)).toBeNull();
    expect(t.audit.ofType("recovery_codes.revoked")).toEqual([
      expect.objectContaining({
        accountId: user.accountId,
        reason: "last_factor_removed",
        count: 10,
      }),
    ]);
  });

  it("an administrative revoke of the last passkey deletes the codes", async () => {
    const t = recoverySetup();
    const user = await t.userWithCodes("person@example.org");
    await t.enrolTotp(user.token);
    // A passkey is left: the codes stay.
    expect(await t.ik.totp.revoke(user.accountId)).toBe(true);
    expect((await t.ik.recoveryCodes.status(user.accountId))?.remaining).toBe(10);
    expect(await t.ik.passkeys.revoke(user.accountId, user.credentialId)).toBe(true);
    expect(await t.ik.recoveryCodes.status(user.accountId)).toBeNull();
  });

  it("an administrative revoke of the last TOTP factor deletes the codes", async () => {
    const t = recoverySetup();
    const user = await t.userWithCodes("person@example.org");
    await t.enrolTotp(user.token);
    const [passkey] = await t.ik.passkeys.list(user.accountId);
    if (!passkey) throw new Error("no passkey");
    // TOTP is left: the codes stay.
    expect(await t.ik.passkeys.revoke(user.accountId, passkey.id)).toBe(true);
    expect((await t.ik.recoveryCodes.status(user.accountId))?.remaining).toBe(10);
    expect(await t.ik.totp.revoke(user.accountId)).toBe(true);
    expect(await t.ik.recoveryCodes.status(user.accountId)).toBeNull();
  });

  it("a self-service TOTP removal deletes the codes of a TOTP-only account", async () => {
    const t = recoverySetup();
    const user = await totpUserWithCodes(t);
    expect(await t.ik.totp.remove(user.token)).toEqual({ status: "removed" });
    expect(await t.ik.recoveryCodes.status(user.accountId)).toBeNull();
  });

  it("a TOTP removal whose session revocation fails still deletes the codes", async () => {
    const { store, hooks } = hookedTotpStore();
    const t = recoverySetup({ store });
    const user = await totpUserWithCodes(t);
    hooks.failRevokeAll = 2;
    await expect(t.ik.totp.remove(user.token)).rejects.toThrow(SessionsNotRevokedError);
    expect(await t.ik.recoveryCodes.status(user.accountId)).toBeNull();
  });
});

describe("recovery codes: notify", () => {
  it("a throwing notify on redeem: the code is spent and the token never works", async () => {
    const t = recoverySetup();
    const { codes, accountId } = await t.userWithCodes("person@example.org");
    t.notifier.fail = true;
    const before = t.enrollmentTokens.length;
    await expect(
      t.ik.recoveryCodes.redeem(
        { pendingToken: await t.pendingSignIn("person@example.org") },
        { code: firstOf(codes) },
      ),
    ).rejects.toThrow(RecoveryCodeNotifyError);
    expect((await t.ik.recoveryCodes.status(accountId))?.remaining).toBe(9);
    const issued = t.enrollmentTokens.slice(before);
    expect(issued).toHaveLength(1);
    expect(await t.ik.passkeys.startRegistration({ enrollmentToken: issued[0] ?? "" })).toEqual({
      status: "denied",
      reason: "invalid_enrollment",
    });
    expect(t.audit.ofType("enrollment.revoked").at(-1)).toMatchObject({
      accountId,
      reason: "notify_failed",
    });
  });

  it("a throwing notify on generate: no codes are shown and none stay usable", async () => {
    const t = recoverySetup();
    const user = await t.userWithPasskey("person@example.org");
    const token = await t.passkeyStepUp(user.token);
    t.notifier.fail = true;
    await expect(t.ik.recoveryCodes.generate(token)).rejects.toThrow(RecoveryCodeNotifyError);
    expect(await t.ik.recoveryCodes.status(user.account.id)).toBeNull();
  });
});

describe("recovery codes: secrets", () => {
  it("no code and no digest appears in an audit event, a notice or an error", async () => {
    const t = recoverySetup();
    const { codes, token } = await t.userWithCodes("person@example.org");
    await t.ik.recoveryCodes.redeem(
      { pendingToken: await t.pendingSignIn("person@example.org") },
      { code: firstOf(codes) },
    );
    await t.ik.recoveryCodes.redeem(
      { pendingToken: await t.pendingSignIn("person@example.org") },
      { code: firstOf(codes) },
    );
    t.notifier.fail = true;
    const errors: unknown[] = [];
    await t.ik.recoveryCodes.generate(token).catch((error: unknown) => errors.push(error));
    expect(errors).toHaveLength(1);
    const secrets = [...codes, ...codes.map((code) => code.replaceAll("-", "")), ...t.codeDigests];
    expect(secrets.length).toBeGreaterThan(20);
    const published = JSON.stringify([
      t.audit.events,
      t.notices,
      errors.map((error) => (error instanceof Error ? [error.message, error.stack] : error)),
    ]);
    // The control: the scan finds a value that is in the text.
    expect(published).toContain("recovery_code.redeemed");
    for (const secret of secrets) expect(published).not.toContain(secret);
  });
});

describe("recovery codes: setup", () => {
  it("without the option every call throws NotConfiguredError, no table needed", async () => {
    const inner = createMemoryStore();
    const store: IdentkitStore = {
      ...inner,
      recoveryCodes: {
        replaceSet: () => Promise.reject(new Error("no such table")),
        consume: () => Promise.reject(new Error("no such table")),
        summary: () => Promise.reject(new Error("no such table")),
        deleteAllForAccount: () => Promise.reject(new Error("no such table")),
        deleteSet: () => Promise.reject(new Error("no such table")),
      },
    };
    const t = setup({ store });
    await expect(t.ik.recoveryCodes.status("x")).rejects.toThrow(NotConfiguredError);
    await expect(t.ik.recoveryCodes.generate("x")).rejects.toThrow(NotConfiguredError);
    const user = await t.userWithPasskey("person@example.org");
    const start = await t.ik.stepUp.startPasskey(user.token);
    if (start.status !== "ok") throw new Error("denied");
    const stepped = await t.ik.stepUp.finishPasskey(
      user.token,
      t.authenticator.assert(start.options),
    );
    if (stepped.status !== "granted") throw new Error(stepped.status);
    expect(await t.ik.passkeys.remove(stepped.token, user.credentialId)).toEqual({
      status: "removed",
    });
  });

  it("createIdentkit refuses the option without its config section, store member or notify", () => {
    expect(() =>
      createIdentkit({
        ...identkitOptions(),
        config: testConfig,
        recoveryCodes: { notify: () => undefined },
      }),
    ).toThrow(new NotConfiguredError("config.recoveryCodes"));
    const withoutMember = createMemoryStore();
    delete withoutMember.recoveryCodes;
    expect(() =>
      createIdentkit({
        ...identkitOptions(),
        store: withoutMember,
        recoveryCodes: { notify: () => undefined },
      }),
    ).toThrow(new NotConfiguredError("store.recoveryCodes"));
    expect(() => createIdentkit({ ...identkitOptions(), recoveryCodes: {} as never })).toThrow(
      InvalidArgumentError,
    );
    expect(() =>
      createIdentkit({ ...identkitOptions(), recoveryCodes: { notify: () => undefined } }),
    ).not.toThrow();
  });

  it("config bounds: count 1 to 20, length 23 to 32, token lifetime 60 to 3600 seconds", () => {
    expect(parsesRecoveryConfig({})).toBe(true);
    expect(parsesRecoveryConfig({ count: 1 })).toBe(true);
    expect(parsesRecoveryConfig({ count: 20 })).toBe(true);
    expect(parsesRecoveryConfig({ count: 0 })).toBe(false);
    expect(parsesRecoveryConfig({ count: 21 })).toBe(false);
    expect(parsesRecoveryConfig({ length: 23 })).toBe(true);
    expect(parsesRecoveryConfig({ length: 22 })).toBe(false);
    expect(parsesRecoveryConfig({ length: 32 })).toBe(true);
    expect(parsesRecoveryConfig({ length: 33 })).toBe(false);
    expect(parsesRecoveryConfig({ enrollmentTtlSeconds: 59 })).toBe(false);
    expect(parsesRecoveryConfig({ enrollmentTtlSeconds: 3601 })).toBe(false);
    expect(parsesRecoveryConfig({ extra: 1 })).toBe(false);
  });
});

/** The store with a `deleteAllForAccount` that throws while `failures.deleteAll` is above 0. */
function failingCodeCleanup(base: IdentkitStore = createMemoryStore()) {
  const codes = base.recoveryCodes;
  if (!codes) throw new Error("store has no recoveryCodes");
  const failures = { deleteAll: 0 };
  const store: IdentkitStore = {
    ...base,
    recoveryCodes: {
      ...codes,
      deleteAllForAccount: async (accountId) => {
        if (failures.deleteAll > 0) {
          failures.deleteAll -= 1;
          throw new Error("code store down");
        }
        return codes.deleteAllForAccount(accountId);
      },
    },
  };
  return { store, failures };
}

type RecoveryT = ReturnType<typeof recoverySetup>;

/** Redeems one code through a pending sign-in; returns the enrollment token. */
async function redeemToken(t: RecoveryT, email: string, codes: string[]) {
  const redeemed = await t.ik.recoveryCodes.redeem(
    { pendingToken: await t.pendingSignIn(email) },
    { code: firstOf(codes) },
  );
  if (redeemed.status !== "enrollment_granted") throw new Error(redeemed.status);
  return redeemed.enrollmentToken;
}

/** The registration start that an enrollment token allows: ok while it lives. */
const registrationStart = async (t: RecoveryT, enrollmentToken: string) =>
  (await t.ik.passkeys.startRegistration({ enrollmentToken })).status;

describe("recovery codes: lockdown ends enrollment tokens", () => {
  it("an administrative revoke ends the token that a code produced", async () => {
    const t = recoverySetup();
    const user = await t.userWithCodes("person@example.org");
    const token = await redeemToken(t, "person@example.org", user.codes);
    expect(await registrationStart(t, token)).toBe("ok");
    expect(await t.ik.recoveryCodes.revoke(user.accountId)).toBe(10);
    expect(await registrationStart(t, token)).toBe("denied");
    expect(t.audit.ofType("enrollment.revoked")).toEqual([
      expect.objectContaining({ accountId: user.accountId, reason: "recovery_codes_revoked" }),
    ]);
  });

  it("removing the last passkey ends the token that a code produced", async () => {
    const t = recoverySetup();
    const user = await t.userWithCodes("person@example.org");
    const token = await redeemToken(t, "person@example.org", user.codes);
    expect(await registrationStart(t, token)).toBe("ok");
    expect(await t.ik.passkeys.remove(user.token, user.credentialId)).toEqual({
      status: "removed",
    });
    expect(await registrationStart(t, token)).toBe("denied");
    expect(t.audit.ofType("enrollment.revoked")).toEqual([
      expect.objectContaining({ accountId: user.accountId, reason: "last_factor_removed" }),
    ]);
  });

  it("removing the last TOTP factor ends the token that a code produced", async () => {
    const t = recoverySetup();
    const user = await totpUserWithCodes(t);
    const redeemed = await t.ik.recoveryCodes.redeem(
      { pendingToken: await t.pendingSignIn("person@example.org") },
      { code: firstOf(await generatedCodes(t, user.token)) },
    );
    if (redeemed.status !== "enrollment_granted") throw new Error(redeemed.status);
    const token = redeemed.enrollmentToken;
    expect(await registrationStart(t, token)).toBe("ok");
    expect(await t.ik.totp.remove(user.token)).toEqual({ status: "removed" });
    expect(await registrationStart(t, token)).toBe("denied");
  });

  it("an administrative TOTP revoke ends the token, also while a passkey is left", async () => {
    const t = recoverySetup();
    const user = await t.userWithCodes("person@example.org");
    await t.enrolTotp(user.token);
    const token = await redeemToken(t, "person@example.org", user.codes);
    expect(await registrationStart(t, token)).toBe("ok");
    expect(await t.ik.totp.revoke(user.accountId)).toBe(true);
    expect(await registrationStart(t, token)).toBe("denied");
    expect(t.audit.ofType("enrollment.revoked")).toEqual([
      expect.objectContaining({ accountId: user.accountId, reason: "totp_revoked" }),
    ]);
    // The passkey is left, so the codes stay.
    expect((await t.ik.recoveryCodes.status(user.accountId))?.remaining).toBe(9);
  });
});

describe("recovery codes: totp.remove without a factor", () => {
  it("keeps an issued enrollment token for a session without a step-up", async () => {
    const t = recoverySetup();
    const user = await t.userWithCodes("person@example.org");
    expect(await t.ik.passkeys.remove(user.token, user.credentialId)).toEqual({
      status: "removed",
    });
    const issued = await t.ik.passkeys.issueEnrollmentToken(user.accountId);
    t.clock.advanceSeconds(testConfig.stepUp.validitySeconds + 1);
    expect(await t.ik.totp.remove(user.token)).toEqual({
      status: "denied",
      reason: "step_up_required",
    });
    expect(await registrationStart(t, issued.token)).toBe("ok");
  });
});

/** A fresh set for a session; the codes of the set. */
async function generatedCodes(t: RecoveryT, token: string) {
  const generated = await t.ik.recoveryCodes.generate(token);
  if (generated.status !== "ok") throw new Error(generated.reason);
  return generated.codes;
}

describe("recovery codes: codes never come back with a later factor", () => {
  it("codes that a failed cleanup left die when the next first passkey activates", async () => {
    const { store, failures } = failingCodeCleanup();
    const t = recoverySetup({ store });
    const user = await t.userWithCodes("person@example.org");
    failures.deleteAll = 1;
    await expect(t.ik.passkeys.remove(user.token, user.credentialId)).rejects.toThrow(
      "code store down",
    );
    // The cleanup failed: the codes of an account without a factor are still there.
    expect((await t.ik.recoveryCodes.status(user.accountId))?.remaining).toBe(10);
    const issued = await t.ik.passkeys.issueEnrollmentToken(user.accountId);
    const grant = { enrollmentToken: issued.token };
    const start = await t.ik.passkeys.startRegistration(grant);
    if (start.status !== "ok") throw new Error(start.reason);
    const finish = await t.ik.passkeys.finishRegistration(
      grant,
      t.authenticator.register(start.options),
    );
    expect(finish.status).toBe("registered");
    expect(await t.ik.recoveryCodes.status(user.accountId)).toBeNull();
    expect(t.audit.ofType("recovery_codes.revoked").at(-1)).toMatchObject({
      accountId: user.accountId,
      reason: "stale_before_first_factor",
      count: 10,
    });
  });

  it("codes that a failed cleanup left die when the next first TOTP factor activates", async () => {
    const { store, failures } = failingCodeCleanup();
    const t = recoverySetup({ store });
    const user = await totpUserWithCodes(t);
    failures.deleteAll = 1;
    await expect(t.ik.totp.remove(user.token)).rejects.toThrow("code store down");
    expect((await t.ik.recoveryCodes.status(user.accountId))?.remaining).toBe(10);
    await t.enrolTotp(user.token);
    expect(await t.ik.recoveryCodes.status(user.accountId)).toBeNull();
  });

  it("a codes set stays when the account has another active factor at the activation", async () => {
    const t = recoverySetup();
    const user = await t.userWithCodes("person@example.org");
    await t.enrolTotp(user.token);
    expect((await t.ik.recoveryCodes.status(user.accountId))?.remaining).toBe(10);
    expect(t.audit.ofType("recovery_codes.revoked")).toEqual([]);
  });

  it("a retried TOTP removal runs the cleanup that the first call lost", async () => {
    const { store, failures } = failingCodeCleanup();
    const t = recoverySetup({ store });
    const user = await totpUserWithCodes(t);
    failures.deleteAll = 1;
    await expect(t.ik.totp.remove(user.token)).rejects.toThrow("code store down");
    expect((await t.ik.recoveryCodes.status(user.accountId))?.remaining).toBe(10);
    expect(await t.ik.totp.remove(user.token)).toEqual({ status: "denied", reason: "not_found" });
    expect(await t.ik.recoveryCodes.status(user.accountId)).toBeNull();
  });

  it("a TOTP removal that lost the delete race still runs the cleanup", async () => {
    const base = createMemoryStore();
    const racing: IdentkitStore = {
      ...base,
      totp: {
        ...base.totp,
        // Another call removed the factor between the lookup and this delete.
        delete: async (id, accountId) => {
          await base.totp.delete(id, accountId);
          return false;
        },
      },
    };
    const t = recoverySetup({ store: racing });
    const user = await totpUserWithCodes(t);
    expect(await t.ik.totp.remove(user.token)).toEqual({ status: "denied", reason: "not_found" });
    expect(await t.ik.recoveryCodes.status(user.accountId)).toBeNull();
  });

  it("a TOTP removal whose revocation and cleanup both fail reports both errors", async () => {
    const { store: totpStore, hooks } = hookedTotpStore();
    const { store, failures } = failingCodeCleanup(totpStore);
    const t = recoverySetup({ store });
    const user = await totpUserWithCodes(t);
    hooks.failRevokeAll = 2;
    failures.deleteAll = 1;
    const error: unknown = await t.ik.totp.remove(user.token).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(SessionsNotRevokedError);
    const cause = (error as SessionsNotRevokedError).cause;
    expect(cause).toBeInstanceOf(AggregateError);
    expect((cause as AggregateError).errors.map((e: Error) => e.message)).toEqual([
      "store unavailable",
      "code store down",
    ]);
  });
});

const failSinkFor = (t: RecoveryT, type: string) => {
  const emit = t.audit.emit.bind(t.audit);
  t.audit.emit = (event) => {
    if (event.type === type) throw new Error("sink down");
    return emit(event);
  };
};

/** The messages of the errors in an `AggregateError`, in order. */
const aggregated = (error: unknown) => {
  expect(error).toBeInstanceOf(AggregateError);
  return (error as AggregateError).errors.map((e: Error) => e.message);
};

describe("recovery codes: a failing cleanup does not hide the audit error", () => {
  it("passkeys.remove throws both errors, the sink's first", async () => {
    const { store, failures } = failingCodeCleanup();
    const t = recoverySetup({ store });
    const user = await t.userWithCodes("person@example.org");
    failSinkFor(t, "passkey.removed");
    failures.deleteAll = 1;
    const error = await t.ik.passkeys.remove(user.token, user.credentialId).catch((e) => e);
    expect(aggregated(error)).toEqual(["sink down", "code store down"]);
    expect(failures.deleteAll).toBe(0);
  });

  it("totp.remove throws both errors, the sink's first", async () => {
    const { store, failures } = failingCodeCleanup();
    const t = recoverySetup({ store });
    const user = await totpUserWithCodes(t);
    failSinkFor(t, "totp.removed");
    failures.deleteAll = 1;
    const error = await t.ik.totp.remove(user.token).catch((e) => e);
    expect(aggregated(error)).toEqual(["sink down", "code store down"]);
    expect(failures.deleteAll).toBe(0);
  });

  it("a sink error alone is thrown as it is", async () => {
    const t = recoverySetup();
    const user = await totpUserWithCodes(t);
    failSinkFor(t, "totp.removed");
    await expect(t.ik.totp.remove(user.token)).rejects.toThrow("sink down");
    expect(await t.ik.recoveryCodes.status(user.accountId)).toBeNull();
  });
});

describe("recovery codes: lockdown errors", () => {
  it("two sink errors in recoveryCodes.revoke go up as the first sink error", async () => {
    const t = recoverySetup();
    const user = await t.userWithCodes("person@example.org");
    await redeemToken(t, "person@example.org", user.codes);
    const emit = t.audit.emit.bind(t.audit);
    t.audit.emit = (event) => {
      if (event.type === "recovery_codes.revoked") throw new Error("first sink error");
      if (event.type === "enrollment.revoked") throw new Error("second sink error");
      return emit(event);
    };
    const error = await t.ik.recoveryCodes.revoke(user.accountId).catch((e) => e);
    expect(error).not.toBeInstanceOf(AggregateError);
    expect((error as Error).message).toBe("first sink error");
  });

  it("a failing second token pass still records the deleted codes", async () => {
    const base = createMemoryStore();
    let passes = 0;
    const store: IdentkitStore = {
      ...base,
      enrollment: {
        ...base.enrollment,
        revokeAllForAccount: async (accountId, at) => {
          passes += 1;
          if (passes === 2) throw new Error("token store down");
          return base.enrollment.revokeAllForAccount(accountId, at);
        },
      },
    };
    const t = recoverySetup({ store });
    const user = await t.userWithCodes("person@example.org");
    passes = 0;
    await expect(t.ik.recoveryCodes.revoke(user.accountId)).rejects.toThrow("token store down");
    expect(t.audit.ofType("recovery_codes.revoked")).toEqual([
      expect.objectContaining({ accountId: user.accountId, count: 10 }),
    ]);
    expect(await t.ik.recoveryCodes.status(user.accountId)).toBeNull();
  });
});

/** The store whose code deletion throws `error` once after `arm()`. */
function codeCleanupThrowing(error: Error) {
  const base = createMemoryStore();
  const codes = base.recoveryCodes;
  if (!codes) throw new Error("store has no recoveryCodes");
  let armed = false;
  const store: IdentkitStore = {
    ...base,
    recoveryCodes: {
      ...codes,
      deleteAllForAccount: async (accountId) => {
        if (armed) {
          armed = false;
          throw error;
        }
        return codes.deleteAllForAccount(accountId);
      },
    },
  };
  return { store, arm: () => (armed = true) };
}

/** An audit sink that throws `error` on each of the next events of `types`, once per type. */
function failSinkWith(audit: RecordingAuditSink, error: Error, types: AuditEventType[]) {
  const emit = audit.emit.bind(audit);
  const pending = new Set<AuditEventType>(types);
  audit.emit = (event) => {
    if (pending.delete(event.type)) throw error;
    return emit(event);
  };
}

describe("recovery codes: an error object is never marked for another call", () => {
  it("an error object that failed a cleanup step is not marked for later calls", async () => {
    const shared = new Error("shared unavailable");
    const { store, arm } = codeCleanupThrowing(shared);
    const t = recoverySetup({ store });
    const user = await t.userWithCodes("person@example.org");
    arm();
    await expect(t.ik.passkeys.revoke(user.accountId, user.credentialId)).rejects.toBe(shared);
    const other = await t.signIn("other@example.org");
    failSinkWith(t.audit, shared, ["session.revoked", "account.disabled"]);
    await expect(t.ik.accounts.disable(other.account.id)).rejects.toBe(shared);
  });

  it("the same holds for an instance without the option", async () => {
    const shared = new Error("shared unavailable");
    const { store, arm } = codeCleanupThrowing(shared);
    const withOption = recoverySetup({ store });
    const user = await withOption.userWithCodes("person@example.org");
    arm();
    await expect(withOption.ik.passkeys.revoke(user.accountId, user.credentialId)).rejects.toBe(
      shared,
    );
    const plain = setup({});
    const other = await plain.signIn("other@example.org");
    failSinkWith(plain.audit, shared, ["session.revoked", "account.disabled"]);
    await expect(plain.ik.accounts.disable(other.account.id)).rejects.toBe(shared);
  });
});

describe("recovery codes: which failures aggregate", () => {
  it("a refused cleanup event and a failing second token pass throw both", async () => {
    const base = createMemoryStore();
    let passes = 0;
    const store: IdentkitStore = {
      ...base,
      enrollment: {
        ...base.enrollment,
        revokeAllForAccount: async (accountId, at) => {
          passes += 1;
          if (passes === 2) throw new Error("token store down");
          return base.enrollment.revokeAllForAccount(accountId, at);
        },
      },
    };
    const t = recoverySetup({ store });
    const user = await t.userWithCodes("person@example.org");
    passes = 0;
    failSinkWith(t.audit, new Error("sink down"), ["recovery_codes.revoked"]);
    const error = await t.ik.recoveryCodes.revoke(user.accountId).catch((e) => e);
    expect(aggregated(error)).toEqual(["sink down", "token store down"]);
  });

  it("a down sink on the cleanup's own events gives the first sink error", async () => {
    const t = recoverySetup();
    const user = await t.userWithCodes("person@example.org");
    const sink = new Error("sink down");
    failSinkWith(t.audit, sink, [
      "passkey.removed",
      "recovery_codes.revoked",
      "enrollment.revoked",
    ]);
    await expect(t.ik.passkeys.remove(user.token, user.credentialId)).rejects.toBe(sink);
  });
});
