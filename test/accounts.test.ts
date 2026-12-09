import { describe, expect, it } from "vitest";
import { newAccountRecord } from "../src/accounts.js";
import { AllSessionsRevokedHookError, createMemoryStore } from "../src/index.js";
import type { IdentkitStore, ThrottleRule } from "../src/storage/types.js";
import { windowStartAt } from "../src/clock.js";
import { attemptBudgetKey, lockoutKey } from "../src/otp-keys.js";
import { totpEnrolmentThrottleKey, totpThrottleKey } from "../src/throttle-keys.js";
import { setup } from "./helpers.js";

/** Small limits, so a few calls reach the consecutive limit. */
const rule: ThrottleRule = {
  maxFailures: 100,
  windowSeconds: 900,
  maxConsecutiveFailures: 3,
  lockSeconds: 900,
  maxLockSeconds: 900,
};

type Setup = ReturnType<typeof setup>;

/** Every throttle key that `accounts.unlock` must clear for the account and its address. */
async function accountKeys(t: Setup, accountId: string, email: string) {
  const addressDigest = await t.hasher.digest("address", email);
  const client = (key: string) => t.hasher.digest("otp-client-key", key);
  return {
    "otp:sign_in client a": lockoutKey("sign_in", addressDigest, await client("198.51.100.1")),
    "otp:sign_in client b": lockoutKey("sign_in", addressDigest, await client("198.51.100.2")),
    "otp:sign_in flow of an earlier release": lockoutKey("sign_in", addressDigest, null),
    "otp:step_up": lockoutKey("step_up", addressDigest, null),
    totp: totpThrottleKey(accountId),
    "totp-enrolment": totpEnrolmentThrottleKey(accountId),
  };
}

/** Counts failures until the consecutive limit locks the key. */
async function lock(store: IdentkitStore, key: string, at: Date) {
  for (let i = 0; i < rule.maxConsecutiveFailures; i += 1) {
    expect((await store.throttle.reserve(key, at, rule)).allowed).toBe(true);
  }
  expect((await store.throttle.reserve(key, at, rule)).lockedNow).toBe(true);
}

/** True if the key allows `maxConsecutiveFailures` attempts in a row, as after a success. */
async function countsCleared(store: IdentkitStore, key: string, at: Date) {
  if ((await store.throttle.peek(key, at)) !== null) return false;
  for (let i = 0; i < rule.maxConsecutiveFailures; i += 1) {
    if (!(await store.throttle.reserve(key, at, rule)).allowed) return false;
  }
  return true;
}

/** Fills the attempt budget of both purposes; returns a check that each is still full. */
async function fillBudgets(t: Setup, email: string) {
  const addressDigest = await t.hasher.digest("address", email);
  const keys = [
    attemptBudgetKey("sign_in", addressDigest),
    attemptBudgetKey("step_up", addressDigest),
  ];
  const windowStart = windowStartAt(t.clock.now(), 86_400);
  for (const key of keys) {
    await t.store.windowCounts.reserve([{ key, windowStart, max: 1 }]);
  }
  return async () => {
    const counts = await Promise.all(keys.map((key) => t.store.windowCounts.get(key)));
    return counts.map((count) => count?.count ?? 0);
  };
}

async function createAccount(t: Setup, email: string) {
  const created = await t.ik.accounts.create({ email });
  if (created.status !== "created") throw new Error("not created");
  return created.account;
}

describe("accounts.unlock", () => {
  it("clears the running lock of every key: sign-in, step-up, TOTP and enrolment", async () => {
    const t = setup();
    const account = await createAccount(t, "person@example.org");
    const keys = await accountKeys(t, account.id, account.email);
    const other = await createAccount(t, "other@example.org");
    const otherKeys = await accountKeys(t, other.id, other.email);
    for (const key of [...Object.values(keys), ...Object.values(otherKeys)]) {
      await lock(t.store, key, t.clock.now());
    }
    const budgets = await fillBudgets(t, account.email);
    const otherBudgets = await fillBudgets(t, other.email);
    expect(await t.ik.accounts.unlock(account.id)).toBe(true);
    expect(await budgets(), "attempt budgets").toEqual([0, 0]);
    expect(await otherBudgets(), "other attempt budgets").toEqual([1, 1]);
    for (const [name, key] of Object.entries(keys)) {
      expect(await countsCleared(t.store, key, t.clock.now()), name).toBe(true);
    }
    for (const [name, key] of Object.entries(otherKeys)) {
      expect(await t.store.throttle.peek(key, t.clock.now()), `other ${name}`).not.toBeNull();
    }
  });

  it("clears the consecutive count also after the lock ended", async () => {
    const t = setup();
    const account = await createAccount(t, "person@example.org");
    const keys = await accountKeys(t, account.id, account.email);
    for (const key of Object.values(keys)) await lock(t.store, key, t.clock.now());
    // The lock ended, but the count is still at the limit: the next two attempts would lock.
    t.clock.advanceSeconds(rule.lockSeconds);
    for (const key of Object.values(keys)) {
      expect(await t.store.throttle.peek(key, t.clock.now())).toBeNull();
    }
    expect(await t.ik.accounts.unlock(account.id)).toBe(true);
    for (const [name, key] of Object.entries(keys)) {
      expect(await countsCleared(t.store, key, t.clock.now()), name).toBe(true);
    }
  });

  it("normalizes a stored address that was written outside identkit", async () => {
    const t = setup();
    const record = newAccountRecord(" Person@Example.org", t.clock.now());
    expect(await t.store.accounts.insert(record)).toBe("inserted");
    // A code request normalizes the address, so the lock sits on the normalized digest.
    const keys = await accountKeys(t, record.id, "person@example.org");
    await lock(t.store, keys["otp:sign_in client a"], t.clock.now());
    expect(await t.ik.accounts.unlock(record.id)).toBe(true);
    expect(await countsCleared(t.store, keys["otp:sign_in client a"], t.clock.now())).toBe(true);
  });

  it("writes lockout.released before the resets, so a reset that fails part-way leaves its record", async () => {
    const inner = createMemoryStore();
    // Number of resets that pass before the next one throws; null: none throws.
    let failAfter: number | null = null;
    const store: IdentkitStore = {
      ...inner,
      throttle: {
        ...inner.throttle,
        reset: async (key) => {
          if (failAfter !== null) {
            if (failAfter === 0) {
              failAfter = null;
              throw new Error("connection reset");
            }
            failAfter -= 1;
          }
          return inner.throttle.reset(key);
        },
      },
    };
    const t = setup({ store });
    const account = await createAccount(t, "person@example.org");
    const keys = await accountKeys(t, account.id, account.email);
    for (const key of Object.values(keys)) await lock(store, key, t.clock.now());

    // The sign-in locks (by prefix) and the step-up lock are lifted, then the TOTP reset fails.
    failAfter = 1;
    await expect(t.ik.accounts.unlock(account.id)).rejects.toThrow("connection reset");
    expect(await inner.throttle.peek(keys["otp:sign_in client a"], t.clock.now())).toBeNull();
    expect(await inner.throttle.peek(keys["otp:step_up"], t.clock.now())).toBeNull();
    expect(await inner.throttle.peek(keys.totp, t.clock.now())).not.toBeNull();
    expect(t.audit.ofType("lockout.released")).toMatchObject([
      { accountId: account.id, reason: "administrative" },
    ]);

    // A retry completes the unlock and records it again.
    expect(await t.ik.accounts.unlock(account.id)).toBe(true);
    expect(t.audit.ofType("lockout.released")).toHaveLength(2);
    for (const [name, key] of Object.entries(keys)) {
      expect(await countsCleared(inner, key, t.clock.now()), name).toBe(true);
    }

    // unlockAddress writes its event first too.
    failAfter = 0;
    await expect(t.ik.accounts.unlockAddress(account.email)).rejects.toThrow("connection reset");
    expect(t.audit.ofType("lockout.released")).toHaveLength(3);
  });

  it("keeps every lock when the audit sink refuses lockout.released", async () => {
    const t = setup();
    const account = await createAccount(t, "person@example.org");
    const keys = await accountKeys(t, account.id, account.email);
    for (const key of Object.values(keys)) await lock(t.store, key, t.clock.now());
    const budgets = await fillBudgets(t, account.email);

    const recording = t.audit;
    const emit = (event: Parameters<typeof recording.emit>[0]) => recording.events.push(event);
    t.audit.emit = (event) => {
      if (event.type === "lockout.released") throw new Error("audit sink down");
      emit(event);
    };
    await expect(t.ik.accounts.unlock(account.id)).rejects.toThrow("audit sink down");
    await expect(t.ik.accounts.unlockAddress(account.email)).rejects.toThrow("audit sink down");
    for (const [name, key] of Object.entries(keys)) {
      expect(await t.store.throttle.peek(key, t.clock.now()), name).not.toBeNull();
    }
    expect(await budgets(), "attempt budgets").toEqual([1, 1]);
  });
});

/** A memory store whose enrollment token revocation throws while its flag is on. */
function brokenEnrollmentStore() {
  const memory = createMemoryStore();
  const broken = { enrollment: true };
  const store: IdentkitStore = {
    ...memory,
    enrollment: {
      ...memory.enrollment,
      revokeAllForAccount: (...args) =>
        broken.enrollment
          ? Promise.reject(new Error("no such table: identkit_enrollment_tokens"))
          : memory.enrollment.revokeAllForAccount(...args),
    },
  };
  return { store, broken };
}

describe("accounts.disable revokes passkey enrollment tokens", () => {
  it("disable revokes the open token and records it; a re-enable brings none back", async () => {
    const t = setup();
    const user = await t.signIn("disable-enrollment@example.org");
    const { token } = await t.ik.passkeys.issueEnrollmentToken(user.account.id);
    await t.ik.accounts.disable(user.account.id);
    expect(t.audit.ofType("enrollment.revoked")).toEqual([
      expect.objectContaining({ accountId: user.account.id, reason: "account_disabled" }),
    ]);
    await t.store.accounts.setStatus(user.account.id, "active");
    expect(await t.ik.passkeys.startRegistration({ enrollmentToken: token })).toEqual({
      status: "denied",
      reason: "invalid_enrollment",
    });
  });

  it("records no enrollment.revoked for an account without an open token", async () => {
    const t = setup();
    const user = await t.signIn("no-enrollment@example.org");
    await t.ik.accounts.disable(user.account.id);
    expect(t.audit.ofType("enrollment.revoked")).toHaveLength(0);
  });

  it("a failing enrollment store still revokes the sessions; its error goes up; a retry revokes the token", async () => {
    const { store, broken } = brokenEnrollmentStore();
    const t = setup({ store });
    const user = await t.signIn("broken-enrollment@example.org");
    const { token } = await t.ik.passkeys.issueEnrollmentToken(user.account.id);
    await expect(t.ik.accounts.disable(user.account.id)).rejects.toThrow(
      "no such table: identkit_enrollment_tokens",
    );
    expect(await t.ik.sessions.validate(user.token)).toBeNull();
    expect(t.audit.ofType("account.disabled")).toHaveLength(1);
    broken.enrollment = false;
    await t.ik.accounts.disable(user.account.id);
    expect(t.audit.ofType("enrollment.revoked").map((e) => e.reason)).toEqual(["account_disabled"]);
    await store.accounts.setStatus(user.account.id, "active");
    expect(await t.ik.passkeys.startRegistration({ enrollmentToken: token })).toEqual({
      status: "denied",
      reason: "invalid_enrollment",
    });
  });

  it("rule: hook error wins - it carries the enrollment store error, and the message names the retry", async () => {
    const hookDown = new Error("hook down");
    const { store } = brokenEnrollmentStore();
    const t = setup({
      store,
      onAllSessionsRevoked: () => {
        throw hookDown;
      },
    });
    const user = await t.signIn("hook-enrollment@example.org");
    await t.ik.passkeys.issueEnrollmentToken(user.account.id);
    const error = await t.ik.accounts.disable(user.account.id).then(
      () => null,
      (caught: unknown) => caught,
    );
    expect(error).toBeInstanceOf(AllSessionsRevokedHookError);
    const hookError = error as AllSessionsRevokedHookError;
    expect(hookError.cause).toBe(hookDown);
    expect(hookError.enrollmentRevocationError).toEqual(
      new Error("no such table: identkit_enrollment_tokens"),
    );
    expect(hookError.message).toBe(
      "onAllSessionsRevoked failed after the revocation, and the revocation of the enrollment " +
        "tokens failed (no such table: identkit_enrollment_tokens); call accounts.disable again",
    );
  });
});
