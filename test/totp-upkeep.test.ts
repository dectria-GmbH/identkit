import { randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  createAesGcmSealer,
  createMemoryStore,
  IdentkitError,
  InvalidArgumentError,
  NotConfiguredError,
  type IdentkitStore,
  type SecretSealer,
} from "../src/index.js";
import { setup, STEP, testConfig } from "./helpers.js";

const TTL = testConfig.totp.enrolmentTtlSeconds;
const GRACE = 300;

type T = ReturnType<typeof setup>;

/** Starts a TOTP enrolment for a new account and never confirms it. */
async function abandonEnrolment(t: T, email: string) {
  const user = await t.signIn(email);
  const start = await t.ik.totp.startEnrolment(user.token);
  if (start.status !== "ok") throw new Error(start.reason);
  return { user, start };
}

/** A memory store whose next `loseNext` compare-and-sets of a sealed secret lose. */
function losingResealStore() {
  const inner = createMemoryStore();
  const state = { loseNext: 0 };
  const store: IdentkitStore = {
    ...inner,
    totp: {
      ...inner.totp,
      replaceSealedSecret: async (...args) => {
        if (state.loseNext > 0) {
          state.loseNext -= 1;
          return false;
        }
        return inner.totp.replaceSealedSecret(...args);
      },
    },
  };
  return { store, state };
}

describe("totp.purge", () => {
  it("deletes a pending enrolment five minutes after it expired, never an active factor", async () => {
    const t = setup();
    const { start } = await abandonEnrolment(t, "pending@example.org");
    const enrolled = await t.signIn("enrolled@example.org");
    const { factorId } = await t.enrolTotp(enrolled.token);

    t.clock.advanceSeconds(TTL + GRACE);
    expect(await t.ik.totp.purge()).toBe(0);
    expect((await t.store.totp.findPending(start.factorId))?.id).toBe(start.factorId);

    t.clock.advanceSeconds(1);
    expect(await t.ik.totp.purge()).toBe(1);
    expect(await t.ik.totp.purge()).toBe(0);
    expect(await t.store.totp.findPending(start.factorId)).toBeNull();
    expect((await t.ik.totp.get(enrolled.account.id))?.id).toBe(factorId);
  });

  it("deletes at most limit enrolments and refuses an invalid limit", async () => {
    const t = setup();
    for (const name of ["a", "b", "c"]) await abandonEnrolment(t, `${name}@example.org`);
    t.clock.advanceSeconds(TTL + GRACE + 1);
    expect(await t.ik.totp.purge({ limit: 2 })).toBe(2);
    expect(await t.ik.totp.purge({ limit: 2 })).toBe(1);
    for (const limit of [0, 10_001, 1.5, "2"]) {
      await expect(t.ik.totp.purge({ limit: limit as number })).rejects.toThrow(
        InvalidArgumentError,
      );
    }
    await expect(t.ik.totp.purge("all" as never)).rejects.toThrow(InvalidArgumentError);
  });

  it("error: a store without totp.purgePending still enrols, and purge names the gap", async () => {
    const memory = createMemoryStore();
    // The totp member as a store of 0.9.0 writes it.
    const inner = memory.totp;
    const totp: IdentkitStore["totp"] = {
      insert: (factor) => inner.insert(factor),
      findPending: (id) => inner.findPending(id),
      findActive: (accountId) => inner.findActive(accountId),
      activate: (id, accountId, step, at) => inner.activate(id, accountId, step, at),
      recordStep: (id, accountId, step, at) => inner.recordStep(id, accountId, step, at),
      delete: (id, accountId) => inner.delete(id, accountId),
      deleteAllForAccount: (accountId) => inner.deleteAllForAccount(accountId),
      replaceSealedSecret: (id, expected, next) => inner.replaceSealedSecret(id, expected, next),
    };
    const t = setup({ store: { ...memory, totp } });
    const user = await t.signIn("person@example.org");
    expect((await t.enrolTotp(user.token)).factorId).toBeTruthy();
    await expect(t.ik.totp.purge()).rejects.toThrow(
      new NotConfiguredError("store.totp.purgePending"),
    );
  });
});

describe("totp.reseal", () => {
  it("rule: key rotation completes - after the enrolment lifetime, reseal and purge leave no value of the old key", async () => {
    const oldKey = randomBytes(32);
    const nextKey = randomBytes(32);
    let current: SecretSealer = createAesGcmSealer({ keys: { old: oldKey }, activeKeyId: "old" });
    const sealer: SecretSealer = {
      seal: (plaintext, context) => current.seal(plaintext, context),
      open: (sealed, context) => current.open(sealed, context),
    };
    const t = setup({ sealer });
    const enrolled = await t.signIn("enrolled@example.org");
    const { secret } = await t.enrolTotp(enrolled.token);
    const { start } = await abandonEnrolment(t, "pending@example.org");
    expect((await t.store.totp.findPending(start.factorId))?.sealedSecret).toMatch(/^v1\.old\./);

    // The steps of "Secret storage and rotation" in the README.
    current = createAesGcmSealer({ keys: { old: oldKey, next: nextKey }, activeKeyId: "next" });
    t.clock.advanceSeconds(TTL + GRACE + 1);
    expect(await t.ik.totp.reseal(enrolled.account.id)).toBe(true);
    expect(await t.ik.totp.purge()).toBe(1);
    expect((await t.store.totp.findActive(enrolled.account.id))?.sealedSecret).toMatch(
      /^v1\.next\./,
    );
    expect(await t.store.totp.findPending(start.factorId)).toBeNull();

    current = createAesGcmSealer({ keys: { next: nextKey }, activeKeyId: "next" });
    const again = await t.signIn("enrolled@example.org");
    t.clock.advanceSeconds(STEP);
    expect((await t.ik.stepUp.verifyTotp(again.token, { code: t.totpCode(secret) })).status).toBe(
      "granted",
    );
  });

  it("a lost compare-and-set reads again, so false means only that no factor is active", async () => {
    const { store, state } = losingResealStore();
    const t = setup({ store });
    const user = await t.signIn("person@example.org");
    expect(await t.ik.totp.reseal(user.account.id)).toBe(false);
    await t.enrolTotp(user.token);

    state.loseNext = 2;
    expect(await t.ik.totp.reseal(user.account.id)).toBe(true);
    expect(t.audit.ofType("totp.resealed")).toHaveLength(1);
  });

  it("error: a compare-and-set lost on every attempt throws totp_reseal_conflict", async () => {
    const { store, state } = losingResealStore();
    const t = setup({ store });
    const user = await t.signIn("person@example.org");
    await t.enrolTotp(user.token);

    state.loseNext = 3;
    const error = await t.ik.totp.reseal(user.account.id).catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(IdentkitError);
    expect((error as IdentkitError).code).toBe("totp_reseal_conflict");
    expect(t.audit.ofType("totp.resealed")).toHaveLength(0);
  });
});
