import { randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  createAesGcmSealer,
  createMemoryStore,
  InvalidArgumentError,
  NotConfiguredError,
  TotpResealConflictError,
  type IdentkitStore,
  type SecretSealer,
} from "../src/index.js";
import { sealContext } from "../src/totp.js";
import { base32Encode } from "../src/totp-core.js";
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

/**
 * A memory store whose next `loseNext` compare-and-sets of a sealed secret lose to a concurrent
 * reseal: if `expected` is still stored, the competitor replaces it with a freshly sealed value
 * first. The call returns false either way.
 */
function losingResealStore() {
  const inner = createMemoryStore();
  const state = {
    loseNext: 0,
    competing: [] as string[],
    sealAgain: (_sealed: string): Promise<string> => {
      throw new Error("sealAgain is not set");
    },
  };
  const store: IdentkitStore = {
    ...inner,
    totp: {
      ...inner.totp,
      replaceSealedSecret: async (id, expected, next) => {
        if (state.loseNext > 0) {
          state.loseNext -= 1;
          const competing = await state.sealAgain(next);
          if (await inner.totp.replaceSealedSecret(id, expected, competing)) {
            state.competing.push(competing);
          }
          return false;
        }
        return inner.totp.replaceSealedSecret(id, expected, next);
      },
    },
  };
  return { store, state };
}

/** Lets the competitor of `losingResealStore` seal the account's TOTP secret again. */
function armCompetitor(
  t: T,
  state: ReturnType<typeof losingResealStore>["state"],
  factorId: string,
  accountId: string,
) {
  const context = sealContext(factorId, accountId);
  state.sealAgain = async (sealed) => t.sealer.seal(await t.sealer.open(sealed, context), context);
  return context;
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
    const { factorId, secret } = await t.enrolTotp(user.token);
    const context = armCompetitor(t, state, factorId, user.account.id);
    const before = (await t.store.totp.findActive(user.account.id))?.sealedSecret;

    state.loseNext = 2;
    expect(await t.ik.totp.reseal(user.account.id)).toBe(true);
    expect(state.loseNext).toBe(0);
    expect(t.audit.ofType("totp.resealed")).toHaveLength(1);
    const after = (await t.store.totp.findActive(user.account.id))?.sealedSecret ?? "";
    expect(after).not.toBe(before);
    expect(state.competing).toHaveLength(2);
    expect(state.competing).not.toContain(after);
    expect(base32Encode(await t.sealer.open(after, context))).toBe(secret);
  });

  it("error: a compare-and-set lost on every attempt throws totp_reseal_conflict", async () => {
    const { store, state } = losingResealStore();
    const t = setup({ store });
    const user = await t.signIn("person@example.org");
    const { factorId } = await t.enrolTotp(user.token);
    armCompetitor(t, state, factorId, user.account.id);

    state.loseNext = 3;
    const error = await t.ik.totp.reseal(user.account.id).catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(TotpResealConflictError);
    expect((error as TotpResealConflictError).code).toBe("totp_reseal_conflict");
    expect((error as TotpResealConflictError).accountId).toBe(user.account.id);
    expect(t.audit.ofType("totp.resealed")).toHaveLength(0);
  });
});
