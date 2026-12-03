/**
 * Store contract of `recoveryCodes`, run by `runStoreContract` against every built-in store.
 */
import { describe, expect, it } from "vitest";
import type { IdentkitStore, RecoveryCodeRecord } from "../src/storage/types.js";

const T0 = new Date("2030-01-01T00:00:00.000Z");
const T1 = new Date("2030-01-01T00:05:00.000Z");
let seq = 0;
const uid = (prefix: string) =>
  `${prefix}-${process.pid}-${(seq += 1)}-${Math.random().toString(36).slice(2, 8)}`;

function recoveryCodesOf(store: IdentkitStore) {
  if (!store.recoveryCodes) throw new Error("store has no recoveryCodes");
  return store.recoveryCodes;
}

async function withAccount(store: IdentkitStore): Promise<string> {
  const id = uid("acc");
  await store.accounts.insert({
    id,
    email: `${uid("a")}@example.org`,
    webauthnUserId: uid("wu"),
    status: "active",
    createdAt: T0,
    personKeyDigest: null,
    assuranceLevel: null,
    identityVerifiedAt: null,
  });
  return id;
}

function codeSet(accountId: string, size: number): RecoveryCodeRecord[] {
  const setId = uid("set");
  return Array.from({ length: size }, () => ({
    id: uid("rc"),
    accountId,
    setId,
    codeDigest: uid("digest"),
    createdAt: T0,
    usedAt: null,
  }));
}

export function runRecoveryCodeStoreContract(
  factory: () => Promise<IdentkitStore> | IdentkitStore,
) {
  describe("recovery codes", () => {
    it("a set round trip: summary, single use, per account", async () => {
      const store = await factory();
      const codes = recoveryCodesOf(store);
      const a = await withAccount(store);
      const b = await withAccount(store);
      expect(await codes.summary(a)).toBeNull();
      const set = codeSet(a, 3);
      expect(await codes.replaceSet(a, set)).toBe(0);
      expect(await codes.summary(a)).toEqual({
        setId: set[0]?.setId,
        createdAt: T0,
        total: 3,
        unused: 3,
      });
      const [first, second] = set;
      if (!first || !second) throw new Error("set too small");
      expect(await codes.consume(b, first.codeDigest, T1)).toBeNull();
      expect(await codes.consume(a, first.codeDigest, T1)).toEqual({
        id: first.id,
        setId: first.setId,
      });
      expect(await codes.consume(a, first.codeDigest, T1)).toBeNull();
      expect(await codes.consume(a, uid("unknown"), T1)).toBeNull();
      expect((await codes.summary(a))?.unused).toBe(2);
      expect(await codes.summary(b)).toBeNull();
      expect(await codes.consume(a, second.codeDigest, T1)).not.toBeNull();
      expect(await codes.summary(a)).toMatchObject({ total: 3, unused: 1 });
    });

    it("replaceSet deletes the earlier set, used codes included, and counts them", async () => {
      const store = await factory();
      const codes = recoveryCodesOf(store);
      const a = await withAccount(store);
      const b = await withAccount(store);
      const earlier = codeSet(a, 2);
      const other = codeSet(b, 2);
      await codes.replaceSet(a, earlier);
      await codes.replaceSet(b, other);
      await codes.consume(a, earlier[0]?.codeDigest ?? "", T1);
      const next = codeSet(a, 4);
      expect(await codes.replaceSet(a, next)).toBe(2);
      expect(await codes.consume(a, earlier[1]?.codeDigest ?? "", T1)).toBeNull();
      expect(await codes.summary(a)).toEqual({
        setId: next[0]?.setId,
        createdAt: T0,
        total: 4,
        unused: 4,
      });
      expect((await codes.summary(b))?.total).toBe(2);
    });

    it("deleteAllForAccount deletes only that account's codes", async () => {
      const store = await factory();
      const codes = recoveryCodesOf(store);
      const a = await withAccount(store);
      const b = await withAccount(store);
      await codes.replaceSet(a, codeSet(a, 3));
      await codes.replaceSet(b, codeSet(b, 2));
      expect(await codes.deleteAllForAccount(a)).toBe(3);
      expect(await codes.deleteAllForAccount(a)).toBe(0);
      expect(await codes.summary(a)).toBeNull();
      expect((await codes.summary(b))?.total).toBe(2);
    });

    it("deleteSet deletes the codes of that set only", async () => {
      const store = await factory();
      const codes = recoveryCodesOf(store);
      const a = await withAccount(store);
      const b = await withAccount(store);
      const setA = codeSet(a, 3);
      const setB = codeSet(b, 2);
      await codes.replaceSet(a, setA);
      await codes.replaceSet(b, setB);
      const setIdA = setA[0]?.setId ?? "";
      // A set id of another set, and a set id of another account, delete nothing.
      expect(await codes.deleteSet(a, "no-such-set")).toBe(0);
      expect(await codes.deleteSet(a, setB[0]?.setId ?? "")).toBe(0);
      expect((await codes.summary(a))?.total).toBe(3);
      expect(await codes.deleteSet(a, setIdA)).toBe(3);
      expect(await codes.deleteSet(a, setIdA)).toBe(0);
      expect(await codes.summary(a)).toBeNull();
      expect((await codes.summary(b))?.total).toBe(2);
    });

    it("of 20 concurrent consumes of one code, exactly one gets it", async () => {
      const store = await factory();
      const codes = recoveryCodesOf(store);
      const a = await withAccount(store);
      const set = codeSet(a, 2);
      await codes.replaceSet(a, set);
      const digest = set[0]?.codeDigest ?? "";
      const results = await Promise.all(
        Array.from({ length: 20 }, () => codes.consume(a, digest, T1)),
      );
      expect(results.filter((r) => r !== null)).toHaveLength(1);
      expect((await codes.summary(a))?.unused).toBe(1);
    });

    it("concurrent consumes of distinct codes all succeed", async () => {
      const store = await factory();
      const codes = recoveryCodesOf(store);
      const a = await withAccount(store);
      const set = codeSet(a, 5);
      await codes.replaceSet(a, set);
      const results = await Promise.all(set.map((code) => codes.consume(a, code.codeDigest, T1)));
      expect(results.every((r) => r !== null)).toBe(true);
      expect((await codes.summary(a))?.unused).toBe(0);
    });

    it("concurrent replaceSet calls leave exactly one set", async () => {
      const store = await factory();
      const codes = recoveryCodesOf(store);
      const a = await withAccount(store);
      const sets = Array.from({ length: 5 }, () => codeSet(a, 3));
      await Promise.all(sets.map((set) => codes.replaceSet(a, set)));
      const summary = await codes.summary(a);
      expect(summary?.total).toBe(3);
      const kept = sets.filter((set) => set[0]?.setId === summary?.setId);
      expect(kept).toHaveLength(1);
      const usable = await Promise.all(
        sets.flat().map((code) => codes.consume(a, code.codeDigest, T1)),
      );
      expect(usable.filter((r) => r !== null)).toHaveLength(3);
    });

    it("a consume during a replaceSet spends a code of one set only", async () => {
      const store = await factory();
      const codes = recoveryCodesOf(store);
      const a = await withAccount(store);
      const earlier = codeSet(a, 2);
      await codes.replaceSet(a, earlier);
      const next = codeSet(a, 2);
      const [consumed] = await Promise.all([
        codes.consume(a, earlier[0]?.codeDigest ?? "", T1),
        codes.replaceSet(a, next),
      ]);
      // Either order is valid; the new set is whole in both.
      expect(consumed === null || consumed.setId === earlier[0]?.setId).toBe(true);
      expect(await codes.summary(a)).toMatchObject({ setId: next[0]?.setId, unused: 2 });
    });
  });
}
