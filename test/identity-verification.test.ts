import { describe, expect, it } from "vitest";
import {
  createHmacHasher,
  createIdentkit,
  createMemoryStore,
  NotConfiguredError,
} from "../src/index.js";
import type { IdentkitStore } from "../src/storage/types.js";
import {
  createRecordingAuditSink,
  createRecordingMailSender,
  createTestSealer,
} from "../src/testing/index.js";
import { emailFirstPolicy, setup, testConfig } from "./helpers.js";

/** A memory store whose next `linkPerson` or `finalize` call throws once. */
function failingVerificationStore() {
  const inner = createMemoryStore();
  const fail = { linkPerson: false, finalize: false };
  const store: IdentkitStore = {
    ...inner,
    accounts: {
      ...inner.accounts,
      linkPerson: async (...args) => {
        if (fail.linkPerson) {
          fail.linkPerson = false;
          throw new Error("connection reset");
        }
        return inner.accounts.linkPerson(...args);
      },
    },
    verifications: {
      ...inner.verifications,
      finalize: async (...args) => {
        if (fail.finalize) {
          fail.finalize = false;
          throw new Error("connection reset");
        }
        return inner.verifications.finalize(...args);
      },
    },
  };
  return { store, fail };
}

describe("identity verification", () => {
  it("succeeds through a callback and links the person to the account", async () => {
    const t = setup({ idv: { outcome: "succeed", assuranceLevel: "high", personKey: "person-1" } });
    const user = await t.signIn("person@example.org");
    const started = await t.ik.identityVerification.start({ accountId: user.account.id });
    expect(started.redirectUrl).toMatch(/^https:\/\/verification\.example\//);
    const reference = t.idv.references()[0] ?? "";
    const result = await t.ik.identityVerification.handleCallback(t.idv.callbackFor(reference));
    expect(result).toMatchObject({ status: "verified", assuranceLevel: "high" });
    expect(result.evidenceReference).toContain("evidence-");
    const account = await t.ik.accounts.get(user.account.id);
    expect(account).toMatchObject({ identityVerified: true, assuranceLevel: "high" });
    expect(t.audit.ofType("identity_verification.completed")).toHaveLength(1);
    expect(JSON.stringify(t.audit.events)).not.toContain("person-1");
  });

  it("records a failure", async () => {
    const t = setup({ idv: { outcome: "fail" } });
    const user = await t.signIn("person@example.org");
    const { verificationId } = await t.ik.identityVerification.start({
      accountId: user.account.id,
    });
    expect(await t.ik.identityVerification.refresh(verificationId)).toMatchObject({
      status: "failed",
      failureReason: "document_rejected",
    });
    expect((await t.ik.accounts.get(user.account.id))?.identityVerified).toBe(false);
  });

  it("expires when the vendor does not answer in time", async () => {
    const t = setup({ idv: { outcome: "time_out" } });
    const user = await t.signIn("person@example.org");
    const { verificationId } = await t.ik.identityVerification.start({
      accountId: user.account.id,
    });
    expect((await t.ik.identityVerification.refresh(verificationId))?.status).toBe("pending");
    t.clock.advanceSeconds(testConfig.identityVerification.timeoutSeconds);
    expect(await t.ik.identityVerification.refresh(verificationId)).toMatchObject({
      status: "expired",
      failureReason: "timeout",
    });
    // A late success does not change a final state.
    t.idv.setOutcome(t.idv.references()[0] ?? "", "succeed");
    expect((await t.ik.identityVerification.refresh(verificationId))?.status).toBe("expired");
  });

  it("one account per person: the same person cannot be linked to a second account", async () => {
    const t = setup({ idv: { outcome: "succeed", personKey: "same-person" } });
    const first = await t.signIn("first@example.org");
    const second = await t.signIn("second@example.org");
    const a = await t.ik.identityVerification.start({ accountId: first.account.id });
    expect((await t.ik.identityVerification.refresh(a.verificationId))?.status).toBe("verified");
    const b = await t.ik.identityVerification.start({ accountId: second.account.id });
    expect(await t.ik.identityVerification.refresh(b.verificationId)).toMatchObject({
      status: "conflict",
      failureReason: "person_linked_elsewhere",
    });
    expect((await t.ik.accounts.get(second.account.id))?.identityVerified).toBe(false);
    expect(t.audit.ofType("identity_verification.person_conflict")).toHaveLength(1);
  });

  it("an account linked to one person cannot be relinked to another person", async () => {
    let n = 0;
    const t = setup({ idv: { outcome: "succeed", personKey: () => `person-${(n += 1)}` } });
    const user = await t.signIn("person@example.org");
    const a = await t.ik.identityVerification.start({ accountId: user.account.id });
    expect((await t.ik.identityVerification.refresh(a.verificationId))?.status).toBe("verified");
    const b = await t.ik.identityVerification.start({ accountId: user.account.id });
    expect(await t.ik.identityVerification.refresh(b.verificationId)).toMatchObject({
      status: "conflict",
      failureReason: "account_has_other_person",
    });
  });

  it("a success for an account disabled meanwhile fails and links no person", async () => {
    const t = setup({ idv: { outcome: "succeed", personKey: "person-1" } });
    const user = await t.signIn("person@example.org");
    const { verificationId } = await t.ik.identityVerification.start({
      accountId: user.account.id,
    });
    await t.ik.accounts.disable(user.account.id);
    expect(await t.ik.identityVerification.refresh(verificationId)).toMatchObject({
      status: "failed",
      failureReason: "account_disabled",
    });
    await t.store.accounts.setStatus(user.account.id, "active");
    expect((await t.ik.accounts.get(user.account.id))?.identityVerified).toBe(false);
    expect(t.audit.ofType("identity_verification.failed")).toEqual([
      expect.objectContaining({ verificationId, reason: "account_disabled" }),
    ]);
    expect(t.audit.ofType("identity_verification.completed")).toHaveLength(0);
  });

  it("a retry for an account disabled meanwhile fails and links no person", async () => {
    const { store, fail } = failingVerificationStore();
    const t = setup({ store, idv: { outcome: "succeed", personKey: "person-1" } });
    const user = await t.signIn("person@example.org");
    const { verificationId } = await t.ik.identityVerification.start({
      accountId: user.account.id,
    });
    fail.linkPerson = true;
    await expect(t.ik.identityVerification.refresh(verificationId)).rejects.toThrow(
      "connection reset",
    );
    await t.ik.accounts.disable(user.account.id);
    expect(await t.ik.identityVerification.refresh(verificationId)).toMatchObject({
      status: "failed",
      failureReason: "account_disabled",
    });
    await store.accounts.setStatus(user.account.id, "active");
    expect((await t.ik.accounts.get(user.account.id))?.identityVerified).toBe(false);
  });

  it("a success for an account that is gone ends failed with no_account", async () => {
    const inner = createMemoryStore();
    let gone = false;
    const store: IdentkitStore = {
      ...inner,
      accounts: {
        ...inner.accounts,
        findById: async (id) => (gone ? null : inner.accounts.findById(id)),
      },
    };
    const t = setup({ store, idv: { outcome: "succeed", personKey: "person-1" } });
    const user = await t.signIn("person@example.org");
    const { verificationId } = await t.ik.identityVerification.start({
      accountId: user.account.id,
    });
    gone = true;
    expect(await t.ik.identityVerification.refresh(verificationId)).toMatchObject({
      status: "failed",
      failureReason: "no_account",
    });
    expect(t.audit.ofType("identity_verification.failed")).toEqual([
      expect.objectContaining({ verificationId, reason: "no_account" }),
    ]);
    expect(t.audit.ofType("identity_verification.completed")).toHaveLength(0);
  });

  it("a retry after an unfinished link ends verified, also for a disabled account", async () => {
    const { store, fail } = failingVerificationStore();
    const t = setup({ store, idv: { outcome: "succeed", personKey: "person-1" } });
    const user = await t.signIn("person@example.org");
    const { verificationId } = await t.ik.identityVerification.start({
      accountId: user.account.id,
    });
    fail.finalize = true;
    await expect(t.ik.identityVerification.refresh(verificationId)).rejects.toThrow(
      "connection reset",
    );
    await t.ik.accounts.disable(user.account.id);
    expect((await t.ik.identityVerification.refresh(verificationId))?.status).toBe("verified");
    expect(t.audit.ofType("identity_verification.completed")).toEqual([
      expect.objectContaining({ verificationId }),
    ]);
    expect(t.audit.ofType("identity_verification.failed")).toHaveLength(0);
  });

  it("a success without a person key fails and links no person", async () => {
    for (const personKey of ["", "   "]) {
      const t = setup({ idv: { outcome: "succeed", personKey } });
      const user = await t.signIn("person@example.org");
      const { verificationId } = await t.ik.identityVerification.start({
        accountId: user.account.id,
      });
      expect(await t.ik.identityVerification.refresh(verificationId), personKey).toMatchObject({
        status: "failed",
        failureReason: "invalid_person_key",
      });
      expect((await t.ik.accounts.get(user.account.id))?.identityVerified, personKey).toBe(false);
      expect(t.audit.ofType("identity_verification.failed"), personKey).toHaveLength(1);
    }
  });

  it("rejects a callback with a wrong signature", async () => {
    const t = setup();
    const user = await t.signIn("person@example.org");
    await t.ik.identityVerification.start({ accountId: user.account.id });
    const reference = t.idv.references()[0] ?? "";
    await expect(
      t.ik.identityVerification.handleCallback({ vendorReference: reference, signature: "forged" }),
    ).rejects.toThrow("callback signature invalid");
  });

  it("throws a clear error without an adapter", async () => {
    const ik = createIdentkit({
      config: testConfig,
      store: createMemoryStore(),
      hasher: createHmacHasher(new Uint8Array(32).fill(7)),
      mail: createRecordingMailSender(),
      audit: createRecordingAuditSink(),
      policy: emailFirstPolicy,
      sealer: createTestSealer(),
      isPrivilegedAccount: () => false,
    });
    const created = await ik.accounts.create({ email: "person@example.org" });
    if (created.status !== "created") throw new Error("not created");
    await expect(
      ik.identityVerification.start({ accountId: created.account.id }),
    ).rejects.toBeInstanceOf(NotConfiguredError);
  });
});
