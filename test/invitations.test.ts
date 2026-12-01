import { describe, expect, it } from "vitest";
import {
  createHmacHasher,
  createIdentkit,
  createMemoryStore,
  InvalidArgumentError,
  InvitationChangedError,
  NotConfiguredError,
} from "../src/index.js";
import {
  createRecordingAuditSink,
  createRecordingMailSender,
  createTestSealer,
} from "../src/testing/index.js";
import { emailFirstPolicy, setup, testConfig, tracingStore } from "./helpers.js";
import {
  hookedInvitationStore,
  invitationSetup,
  newAddress,
  withWrongSecret,
} from "./invitation-helpers.js";

const HOUR = 3600;
const ids = (views: { id: string }[]) => views.map((v) => v.id);
const DAY = 86_400;

describe("invitations: configuration", () => {
  it("every call throws NotConfiguredError without the option", async () => {
    const { ik } = setup();
    await expect(ik.invitations.create({ email: newAddress() })).rejects.toThrow(
      NotConfiguredError,
    );
    await expect(ik.invitations.accept({ token: "x" })).rejects.toThrow(NotConfiguredError);
  });

  it("createIdentkit refuses a store or sender without invitation support", () => {
    const base = {
      config: testConfig,
      hasher: createHmacHasher(new Uint8Array(32).fill(7)),
      audit: createRecordingAuditSink(),
      policy: emailFirstPolicy,
      isPrivilegedAccount: () => false,
      sealer: createTestSealer(),
      invitations: {},
    };
    const { invitations: _, ...storeWithout } = createMemoryStore();
    expect(() =>
      createIdentkit({ ...base, store: storeWithout, mail: createRecordingMailSender() }),
    ).toThrow("not configured: store.invitations");
    const recording = createRecordingMailSender();
    const mailWithout = {
      sendCode: (message: Parameters<typeof recording.sendCode>[0]) => recording.sendCode(message),
    };
    expect(() =>
      createIdentkit({ ...base, store: createMemoryStore(), mail: mailWithout }),
    ).toThrow("not configured: mail.sendInvitation");
    const { windowCounts: ___, ...noCounts } = createMemoryStore();
    expect(() =>
      createIdentkit({
        ...base,
        store: noCounts,
        mail: createRecordingMailSender(),
        sendLimits: { perClient: null },
      }),
    ).toThrow("not configured: store.windowCounts");
    expect(() =>
      createIdentkit({
        ...base,
        store: noCounts,
        mail: createRecordingMailSender(),
        sendLimits: { perClient: null, invitationsPerLimitKey: null, invitationsPerRef: null },
      }),
    ).not.toThrow();
  });

  it("createIdentkit refuses invalid options", () => {
    for (const invitations of [
      { ttlSeconds: 60 },
      { ttlSeconds: 31 * DAY },
      { existingAccounts: "attach" },
      { resendCooldownSeconds: 0 },
      { retentionDays: 0 },
      { onAccepted: "yes" },
      { unknown: true },
    ]) {
      expect(() => setup({ invitations: invitations as never })).toThrow(InvalidArgumentError);
    }
  });
});

describe("invitations: create", () => {
  it("creates an open invitation and mails its token once", async () => {
    const t = invitationSetup();
    const email = newAddress();
    const created = await t.ik.invitations.create({ email, displayName: "Ada", ref: "team-1" });
    expect(created).toMatchObject({
      status: "created",
      invitation: { email, displayName: "Ada", ref: "team-1", status: "open" },
    });
    expect(t.mail.invitations).toHaveLength(1);
    const sent = t.mail.invitations[0];
    expect(sent?.to).toBe(email);
    expect(sent?.token).toMatch(/^[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}$/);
    expect(sent?.expiresAt).toEqual(new Date(t.clock.now().getTime() + 7 * DAY * 1000));
    expect(t.audit.events.map((e) => e.type)).toEqual(["invitation.created", "invitation.sent"]);
  });

  it("refuse: create answers account_exists for an address with an account", async () => {
    const t = invitationSetup();
    const email = newAddress();
    const { account } = await t.signIn(email);
    expect(await t.ik.invitations.create({ email })).toEqual({
      status: "account_exists",
      accountId: account.id,
    });
    expect(t.mail.invitations).toHaveLength(0);
  });

  it("create throws InvitationChangedError if the open invitation ends on both tries", async () => {
    const { store, hooks } = hookedInvitationStore();
    const t = invitationSetup({ store });
    const email = newAddress();
    hooks.rivalOnInsert = true;
    const created = t.ik.invitations.create({ email });
    await expect(created).rejects.toThrow(InvitationChangedError);
    await expect(created).rejects.toMatchObject({ code: "invitation_changed" });
    hooks.rivalOnInsert = false;
    expect(await t.ik.invitations.list({ email })).toEqual([]);
    expect(t.mail.invitations).toHaveLength(0);
    expect(t.audit.ofType("invitation.created")).toHaveLength(0);
  });

  it("refuse: create answers that end in account_exists count against the limit", async () => {
    const t = invitationSetup({
      sendLimits: { invitationsPerLimitKey: { max: 2, windowSeconds: 3600 } },
    });
    const limitKey = "inviter-1";
    for (let i = 0; i < 2; i += 1) {
      const { account } = await t.signIn(newAddress());
      expect(await t.ik.invitations.create({ email: account.email, limitKey })).toMatchObject({
        status: "account_exists",
      });
    }
    const { account } = await t.signIn(newAddress());
    expect(await t.ik.invitations.create({ email: account.email, limitKey })).toEqual({
      status: "rate_limited",
      retryAfterSeconds: 3600,
    });
    expect(t.audit.ofType("invitation.send_refused")).toEqual([
      expect.objectContaining({ reason: "limit_key_limit" }),
    ]);
  });

  it("sign_in_required: create invites an address with an account", async () => {
    const t = invitationSetup({ invitations: { existingAccounts: "sign_in_required" } });
    const email = newAddress();
    await t.signIn(email);
    expect(await t.ik.invitations.create({ email })).toMatchObject({ status: "created" });
  });

  it("a second invitation for one address and ref answers already_open, no mail", async () => {
    const t = invitationSetup();
    const { invitation, email } = await t.invite(newAddress(), { ref: "team-1" });
    expect(await t.ik.invitations.create({ email: email.toUpperCase(), ref: "team-1" })).toEqual({
      status: "already_open",
      invitation,
    });
    expect(await t.ik.invitations.create({ email, ref: "team-2" })).toMatchObject({
      status: "created",
    });
    expect(t.mail.invitations).toHaveLength(2);
  });

  it("an expired invitation is replaced by a new one and ends with reason replaced", async () => {
    const t = invitationSetup();
    const first = await t.invite();
    t.clock.advanceSeconds(7 * DAY);
    const second = await t.invite(first.email);
    expect(await t.ik.invitations.get(first.invitation.id)).toMatchObject({
      status: "ended",
      endReason: "replaced",
    });
    expect(t.audit.ofType("invitation.ended")).toEqual([
      expect.objectContaining({ invitationId: first.invitation.id, reason: "replaced" }),
    ]);
    expect(second.invitation.status).toBe("open");
  });

  it("a throwing sender fails create and leaves the invitation open for resend", async () => {
    const t = invitationSetup();
    t.mail.sendInvitation = () => Promise.reject(new Error("mail down"));
    const email = newAddress();
    await expect(t.ik.invitations.create({ email })).rejects.toThrow("mail down");
    const [open] = await t.ik.invitations.list({ email });
    expect(open).toMatchObject({ status: "open", lastSentAt: t.clock.now() });
    expect(t.audit.ofType("invitation.sent")).toHaveLength(0);
  });

  it("create checks its input before any read", async () => {
    const { store, calls } = tracingStore();
    const t = invitationSetup({ store });
    for (const input of [
      { email: "not an address" },
      { email: newAddress(), displayName: "" },
      { email: newAddress(), ref: "has space" },
      { email: newAddress(), ref: "x".repeat(129) },
      { email: newAddress(), limitKey: "" },
      { email: newAddress(), limitKey: "x".repeat(257) },
    ]) {
      await expect(t.ik.invitations.create(input)).rejects.toThrow();
    }
    expect(calls).toEqual([]);
  });
});

describe("invitations: inspect", () => {
  it("inspect shows an open invitation and writes nothing", async () => {
    const { store, calls } = tracingStore();
    const t = invitationSetup({ store });
    const { invitation, token, email } = await t.invite(newAddress(), { displayName: "Ada" });
    calls.length = 0;
    const events = t.audit.events.length;
    expect(await t.ik.invitations.inspect(token)).toEqual({
      status: "open",
      invitationId: invitation.id,
      email,
      displayName: "Ada",
      expiresAt: invitation.expiresAt,
    });
    expect(calls).toEqual(["invitations.findById"]);
    expect(t.audit.events).toHaveLength(events);
    expect(await t.ik.invitations.accept({ token })).toMatchObject({ status: "signed_in" });
  });

  it("inspect with a right id and a wrong secret answers invalid and writes nothing", async () => {
    const { store, calls } = tracingStore();
    const t = invitationSetup({ store });
    const { token } = await t.invite();
    calls.length = 0;
    expect(await t.ik.invitations.inspect(withWrongSecret(token))).toEqual({ status: "invalid" });
    expect(await t.ik.invitations.inspect("not a token")).toEqual({ status: "invalid" });
    expect(calls).toEqual(["invitations.findById"]);
  });

  it("inspect answers invalid for an expired, accepted or revoked invitation", async () => {
    const t = invitationSetup();
    const expired = await t.invite();
    const revoked = await t.invite();
    const accepted = await t.invite();
    expect(await t.ik.invitations.revoke(revoked.invitation.id)).toBe(true);
    await t.ik.invitations.accept({ token: accepted.token });
    t.clock.advanceSeconds(7 * DAY);
    for (const { token } of [expired, revoked, accepted]) {
      expect(await t.ik.invitations.inspect(token)).toEqual({ status: "invalid" });
    }
  });
});

describe("invitations: send limits", () => {
  it("the 51st invitation of one limitKey is rate_limited and sends no mail", async () => {
    const t = invitationSetup();
    for (let i = 0; i < 50; i += 1) {
      expect(
        await t.ik.invitations.create({ email: newAddress(), limitKey: "inviter-1" }),
      ).toMatchObject({ status: "created" });
    }
    expect(await t.ik.invitations.create({ email: newAddress(), limitKey: "inviter-1" })).toEqual({
      status: "rate_limited",
      retryAfterSeconds: HOUR,
    });
    expect(t.mail.invitations).toHaveLength(50);
    expect(t.audit.ofType("invitation.send_refused")).toEqual([
      expect.objectContaining({ reason: "limit_key_limit" }),
    ]);
    expect(
      await t.ik.invitations.create({ email: newAddress(), limitKey: "inviter-2" }),
    ).toMatchObject({ status: "created" });
  });

  it("one ref at its limit does not block another ref", async () => {
    const t = invitationSetup({
      sendLimits: { invitationsPerRef: { max: 2, windowSeconds: HOUR } },
    });
    await t.invite(newAddress(), { ref: "tenant-a" });
    await t.invite(newAddress(), { ref: "tenant-a" });
    expect(await t.ik.invitations.create({ email: newAddress(), ref: "tenant-a" })).toMatchObject({
      status: "rate_limited",
    });
    expect(t.audit.ofType("invitation.send_refused")).toEqual([
      expect.objectContaining({ reason: "ref_limit" }),
    ]);
    await t.invite(newAddress(), { ref: "tenant-b" });
  });

  it("invitations without ref are not limited by invitationsPerRef", async () => {
    const t = invitationSetup({
      sendLimits: { invitationsPerRef: { max: 1, windowSeconds: HOUR } },
    });
    for (let i = 0; i < 3; i += 1) await t.invite();
    expect(t.mail.invitations).toHaveLength(3);
  });

  it("the deployment cap refuses every invitation once full", async () => {
    const t = invitationSetup({
      sendLimits: { invitationsCap: { max: 2, windowSeconds: HOUR } },
    });
    await t.invite(newAddress(), { ref: "a", limitKey: "x" });
    await t.invite(newAddress(), { ref: "b", limitKey: "y" });
    expect(await t.ik.invitations.create({ email: newAddress(), ref: "c" })).toMatchObject({
      status: "rate_limited",
    });
    expect(t.audit.ofType("invitation.send_refused")).toEqual([
      expect.objectContaining({ reason: "invitations_limit" }),
    ]);
  });

  it("the store holds no limit key or ref in a counter key", async () => {
    const store = createMemoryStore();
    const counts = store.windowCounts;
    if (!counts) throw new Error("store has no windowCounts");
    const keys: string[] = [];
    store.windowCounts = {
      ...counts,
      reserve: (entries) => {
        keys.push(...entries.map((entry) => entry.key));
        return counts.reserve(entries);
      },
    };
    const t = invitationSetup({
      store,
      sendLimits: { invitationsCap: { max: 9, windowSeconds: 60 } },
    });
    await t.invite(newAddress(), { ref: "tenant-secret-ref", limitKey: "inviter-secret-id" });
    expect(keys).toHaveLength(3);
    expect(keys[0]).toMatch(/^mail:invite-key:[0-9a-f]{64}$/);
    expect(keys[1]).toMatch(/^mail:invite-ref:[0-9a-f]{64}$/);
    expect(keys[2]).toBe("mail:invitations");
    expect(keys.join(" ")).not.toMatch(/secret/);
  });
});

describe("invitations: resend", () => {
  it("resend inside the cooldown answers cooldown; later the old link stops working", async () => {
    const t = invitationSetup();
    const { invitation, token } = await t.invite();
    expect(await t.ik.invitations.resend(invitation.id)).toEqual({
      status: "cooldown",
      retryAfterSeconds: 60,
    });
    t.clock.advanceSeconds(60);
    const resent = await t.ik.invitations.resend(invitation.id);
    expect(resent).toMatchObject({ status: "sent", invitation: { status: "open" } });
    const fresh = t.mail.invitations.at(-1)?.token ?? "";
    expect(fresh).not.toBe(token);
    expect(fresh.split(".")[0]).toBe(invitation.id);
    expect(await t.ik.invitations.inspect(token)).toEqual({ status: "invalid" });
    expect(await t.ik.invitations.inspect(fresh)).toMatchObject({ status: "open" });
    expect(t.audit.ofType("invitation.sent").map((e) => e.reason)).toEqual(["created", "resent"]);
  });

  it("resend of an expired invitation gives a new lifetime", async () => {
    const t = invitationSetup();
    const { invitation } = await t.invite();
    t.clock.advanceSeconds(8 * DAY);
    expect((await t.ik.invitations.get(invitation.id))?.status).toBe("expired");
    const resent = await t.ik.invitations.resend(invitation.id);
    expect(resent).toMatchObject({
      status: "sent",
      invitation: {
        status: "open",
        expiresAt: new Date(t.clock.now().getTime() + 7 * DAY * 1000),
      },
    });
    const token = t.mail.invitations.at(-1)?.token ?? "";
    expect(await t.ik.invitations.accept({ token })).toMatchObject({ status: "signed_in" });
  });

  it("the loser of two concurrent resends sends nothing", async () => {
    const t = invitationSetup();
    const { invitation } = await t.invite();
    t.clock.advanceSeconds(60);
    const results = await Promise.all([
      t.ik.invitations.resend(invitation.id),
      t.ik.invitations.resend(invitation.id),
    ]);
    expect(results.map((r) => r.status).toSorted()).toEqual(["cooldown", "sent"]);
    expect(t.mail.invitations).toHaveLength(2);
  });

  it("a resend that loses to a revoke answers not_open and sends nothing", async () => {
    const { store, hooks } = hookedInvitationStore();
    const t = invitationSetup({ store });
    const { invitation } = await t.invite();
    t.clock.advanceSeconds(60);
    hooks.beforeReplaceToken = async () => {
      await t.ik.invitations.revoke(invitation.id);
    };
    expect(await t.ik.invitations.resend(invitation.id)).toEqual({ status: "not_open" });
    expect(t.mail.invitations).toHaveLength(1);
    expect(t.audit.ofType("invitation.send_refused")).toHaveLength(0);
  });

  it("resend of an accepted, revoked or unknown invitation answers not_open", async () => {
    const t = invitationSetup();
    const accepted = await t.invite();
    const revoked = await t.invite();
    await t.ik.invitations.accept({ token: accepted.token });
    await t.ik.invitations.revoke(revoked.invitation.id);
    t.clock.advanceSeconds(60);
    for (const id of [accepted.invitation.id, revoked.invitation.id, "unknown-id"]) {
      expect(await t.ik.invitations.resend(id)).toEqual({ status: "not_open" });
    }
  });

  it("resend counts against the limits of its limitKey and ref", async () => {
    const t = invitationSetup({
      sendLimits: { invitationsPerLimitKey: { max: 1, windowSeconds: HOUR } },
    });
    const { invitation } = await t.invite(newAddress(), { limitKey: "inviter-1" });
    t.clock.advanceSeconds(60);
    expect(await t.ik.invitations.resend(invitation.id, { limitKey: "inviter-1" })).toMatchObject({
      status: "rate_limited",
    });
    expect(t.audit.ofType("invitation.send_refused")).toEqual([
      expect.objectContaining({ invitationId: invitation.id, reason: "limit_key_limit" }),
    ]);
  });
});

describe("invitations: administration", () => {
  it("revoke ends an open invitation once and its token then fails", async () => {
    const t = invitationSetup();
    const { invitation, token } = await t.invite();
    expect(await t.ik.invitations.revoke(invitation.id)).toBe(true);
    expect(await t.ik.invitations.revoke(invitation.id)).toBe(false);
    expect(t.audit.ofType("invitation.ended")).toEqual([
      expect.objectContaining({ invitationId: invitation.id, reason: "revoked" }),
    ]);
    expect(await t.ik.invitations.accept({ token })).toEqual({
      status: "failed",
      reason: "invalid",
    });
  });

  it("list finds open invitations by ref and by address, and ended ones on request", async () => {
    const t = invitationSetup();
    const a = await t.invite(newAddress(), { ref: "team-1" });
    t.clock.advanceSeconds(1);
    const b = await t.invite(newAddress(), { ref: "team-1" });
    const c = await t.invite(newAddress(), { ref: "team-2" });
    await t.ik.invitations.revoke(b.invitation.id);
    expect(ids(await t.ik.invitations.list({ ref: "team-1" }))).toEqual([a.invitation.id]);
    expect(ids(await t.ik.invitations.list({ ref: "team-1", includeEnded: true }))).toEqual([
      a.invitation.id,
      b.invitation.id,
    ]);
    expect(ids(await t.ik.invitations.list({ email: c.email.toUpperCase() }))).toEqual([
      c.invitation.id,
    ]);
    expect(ids(await t.ik.invitations.list({ limit: 1 }))).toEqual([a.invitation.id]);
    await expect(t.ik.invitations.list({ limit: 1001 })).rejects.toThrow(InvalidArgumentError);
  });

  it("purge deletes invitations ended retentionDays ago, not open ones", async () => {
    const t = invitationSetup({ invitations: { retentionDays: 1 } });
    const ended = await t.invite();
    const open = await t.invite();
    await t.ik.invitations.revoke(ended.invitation.id);
    t.clock.advanceSeconds(DAY - 1);
    expect(await t.ik.invitations.purge()).toBe(0);
    t.clock.advanceSeconds(1);
    expect(await t.ik.invitations.purge()).toBe(1);
    expect(await t.ik.invitations.get(ended.invitation.id)).toBeNull();
    expect(await t.ik.invitations.get(open.invitation.id)).toMatchObject({ status: "open" });
  });

  it("audit events never contain the invitation token, address, name or ref", async () => {
    const t = invitationSetup();
    const email = newAddress();
    const { token, invitation } = await t.invite(email, {
      displayName: "Display Person",
      ref: "secret-tenant-ref",
      limitKey: "inviter",
    });
    await t.ik.invitations.inspect(token);
    await t.ik.invitations.accept({ token: withWrongSecret(token) });
    await t.ik.invitations.accept({ token });
    t.clock.advanceSeconds(60);
    await t.ik.invitations.resend(invitation.id);
    const [, secret] = token.split(".");
    const text = JSON.stringify(t.audit.events);
    for (const forbidden of [secret ?? token, email, "Display Person", "secret-tenant-ref"]) {
      expect(text).not.toContain(forbidden);
    }
    expect(text).toContain(invitation.id);
  });
});
