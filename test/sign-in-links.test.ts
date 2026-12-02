import { describe, expect, it } from "vitest";
import { windowStartAt } from "../src/clock.js";
import { attemptBudgetKey, lockoutKey } from "../src/otp-keys.js";
import {
  createHmacHasher,
  createIdentkit,
  createMemoryStore,
  InvalidArgumentError,
  NotConfiguredError,
  type SignInPolicy,
} from "../src/index.js";
import type { IdentkitStore } from "../src/storage/types.js";
import {
  createRecordingAuditSink,
  createRecordingMailSender,
  createTestSealer,
} from "../src/testing/index.js";
import {
  budgetConfig,
  emailFirstPolicy,
  setup,
  testConfig,
  tracingStore,
  type SetupOptions,
  CLIENT,
} from "./helpers.js";
import { invitationSetup, newAddress, withWrongSecret } from "./invitation-helpers.js";

const TOKEN = /^[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}$/;
const COOLDOWN = testConfig.emailOtp.resendCooldownSeconds;

/** `setup` with sign-in links on, plus a helper that requests a link and returns its token. */
function linkSetup(options: SetupOptions = {}) {
  const t = setup({ signInLinks: {}, ...options });
  async function linkFor(email: string) {
    const requested = await t.ik.emailSignIn.requestLink({ email, clientKey: CLIENT });
    if (requested.status !== "sent") throw new Error(`not sent: ${requested.status}`);
    const sent = t.mail.links.at(-1);
    if (!sent || sent.to !== email) throw new Error("no link mail");
    return { token: sent.token, requested };
  }
  return { ...t, linkFor };
}

/** A memory store whose `otp.reserveAttempt` waits until `count` calls arrived. */
function reserveBarrier(count: number): IdentkitStore {
  const inner = createMemoryStore();
  const waiting: (() => void)[] = [];
  return {
    ...inner,
    otp: {
      ...inner.otp,
      reserveAttempt: async (...args) => {
        const arrived = new Promise<void>((resolve) => waiting.push(resolve));
        if (waiting.length >= count) for (const release of waiting.splice(0)) release();
        await arrived;
        return inner.otp.reserveAttempt(...args);
      },
    },
  };
}

/** A memory store whose `otp.consume` always answers false, as after a lost race. */
function consumeLoses(): IdentkitStore {
  const inner = createMemoryStore();
  return { ...inner, otp: { ...inner.otp, consume: () => Promise.resolve(false) } };
}

const failedInvalid = { status: "failed", reason: "invalid" };

describe("sign-in links: configuration", () => {
  it("every link call throws NotConfiguredError without the option", async () => {
    const { ik } = setup();
    await expect(
      ik.emailSignIn.requestLink({ email: newAddress(), clientKey: CLIENT }),
    ).rejects.toThrow(NotConfiguredError);
    await expect(ik.emailSignIn.inspectLink("x")).rejects.toThrow(NotConfiguredError);
    await expect(ik.emailSignIn.redeemLink({ token: "x" })).rejects.toThrow(NotConfiguredError);
  });

  it("createIdentkit refuses a sender without sendSignInLink and invalid options", () => {
    const recording = createRecordingMailSender();
    expect(() =>
      createIdentkit({
        config: testConfig,
        hasher: createHmacHasher(new Uint8Array(32).fill(7)),
        audit: createRecordingAuditSink(),
        policy: emailFirstPolicy,
        isPrivilegedAccount: () => false,
        sealer: createTestSealer(),
        store: createMemoryStore(),
        mail: { sendCode: (message) => recording.sendCode(message) },
        signInLinks: {},
      }),
    ).toThrow("not configured: mail.sendSignInLink");
    for (const signInLinks of [{ ttlSeconds: 59 }, { ttlSeconds: 601 }, { other: 1 }]) {
      expect(() => setup({ signInLinks })).toThrow(InvalidArgumentError);
    }
  });

  it("link calls throw MethodNotAllowedError if the policy does not allow e-mail", async () => {
    const t = linkSetup();
    const { token } = await t.linkFor(newAddress());
    t.policy.current = { ...emailFirstPolicy, signInMethods: ["passkey"] };
    await expect(
      t.ik.emailSignIn.requestLink({ email: newAddress(), clientKey: CLIENT }),
    ).rejects.toThrow("method not allowed");
    await expect(t.ik.emailSignIn.inspectLink(token)).rejects.toThrow("method not allowed");
    await expect(t.ik.emailSignIn.redeemLink({ token })).rejects.toThrow("method not allowed");
  });
});

describe("sign-in links: request and redeem", () => {
  it("redeemLink gives the caller the session; requestLink gives no token or flow id", async () => {
    const t = linkSetup();
    const email = newAddress();
    const { token, requested } = await t.linkFor(email);
    expect(Object.keys(requested).toSorted()).toEqual(["expiresAt", "resendAfter", "status"]);
    expect(token).toMatch(TOKEN);
    expect(t.mail.links[0]).toEqual({ to: email, token, expiresInMinutes: 10 });
    expect(t.mail.sent).toHaveLength(0);
    const redeemed = await t.ik.emailSignIn.redeemLink({ token });
    expect(redeemed).toMatchObject({
      status: "signed_in",
      accountCreated: true,
      account: { email },
    });
    if (redeemed.status !== "signed_in") throw new Error(redeemed.status);
    // A link proves the mailbox now, as a code: the session carries an e-mail step-up.
    expect(await t.ik.sessions.requireStepUp(redeemed.token)).toMatchObject({ ok: true });
  });

  it("a link works once", async () => {
    const t = linkSetup();
    const { token } = await t.linkFor(newAddress());
    expect(await t.ik.emailSignIn.redeemLink({ token })).toMatchObject({ status: "signed_in" });
    expect(await t.ik.emailSignIn.redeemLink({ token })).toEqual(failedInvalid);
    expect(t.audit.ofType("otp.verify_failed")).toEqual([
      expect.objectContaining({ purpose: "sign_in_link", reason: "not_open" }),
    ]);
  });

  it("concurrent redeems of one link yield one session", async () => {
    const t = linkSetup({ store: reserveBarrier(3) });
    const { token } = await t.linkFor(newAddress());
    const results = await Promise.all([
      t.ik.emailSignIn.redeemLink({ token }),
      t.ik.emailSignIn.redeemLink({ token }),
      t.ik.emailSignIn.redeemLink({ token }),
    ]);
    expect(results.map((r) => r.status).toSorted()).toEqual(["failed", "failed", "signed_in"]);
    expect(t.audit.ofType("session.created")).toHaveLength(1);
  });

  it("a wrong secret answers invalid and the right token still redeems once", async () => {
    const t = linkSetup();
    const { token } = await t.linkFor(newAddress());
    for (let i = 0; i < 3; i += 1) {
      expect(await t.ik.emailSignIn.redeemLink({ token: withWrongSecret(token) })).toEqual(
        failedInvalid,
      );
    }
    expect(await t.ik.emailSignIn.redeemLink({ token })).toMatchObject({ status: "signed_in" });
    expect(t.audit.ofType("otp.verify_failed").map((e) => e.reason)).toEqual([
      "wrong_token",
      "wrong_token",
      "wrong_token",
    ]);
  });

  it("a link redeems one second before its end and not at its end", async () => {
    const t = linkSetup();
    const late = await t.linkFor(newAddress());
    const expired = await t.linkFor(newAddress());
    t.clock.advanceSeconds(599);
    expect(await t.ik.emailSignIn.redeemLink({ token: late.token })).toMatchObject({
      status: "signed_in",
    });
    t.clock.advanceSeconds(1);
    expect(await t.ik.emailSignIn.redeemLink({ token: expired.token })).toEqual({
      status: "failed",
      reason: "expired",
    });
  });

  it("ttlSeconds sets the lifetime of a link and its mail", async () => {
    const t = linkSetup({ signInLinks: { ttlSeconds: 120 } });
    const { requested } = await t.linkFor(newAddress());
    expect(requested.status === "sent" && requested.expiresAt).toEqual(
      new Date(t.clock.now().getTime() + 120_000),
    );
    expect(t.mail.links[0]?.expiresInMinutes).toBe(2);
  });

  it("redeemLink of an expired link with a wrong secret answers invalid, not expired", async () => {
    const t = linkSetup();
    const { token } = await t.linkFor(newAddress());
    t.clock.advanceSeconds(601);
    expect(await t.ik.emailSignIn.redeemLink({ token: withWrongSecret(token) })).toEqual(
      failedInvalid,
    );
  });

  it("a link digest copied to another link does not verify", async () => {
    const t = linkSetup();
    const a = await t.linkFor(newAddress());
    const b = await t.linkFor(newAddress());
    const [idA, secretA] = a.token.split(".");
    const [idB] = b.token.split(".");
    const rowA = await t.store.otp.findById(idA ?? "");
    const rowB = await t.store.otp.findById(idB ?? "");
    if (!rowA || !rowB) throw new Error("rows missing");
    await t.store.otp.insert({ ...rowB, id: "C".repeat(22), codeDigest: rowA.codeDigest });
    expect(await t.ik.emailSignIn.redeemLink({ token: `${"C".repeat(22)}.${secretA}` })).toEqual(
      failedInvalid,
    );
  });

  it("malformed tokens, unknown ids and code flows answer invalid", async () => {
    const t = linkSetup();
    const { token } = await t.linkFor(newAddress());
    const code = await t.ik.emailSignIn.requestCode({ email: newAddress(), clientKey: CLIENT });
    if (code.status !== "sent") throw new Error(code.status);
    const secret = token.split(".")[1] ?? "";
    for (const value of [
      "",
      `${token}x`,
      `${"D".repeat(22)}.${secret}`,
      `${code.flowId}.${secret}`,
    ]) {
      expect(await t.ik.emailSignIn.redeemLink({ token: value })).toEqual(failedInvalid);
    }
    expect(t.audit.ofType("otp.verify_failed").map((e) => e.reason)).toEqual([
      "malformed_token",
      "malformed_token",
      "unknown_flow",
      "flow_mismatch",
    ]);
    // A link is no code: its id with a 6-digit value verifies nothing.
    const linkId = token.split(".")[0] ?? "";
    expect(await t.ik.emailSignIn.verifyCode({ flowId: linkId, code: "123456" })).toEqual(
      failedInvalid,
    );
  });

  it("a consume that loses answers invalid and creates no session", async () => {
    const t = linkSetup({ store: consumeLoses() });
    const { token } = await t.linkFor(newAddress());
    expect(await t.ik.emailSignIn.redeemLink({ token })).toEqual(failedInvalid);
    expect(t.audit.ofType("otp.verify_failed")).toEqual([
      expect.objectContaining({ purpose: "sign_in_link", reason: "not_open" }),
    ]);
    expect(t.audit.ofType("session.created")).toHaveLength(0);
    expect(t.audit.ofType("otp.verified")).toHaveLength(0);
  });

  it("redeemLink refuses a disabled account", async () => {
    const t = linkSetup();
    const email = newAddress();
    const { account } = await t.signIn(email);
    await t.ik.accounts.disable(account.id);
    t.clock.advanceSeconds(COOLDOWN);
    const { token } = await t.linkFor(email);
    expect(await t.ik.emailSignIn.redeemLink({ token })).toEqual(failedInvalid);
    expect(t.audit.ofType("otp.verify_failed").at(-1)).toMatchObject({
      purpose: "sign_in_link",
      reason: "account_disabled",
    });
  });

  it("without createAccountOnFirstSignIn, a link of a new address creates no account", async () => {
    const t = linkSetup({ policy: { ...emailFirstPolicy, createAccountOnFirstSignIn: false } });
    const email = newAddress();
    const { token } = await t.linkFor(email);
    expect(await t.ik.emailSignIn.redeemLink({ token })).toEqual(failedInvalid);
    expect(await t.store.accounts.findByEmail(email)).toBeNull();
  });

  it("invited-only policy: a link creates the account and accepts no invitation", async () => {
    const t = invitationSetup({
      signInLinks: {},
      policy: { ...emailFirstPolicy, createAccountOnFirstSignIn: false },
    });
    const { invitation, email } = await t.invite();
    t.clock.advanceSeconds(COOLDOWN);
    await t.ik.emailSignIn.requestLink({ email, clientKey: CLIENT });
    const sent = t.mail.links.at(-1);
    if (sent?.to !== email) throw new Error("no link mail");
    expect(await t.ik.emailSignIn.redeemLink({ token: sent.token })).toMatchObject({
      status: "signed_in",
      accountCreated: true,
    });
    expect(await t.store.accounts.findByEmail(email)).not.toBeNull();
    expect(await t.ik.invitations.get(invitation.id)).toMatchObject({ status: "open" });
    expect(t.audit.ofType("invitation.accepted")).toHaveLength(0);
  });

  it("link sign-in, then devices.create: a device session; the interactive one ends", async () => {
    const t = linkSetup({ devices: {} });
    const { token } = await t.linkFor(newAddress());
    const redeemed = await t.ik.emailSignIn.redeemLink({ token });
    if (redeemed.status !== "signed_in") throw new Error(redeemed.status);
    const device = await t.ik.devices.create({ sessionToken: redeemed.token, deviceId: "d1" });
    expect(device).toMatchObject({ status: "created" });
    expect(await t.ik.sessions.validate(redeemed.token)).toBeNull();
  });
});

describe("sign-in links: inspect, cooldown and supersede", () => {
  it("inspectLink returns the address of the link", async () => {
    const t = linkSetup();
    const email = newAddress();
    const { token, requested } = await t.linkFor(email);
    expect(await t.ik.emailSignIn.inspectLink(token)).toEqual({
      status: "valid",
      email,
      expiresAt: requested.status === "sent" ? requested.expiresAt : null,
    });
  });

  it("inspectLink writes nothing and the link still redeems", async () => {
    const { store, calls } = tracingStore();
    const t = linkSetup({ store });
    const { token } = await t.linkFor(newAddress());
    calls.length = 0;
    const events = t.audit.events.length;
    await t.ik.emailSignIn.inspectLink(token);
    await t.ik.emailSignIn.inspectLink(token);
    expect(calls).toEqual(["otp.findById", "otp.findById"]);
    expect(t.audit.events).toHaveLength(events);
    expect(await t.ik.emailSignIn.redeemLink({ token })).toMatchObject({ status: "signed_in" });
  });

  it("inspectLink with a right id and a wrong secret is invalid and writes nothing", async () => {
    const { store, calls } = tracingStore();
    const t = linkSetup({ store });
    const { token } = await t.linkFor(newAddress());
    calls.length = 0;
    expect(await t.ik.emailSignIn.inspectLink(withWrongSecret(token))).toEqual({
      status: "invalid",
    });
    expect(calls).toEqual(["otp.findById"]);
  });

  it("inspectLink answers invalid for a redeemed or expired link", async () => {
    const t = linkSetup();
    const redeemed = await t.linkFor(newAddress());
    const expired = await t.linkFor(newAddress());
    await t.ik.emailSignIn.redeemLink({ token: redeemed.token });
    t.clock.advanceSeconds(600);
    for (const { token } of [redeemed, expired]) {
      expect(await t.ik.emailSignIn.inspectLink(token)).toEqual({ status: "invalid" });
    }
  });

  it("a link request inside the cooldown of a code request answers cooldown", async () => {
    const t = linkSetup();
    const email = newAddress();
    await t.ik.emailSignIn.requestCode({ email, clientKey: CLIENT });
    expect(await t.ik.emailSignIn.requestLink({ email, clientKey: CLIENT })).toEqual({
      status: "cooldown",
      retryAfterSeconds: COOLDOWN,
    });
    expect(t.mail.links).toHaveLength(0);
  });

  it("a second link request ends the first link", async () => {
    const t = linkSetup();
    const email = newAddress();
    const first = await t.linkFor(email);
    t.clock.advanceSeconds(COOLDOWN);
    const second = await t.linkFor(email);
    expect(await t.ik.emailSignIn.redeemLink({ token: first.token })).toEqual(failedInvalid);
    expect(await t.ik.emailSignIn.redeemLink({ token: second.token })).toMatchObject({
      status: "signed_in",
    });
  });

  it("perClient counts codes and links together", async () => {
    const t = linkSetup({ sendLimits: { perClient: { max: 2, windowSeconds: 3600 } } });
    const clientKey = "198.51.100.7";
    await t.ik.emailSignIn.requestCode({ email: newAddress(), clientKey });
    await t.ik.emailSignIn.requestLink({ email: newAddress(), clientKey });
    expect(await t.ik.emailSignIn.requestLink({ email: newAddress(), clientKey })).toEqual({
      status: "rate_limited",
      retryAfterSeconds: 3600,
    });
    expect(t.audit.ofType("otp.send_refused").at(-1)).toMatchObject({
      purpose: "sign_in_link",
      reason: "client_limit",
    });
  });

  it("links and invitations work for an address with a spent attempt budget and a locked client", async () => {
    const t = invitationSetup({ config: budgetConfig, signInLinks: {} });
    const { max, windowSeconds } = budgetConfig.emailOtp.addressAttempts;
    const rule = budgetConfig.emailOtp.lockout;
    /** Spends the address's sign-in budget and locks CLIENT for it. */
    async function exhaust(email: string) {
      const addressDigest = await t.hasher.digest("address", email);
      const budget = {
        key: attemptBudgetKey("sign_in", addressDigest),
        windowStart: windowStartAt(t.clock.now(), windowSeconds),
        max,
      };
      for (let i = 0; i < max; i += 1) await t.store.windowCounts.reserve([budget]);
      const client = await t.hasher.digest("otp-client-key", CLIENT);
      for (let i = 0; i <= rule.maxFailures; i += 1) {
        await t.store.throttle.reserve(
          lockoutKey("sign_in", addressDigest, client),
          t.clock.now(),
          rule,
        );
      }
    }

    const email = newAddress();
    await exhaust(email);
    expect(await t.ik.emailSignIn.requestCode({ email, clientKey: CLIENT })).toEqual({
      status: "locked",
    });
    const otherClient = "203.0.113.9";
    expect(await t.ik.emailSignIn.requestCode({ email, clientKey: otherClient })).toEqual({
      status: "locked",
    });
    for (const clientKey of [CLIENT, otherClient]) {
      t.clock.advanceSeconds(COOLDOWN);
      expect((await t.ik.emailSignIn.requestLink({ email, clientKey })).status).toBe("sent");
      const token = t.mail.links.at(-1)?.token ?? "";
      expect(await t.ik.emailSignIn.redeemLink({ token })).toMatchObject({ status: "signed_in" });
    }

    const invited = await t.invite();
    await exhaust(invited.email);
    expect(await t.ik.invitations.accept({ token: invited.token })).toMatchObject({
      status: "signed_in",
    });
  });

  it("accounts.unlock leaves links working", async () => {
    const t = linkSetup();
    const email = newAddress();
    const { account } = await t.signIn(email);
    const key = lockoutKey(
      "sign_in",
      await t.hasher.digest("address", email),
      await t.hasher.digest("otp-client-key", CLIENT),
    );
    const rule = testConfig.emailOtp.lockout;
    for (let i = 0; i <= rule.maxFailures; i += 1) {
      await t.store.throttle.reserve(key, t.clock.now(), rule);
    }
    t.clock.advanceSeconds(COOLDOWN);
    expect(await t.ik.emailSignIn.requestCode({ email, clientKey: CLIENT })).toMatchObject({
      status: "locked",
    });
    const locked = await t.linkFor(email);
    expect(await t.ik.emailSignIn.redeemLink({ token: locked.token })).toMatchObject({
      status: "signed_in",
    });
    expect(await t.ik.accounts.unlock(account.id)).toBe(true);
    t.clock.advanceSeconds(COOLDOWN);
    const unlocked = await t.linkFor(email);
    expect(await t.ik.emailSignIn.redeemLink({ token: unlocked.token })).toMatchObject({
      status: "signed_in",
    });
  });
});

describe("sign-in links: recipient policy known and audit", () => {
  const knownPolicy: SignInPolicy = { ...emailFirstPolicy, signInMailRecipients: "known" };

  /**
   * Five address kinds: active, disabled, unknown, invited without an account, and disabled with
   * an open invitation. Then the policy `known` and a passed cooldown.
   */
  async function addressKinds(t: ReturnType<typeof linkSetup>) {
    const active = newAddress();
    const disabled = newAddress();
    const disabledInvited = newAddress();
    const invited = newAddress();
    await t.signIn(active);
    for (const email of [disabled, disabledInvited]) {
      const { account } = await t.signIn(email);
      await t.ik.accounts.disable(account.id);
    }
    await t.ik.invitations.create({ email: invited });
    await t.ik.invitations.create({ email: disabledInvited });
    t.policy.current = knownPolicy;
    t.clock.advanceSeconds(COOLDOWN);
    return { active, disabled, unknown: newAddress(), invited, disabledInvited };
  }

  const withInvitations = { invitations: { existingAccounts: "sign_in_required" as const } };

  it("known recipients: five address kinds run the same store calls for links", async () => {
    const { store, calls } = tracingStore();
    const t = linkSetup({ store, ...withInvitations });
    const kinds = await addressKinds(t);
    const traces = [];
    for (const email of Object.values(kinds)) {
      calls.length = 0;
      await t.ik.emailSignIn.requestLink({ email, clientKey: "198.51.100.1" });
      traces.push([...calls]);
    }
    expect(traces[0]).toEqual([
      "windowCounts.reserve",
      "otp.claimSendSlot",
      "accounts.findByEmail",
      "invitations.listOpenByAddress",
      "otp.supersedeOpen",
      "otp.insert",
    ]);
    for (const trace of traces) expect(trace).toEqual(traces[0]);
    expect(t.mail.links.map((m) => m.to)).toEqual([kinds.active, kinds.invited]);
  });

  it("known recipients with defer: five address kinds run the same store calls", async () => {
    const { store, calls } = tracingStore();
    const t = linkSetup({ store, deferMail: true, ...withInvitations });
    const kinds = await addressKinds(t);
    // The setup sign-ins deferred their code mails; they are not part of this test.
    await t.mail.runDeferred();
    const links = t.mail.links.length;
    const traces = [];
    for (const email of Object.values(kinds)) {
      calls.length = 0;
      expect(await t.ik.emailSignIn.requestLink({ email, clientKey: CLIENT })).toMatchObject({
        status: "sent",
      });
      traces.push([...calls]);
    }
    expect(traces[0]).toContain("accounts.findByEmail");
    for (const trace of traces) expect(trace).toEqual(traces[0]);
    expect(t.mail.links).toHaveLength(links);
    await t.mail.runDeferred();
    t.mail.assertSettled();
    expect(t.mail.links.slice(links).map((m) => m.to)).toEqual([kinds.active, kinds.invited]);
  });

  it("known recipients: an unknown address gets no link mail and no account", async () => {
    const t = linkSetup({ policy: knownPolicy });
    const email = newAddress();
    await t.ik.emailSignIn.requestLink({ email, clientKey: CLIENT });
    expect(t.mail.links).toHaveLength(0);
    expect(t.audit.ofType("otp.send_refused")).toEqual([
      expect.objectContaining({ purpose: "sign_in_link", reason: "not_eligible" }),
    ]);
    expect(await t.store.accounts.findByEmail(email)).toBeNull();
  });

  it("audit events never contain a link token, a code or the address", async () => {
    const t = linkSetup();
    const email = newAddress();
    const { token } = await t.linkFor(email);
    await t.ik.emailSignIn.inspectLink(token);
    await t.ik.emailSignIn.redeemLink({ token: withWrongSecret(token) });
    await t.ik.emailSignIn.redeemLink({ token });
    const [id, secret] = token.split(".");
    const text = JSON.stringify(t.audit.events);
    expect(text).not.toContain(secret);
    expect(text).not.toContain(email);
    expect(text).toContain(id);
  });
});
