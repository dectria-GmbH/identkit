import { describe, expect, it } from "vitest";
import type { SecretHasher, SignInPolicy } from "../src/index.js";
import { createRecordingMailSender } from "../src/testing/index.js";
import { emailFirstPolicy, otherCode, setup, testConfig, tracingStore, CLIENT } from "./helpers.js";

const knownPolicy: SignInPolicy = { ...emailFirstPolicy, signInMailRecipients: "known" };

const ACTIVE = "active@example.org";
const DISABLED = "disabled@example.org";
const UNKNOWN = "unknown@example.org";
const KINDS = [ACTIVE, DISABLED, UNKNOWN];

/** An active and a disabled account, then the policy `known` and a passed cooldown. */
async function withAccounts(t: ReturnType<typeof setup>) {
  await t.signIn(ACTIVE);
  const disabled = await t.signIn(DISABLED);
  await t.ik.accounts.disable(disabled.account.id);
  t.policy.current = knownPolicy;
  t.clock.advanceSeconds(testConfig.emailOtp.resendCooldownSeconds);
}

/** The answer without its random parts: status, keys and lifetimes. */
function shape(t: ReturnType<typeof setup>, result: Record<string, unknown>) {
  const now = t.clock.now().getTime();
  return {
    keys: Object.keys(result).toSorted(),
    status: result["status"],
    ttl: result["expiresAt"] instanceof Date ? result["expiresAt"].getTime() - now : null,
    resend: result["resendAfter"] instanceof Date ? result["resendAfter"].getTime() - now : null,
  };
}

/** A hasher wrapper that records the values of `otp-code` digests. */
function recordCodeDigests() {
  const values: string[] = [];
  const wrap = (inner: SecretHasher): SecretHasher => ({
    digest: (purpose, value) => {
      if (purpose === "otp-code") values.push(value);
      return inner.digest(purpose, value);
    },
  });
  return { values, wrap };
}

describe("rule: no account enumeration with signInMailRecipients known", () => {
  it("known recipients: active, disabled and unknown addresses get one answer shape", async () => {
    const t = setup();
    await withAccounts(t);
    const mails = t.mail.sent.length;
    const answers = [];
    for (const email of KINDS) {
      answers.push(shape(t, await t.ik.emailSignIn.requestCode({ email, clientKey: CLIENT })));
    }
    expect(answers[1]).toEqual(answers[0]);
    expect(answers[2]).toEqual(answers[0]);
    expect(answers[0]?.status).toBe("sent");
    // Only the active account gets a mail.
    expect(t.mail.sent.slice(mails).map((m) => m.to)).toEqual([ACTIVE]);
  });

  it("known recipients: three address kinds run the same store calls", async () => {
    const { store, calls } = tracingStore();
    const t = setup({ store });
    await withAccounts(t);
    const traces = [];
    for (const email of KINDS) {
      calls.length = 0;
      await t.ik.emailSignIn.requestCode({ email, clientKey: "198.51.100.1" });
      traces.push([...calls]);
    }
    expect(traces[0]).toEqual([
      "windowCounts.reserve",
      "throttle.peek",
      "windowCounts.get",
      "otp.claimSendSlot",
      "accounts.findByEmail",
      "otp.supersedeOpen",
      "otp.insert",
    ]);
    expect(traces[1]).toEqual(traces[0]);
    expect(traces[2]).toEqual(traces[0]);
  });

  it("with defer: three address kinds run the same store calls", async () => {
    const { store, calls } = tracingStore();
    const t = setup({ store, deferMail: true });
    await withAccounts(t);
    const traces = [];
    for (const email of KINDS) {
      calls.length = 0;
      await t.ik.emailSignIn.requestCode({ email, clientKey: "198.51.100.1" });
      traces.push([...calls]);
    }
    expect(traces[0]).toContain("accounts.findByEmail");
    expect(traces[1]).toEqual(traces[0]);
    expect(traces[2]).toEqual(traces[0]);
    await t.mail.runDeferred();
    t.mail.assertSettled();
  });

  it("with defer: the outcome event is recorded before defer is called", async () => {
    const t = setup({ deferMail: true });
    await withAccounts(t);
    const eventsAtDefer: string[][] = [];
    t.mail.defer = (task) => {
      eventsAtDefer.push(t.audit.events.map((e) => e.type));
      t.mail.pending.push(task);
    };
    for (const email of KINDS) {
      const before = t.audit.events.length;
      await t.ik.emailSignIn.requestCode({ email, clientKey: CLIENT });
      expect(eventsAtDefer.at(-1)).toHaveLength(before + 1);
    }
    expect(eventsAtDefer.map((types) => types.at(-1))).toEqual([
      "otp.sent",
      "otp.send_refused",
      "otp.send_refused",
    ]);
    await t.mail.runDeferred();
    t.mail.assertSettled();
  });

  it("with defer: a throwing sink defers no task for any address kind", async () => {
    const t = setup({ deferMail: true });
    await withAccounts(t);
    const mails = t.mail.sent.length;
    t.audit.emit = () => {
      throw new Error("sink down");
    };
    for (const email of KINDS) {
      await expect(t.ik.emailSignIn.requestCode({ email, clientKey: CLIENT })).rejects.toThrow(
        "sink down",
      );
    }
    expect(t.mail.pending).toEqual([]);
    expect(t.mail.sent).toHaveLength(mails);
  });

  it("with defer: a deferred task sends its mail at most once", async () => {
    const t = setup({ deferMail: true });
    await withAccounts(t);
    const mails = t.mail.sent.length;
    await t.ik.emailSignIn.requestCode({ email: ACTIVE, clientKey: CLIENT });
    const task = t.mail.pending[0];
    if (!task) throw new Error("no task");
    await t.mail.runDeferred();
    await task();
    expect(t.mail.sent.slice(mails).map((m) => m.to)).toEqual([ACTIVE]);
  });

  it("with defer: a task whose send failed sends nothing when it is called again", async () => {
    const t = setup({ deferMail: true });
    await withAccounts(t);
    const mails = t.mail.sent.length;
    const send = t.mail.sendCode.bind(t.mail);
    t.mail.sendCode = () => Promise.reject(new Error("mail provider down"));
    await t.ik.emailSignIn.requestCode({ email: ACTIVE, clientKey: CLIENT });
    const task = t.mail.pending[0];
    if (!task) throw new Error("no task");
    await t.mail.runDeferred();
    expect(t.audit.ofType("otp.send_failed")).toHaveLength(1);
    t.mail.sendCode = send;
    await task();
    expect(t.mail.sent).toHaveLength(mails);
    expect(t.audit.ofType("otp.send_failed")).toHaveLength(1);
  });

  it("with defer: two overlapping calls of one task send one mail", async () => {
    const t = setup({ deferMail: true });
    await withAccounts(t);
    const mails = t.mail.sent.length;
    const send = t.mail.sendCode.bind(t.mail);
    const { promise: held, resolve: release } = Promise.withResolvers<void>();
    t.mail.sendCode = async (message) => {
      await held;
      await send(message);
    };
    await t.ik.emailSignIn.requestCode({ email: ACTIVE, clientKey: CLIENT });
    const task = t.mail.pending.shift();
    if (!task) throw new Error("no task");
    const run = Promise.all([task(), task()]);
    release();
    await run;
    expect(t.mail.sent.slice(mails).map((m) => m.to)).toEqual([ACTIVE]);
  });

  it("known recipients: each address kind records one audit event at request time", async () => {
    const t = setup();
    await withAccounts(t);
    const events = t.audit.events.length;
    for (const email of KINDS) await t.ik.emailSignIn.requestCode({ email, clientKey: CLIENT });
    const recorded = t.audit.events.slice(events);
    expect(recorded.map((e) => [e.type, e.reason])).toEqual([
      ["otp.sent", undefined],
      ["otp.send_refused", "not_eligible"],
      ["otp.send_refused", "not_eligible"],
    ]);
    // Every refusal names its flow, as an otp.sent does.
    expect(recorded.every((e) => typeof e.flowId === "string")).toBe(true);
  });

  it("known recipients: a throwing sender answers sent and records otp.send_failed", async () => {
    const t = setup();
    await withAccounts(t);
    const before = shape(
      t,
      await t.ik.emailSignIn.requestCode({ email: UNKNOWN, clientKey: CLIENT }),
    );
    t.mail.sendCode = () => Promise.reject(new Error("mail provider down"));
    const events = t.audit.events.length;
    const answer = await t.ik.emailSignIn.requestCode({ email: ACTIVE, clientKey: CLIENT });
    expect(shape(t, answer)).toEqual(before);
    if (answer.status !== "sent") throw new Error("not sent");
    expect(t.audit.events.slice(events).map((e) => [e.type, e.flowId])).toEqual([
      ["otp.send_failed", answer.flowId],
    ]);
  });

  it("with defer: a throwing sender answers sent and records otp.send_failed later", async () => {
    const t = setup({ deferMail: true });
    await withAccounts(t);
    t.mail.sendCode = () => {
      throw new Error("mail provider down");
    };
    const answer = await t.ik.emailSignIn.requestCode({ email: ACTIVE, clientKey: CLIENT });
    if (answer.status !== "sent") throw new Error("not sent");
    expect(t.audit.ofType("otp.send_failed")).toEqual([]);
    await t.mail.runDeferred();
    expect(t.audit.ofType("otp.send_failed").map((e) => e.flowId)).toEqual([answer.flowId]);
    expect(t.audit.ofType("otp.sent").at(-1)?.flowId).toBe(answer.flowId);
    t.mail.assertSettled();
  });

  it("with defer: a sink error in a deferred task is dropped", async () => {
    const t = setup({ deferMail: true });
    await withAccounts(t);
    t.mail.sendCode = () => Promise.reject(new Error("mail provider down"));
    await t.ik.emailSignIn.requestCode({ email: ACTIVE, clientKey: CLIENT });
    t.audit.emit = () => {
      throw new Error("sink down");
    };
    await expect(t.mail.runDeferred()).resolves.toBeUndefined();
    t.mail.assertSettled();
  });

  it("with defer: each address defers one task; no mail leaves before the answer", async () => {
    const t = setup({ deferMail: true });
    await withAccounts(t);
    const mails = t.mail.sent.length;
    for (const [i, email] of KINDS.entries()) {
      expect((await t.ik.emailSignIn.requestCode({ email, clientKey: CLIENT })).status).toBe(
        "sent",
      );
      expect(t.mail.pending).toHaveLength(i + 1);
      expect(t.mail.sent).toHaveLength(mails);
    }
    await t.mail.runDeferred();
    expect(t.mail.sent.slice(mails).map((m) => m.to)).toEqual([ACTIVE]);
    t.mail.assertSettled();
  });

  it("assertSettled throws while a deferred task has not run", async () => {
    const mail = createRecordingMailSender({ defer: true });
    mail.assertSettled();
    mail.defer?.(() => Promise.resolve());
    expect(() => mail.assertSettled()).toThrow("1 deferred mail task(s) did not run");
    await mail.runDeferred();
    mail.assertSettled();
    expect("defer" in createRecordingMailSender()).toBe(false);
  });

  it("known recipients: 50 requests for unknown addresses send no mail", async () => {
    const t = setup({ policy: knownPolicy, sendLimits: { perClient: null } });
    for (let i = 0; i < 50; i += 1) {
      const answer = await t.ik.emailSignIn.requestCode({
        email: `nobody${i}@example.org`,
        clientKey: CLIENT,
      });
      expect(answer.status).toBe("sent");
    }
    expect(t.mail.sent).toEqual([]);
    expect(t.audit.ofType("otp.send_refused")).toHaveLength(50);
  });

  it("known recipients: an ineligible flow takes no 6-digit code, creates no account", async () => {
    const digests = recordCodeDigests();
    const t = setup({ policy: knownPolicy, wrapHasher: digests.wrap });
    expect(knownPolicy.createAccountOnFirstSignIn).toBe(true);
    const answer = await t.ik.emailSignIn.requestCode({ email: UNKNOWN, clientKey: CLIENT });
    if (answer.status !== "sent") throw new Error("not sent");
    // The flow digest binds a 256-bit random value, not a code.
    expect(digests.values).toHaveLength(1);
    const secret = digests.values[0]?.split("\u0000").at(-1) ?? "";
    expect(secret).toMatch(/^[A-Za-z0-9_-]{43}$/);
    for (const code of ["000000", "123456", "999999"]) {
      expect(await t.ik.emailSignIn.verifyCode({ flowId: answer.flowId, code })).toEqual({
        status: "failed",
        reason: "invalid",
      });
    }
    expect(await t.store.accounts.findByEmail(UNKNOWN)).toBeNull();
  });

  it("known recipients: an active account gets a code and signs in", async () => {
    const t = setup({ deferMail: true });
    await withAccounts(t);
    const answer = await t.ik.emailSignIn.requestCode({ email: ACTIVE, clientKey: CLIENT });
    if (answer.status !== "sent") throw new Error("not sent");
    await t.mail.runDeferred();
    const code = t.mail.last()?.code ?? "";
    expect(code).toMatch(/^[0-9]{8}$/);
    expect(
      (await t.ik.emailSignIn.verifyCode({ flowId: answer.flowId, code: otherCode(code) })).status,
    ).toBe("failed");
    const signedIn = await t.ik.emailSignIn.verifyCode({ flowId: answer.flowId, code });
    expect(signedIn.status).toBe("signed_in");
    t.mail.assertSettled();
  });

  it("audit events of known recipients never contain the code or the address", async () => {
    const t = setup({ deferMail: true });
    await withAccounts(t);
    for (const email of KINDS) await t.ik.emailSignIn.requestCode({ email, clientKey: CLIENT });
    await t.mail.runDeferred();
    const code = t.mail.last()?.code ?? "";
    t.clock.advanceSeconds(testConfig.emailOtp.resendCooldownSeconds);
    t.mail.sendCode = () => Promise.reject(new Error("mail provider down"));
    await t.ik.emailSignIn.requestCode({ email: ACTIVE, clientKey: CLIENT });
    await t.mail.runDeferred();
    const serialized = JSON.stringify(t.audit.events);
    expect(code).toMatch(/^[0-9]{8}$/);
    expect(serialized).not.toContain(code);
    for (const email of KINDS) expect(serialized).not.toContain(email);
    expect(t.audit.ofType("otp.send_failed")).toHaveLength(1);
    t.mail.assertSettled();
  });
});

describe("signInMailRecipients any", () => {
  it("ignores defer, awaits the sender and lets its error go up", async () => {
    const t = setup({ deferMail: true });
    const mails = t.mail.sent.length;
    await t.ik.emailSignIn.requestCode({ email: UNKNOWN, clientKey: CLIENT });
    expect(t.mail.sent).toHaveLength(mails + 1);
    expect(t.mail.pending).toEqual([]);
    t.mail.sendCode = () => Promise.reject(new Error("mail provider down"));
    await expect(
      t.ik.emailSignIn.requestCode({ email: ACTIVE, clientKey: CLIENT }),
    ).rejects.toThrow("mail provider down");
    expect(t.audit.ofType("otp.send_failed")).toEqual([]);
  });

  it("is the default and reads no account on the request path", async () => {
    const { store, calls } = tracingStore();
    const t = setup({ store });
    expect(emailFirstPolicy.signInMailRecipients).toBeUndefined();
    calls.length = 0;
    await t.ik.emailSignIn.requestCode({ email: UNKNOWN, clientKey: CLIENT });
    expect(calls.some((c) => c.startsWith("accounts."))).toBe(false);
  });
});

describe("signInMailRecipients and step-up", () => {
  it("a step-up code is sent inline and always, also with known and defer", async () => {
    const t = setup({ deferMail: true });
    const session = await t.signIn(ACTIVE);
    t.policy.current = knownPolicy;
    const mails = t.mail.sent.length;
    const answer = await t.ik.stepUp.requestEmailCode(session.token);
    expect(answer.status).toBe("sent");
    expect(t.mail.sent).toHaveLength(mails + 1);
    expect(t.mail.pending).toEqual([]);
  });

  it("the policy refuses another value", async () => {
    const t = setup();
    t.policy.current = { ...emailFirstPolicy, signInMailRecipients: "all" as "any" };
    await expect(
      t.ik.emailSignIn.requestCode({ email: UNKNOWN, clientKey: CLIENT }),
    ).rejects.toThrow(/signInMailRecipients/);
  });
});
