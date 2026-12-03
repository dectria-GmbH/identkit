import { randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import type { SignInPolicy } from "../src/index.js";
import {
  budgetConfig,
  CLIENT,
  emailFirstPolicy,
  otherCode,
  setup,
  testConfig,
  tracingStore,
} from "./helpers.js";
import { invitationSetup, newAddress } from "./invitation-helpers.js";

const knownPolicy: SignInPolicy = { ...emailFirstPolicy, signInMailRecipients: "known" };

type MailContext = { tenant: { id: string } };

/** A fresh opaque reference per test, with a unique id: the sender must get this very object. */
const newContext = (): MailContext => ({
  tenant: { id: `tenant${randomBytes(8).toString("hex")}` },
});

/** Neither an audit event nor a store call holds the reference or its content. */
function expectNotRecorded(
  t: { audit: { events: unknown[] } },
  log: { args: unknown[] }[],
  context: MailContext,
) {
  expect(log.length).toBeGreaterThan(0);
  for (const value of [...t.audit.events, ...log.map((entry) => entry.args)]) {
    expect(JSON.stringify(value)).not.toContain(context.tenant.id);
  }
}

describe("mail context", () => {
  it("requestCode passes the context to sendCode as the same reference", async () => {
    const { store, log } = tracingStore();
    const t = setup({ store });
    const context = newContext();
    const sent = await t.ik.emailSignIn.requestCode({
      email: "person@example.org",
      clientKey: CLIENT,
      context,
    });
    expect(sent.status).toBe("sent");
    expect(t.mail.sent).toHaveLength(1);
    expect(t.mail.last()?.context).toBe(context);
    expectNotRecorded(t, log, context);
  });

  it("a call without context sends a message without the field", async () => {
    const t = setup({ signInLinks: {} });
    await t.ik.emailSignIn.requestCode({ email: "person@example.org", clientKey: CLIENT });
    expect(t.mail.last()).not.toHaveProperty("context");
    await t.ik.emailSignIn.requestLink({ email: "other@example.org", clientKey: CLIENT });
    expect(t.mail.links.at(-1)).not.toHaveProperty("context");
  });

  it("requestLink passes the context to sendSignInLink", async () => {
    const { store, log } = tracingStore();
    const t = setup({ store, signInLinks: {} });
    const context = newContext();
    const sent = await t.ik.emailSignIn.requestLink({
      email: "person@example.org",
      clientKey: CLIENT,
      context,
    });
    expect(sent.status).toBe("sent");
    expect(t.mail.links).toHaveLength(1);
    expect(t.mail.links[0]?.context).toBe(context);
    expectNotRecorded(t, log, context);
  });

  it("stepUp.requestEmailCode passes the context to sendCode", async () => {
    const { store, log } = tracingStore();
    const t = setup({ store });
    const { token } = await t.signIn("person@example.org");
    const context = newContext();
    const sent = await t.ik.stepUp.requestEmailCode(token, { context });
    expect(sent.status).toBe("sent");
    expect(t.mail.last()).toMatchObject({ purpose: "step_up" });
    expect(t.mail.last()?.context).toBe(context);
    expectNotRecorded(t, log, context);
  });

  it("invitations.create and resend pass the context to sendInvitation", async () => {
    const { store, log } = tracingStore();
    const t = invitationSetup({ store });
    const created = await t.ik.invitations.create({ email: newAddress(), context: newContext() });
    if (created.status !== "created") throw new Error(created.status);
    const first = t.mail.invitations.at(-1)?.context;
    expect(first).toBeDefined();
    t.clock.advanceSeconds(86_400);
    const context = newContext();
    const resent = await t.ik.invitations.resend(created.invitation.id, { context });
    expect(resent.status).toBe("sent");
    expect(t.mail.invitations).toHaveLength(2);
    expect(t.mail.invitations[1]?.context).toBe(context);
    expect(t.mail.invitations[0]?.context).toBe(first);
    expectNotRecorded(t, log, context);
  });

  it("with mail.defer, the deferred send gets the same reference", async () => {
    const t = setup({ deferMail: true, policy: knownPolicy, signInLinks: {} });
    t.policy.current = emailFirstPolicy;
    await t.signIn("person@example.org");
    t.policy.current = knownPolicy;
    t.clock.advanceSeconds(testConfig.emailOtp.resendCooldownSeconds);
    const codeContext = newContext();
    const linkContext = newContext();
    await t.ik.emailSignIn.requestCode({
      email: "person@example.org",
      clientKey: CLIENT,
      context: codeContext,
    });
    await t.ik.emailSignIn.requestLink({
      email: "person@example.org",
      clientKey: "203.0.113.9",
      context: linkContext,
    });
    expect(t.mail.pending).toHaveLength(2);
    const before = t.mail.sent.length;
    await t.mail.runDeferred();
    t.mail.assertSettled();
    expect(t.mail.sent).toHaveLength(before + 1);
    expect(t.mail.last()?.context).toBe(codeContext);
    expect(t.mail.links.at(-1)?.context).toBe(linkContext);
  });

  it("a refused send calls no sender: cooldown, client limit, known recipients", async () => {
    const t = setup({
      signInLinks: {},
      sendLimits: { perClient: { max: 2, windowSeconds: 900 } },
    });
    await t.ik.emailSignIn.requestCode({ email: "a@example.org", clientKey: CLIENT });
    const sentBefore = t.mail.sent.length;

    // Inside the cooldown of the address and client.
    const cooldown = await t.ik.emailSignIn.requestCode({
      email: "a@example.org",
      clientKey: CLIENT,
      context: newContext(),
    });
    expect(cooldown.status).toBe("cooldown");
    // Over the client's send limit.
    const limited = await t.ik.emailSignIn.requestLink({
      email: "b@example.org",
      clientKey: CLIENT,
      context: newContext(),
    });
    expect(limited.status).toBe("rate_limited");
    // `known`: an address without an account gets no mail.
    t.policy.current = knownPolicy;
    const unknown = await t.ik.emailSignIn.requestCode({
      email: "nobody@example.org",
      clientKey: "203.0.113.9",
      context: newContext(),
    });
    expect(unknown.status).toBe("sent");

    expect(t.mail.sent).toHaveLength(sentBefore);
    expect(t.mail.links).toHaveLength(0);
  });

  it("a refused send calls no sender: lockout and address budget", async () => {
    const { maxFailures } = budgetConfig.emailOtp.lockout;
    const { max } = budgetConfig.emailOtp.addressAttempts;
    const config = {
      ...budgetConfig,
      emailOtp: { ...budgetConfig.emailOtp, maxAttemptsPerCode: 2 * maxFailures },
    };
    const t = setup({ config });
    const email = "person@example.org";
    const request = (clientKey: string) => {
      t.clock.advanceSeconds(budgetConfig.emailOtp.resendCooldownSeconds);
      return t.ik.emailSignIn.requestCode({ email, clientKey, context: newContext() });
    };
    // Each client spends its own failure allowance; together they spend the address budget.
    for (let n = 1; n <= max / maxFailures; n += 1) {
      const client = `203.0.113.${n}`;
      const sent = await request(client);
      if (sent.status !== "sent") throw new Error(sent.status);
      const wrong = otherCode(t.mail.last()?.code ?? "");
      for (let i = 0; i < 2 * maxFailures; i += 1) {
        await t.ik.emailSignIn.verifyCode({ flowId: sent.flowId, code: wrong });
      }
      // The client is now locked out.
      const sentBefore = t.mail.sent.length;
      expect(await request(client)).toEqual({ status: "locked" });
      expect(t.mail.sent).toHaveLength(sentBefore);
    }
    // A fresh client meets the spent address budget.
    const sentBefore = t.mail.sent.length;
    expect(await request("203.0.113.200")).toEqual({ status: "locked" });
    expect(t.audit.ofType("otp.send_refused").map((e) => e.reason)).toContain("address_budget");
    expect(t.mail.sent).toHaveLength(sentBefore);
    expect(t.mail.links).toHaveLength(0);
  });

  it("a refused invitation mail calls no sender", async () => {
    const t = invitationSetup();
    const created = await t.ik.invitations.create({ email: newAddress() });
    if (created.status !== "created") throw new Error(created.status);
    const cooldown = await t.ik.invitations.resend(created.invitation.id, {
      context: newContext(),
    });
    expect(cooldown.status).toBe("cooldown");
    expect(t.mail.invitations).toHaveLength(1);
  });
});
