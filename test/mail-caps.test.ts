import { describe, expect, it } from "vitest";
import { windowStartAt } from "../src/clock.js";
import { attemptBudgetKey, lockoutKey } from "../src/otp-keys.js";
import { budgetConfig, CLIENT, setup, testConfig, tracingStore } from "./helpers.js";

const EMAIL = "person@example.org";
const COOLDOWN = testConfig.emailOtp.resendCooldownSeconds;
const caps = {
  perAddress: { max: 10, windowSeconds: 3600 },
  perAddressClient: { max: 3, windowSeconds: 3600 },
};

function capSetup() {
  const t = setup({ sendLimits: caps, signInLinks: {} });
  const code = (clientKey: string) => t.ik.emailSignIn.requestCode({ email: EMAIL, clientKey });
  const link = (clientKey: string) => t.ik.emailSignIn.requestLink({ email: EMAIL, clientKey });
  const addressCount = async () =>
    (await t.store.windowCounts.get(`mail:address:${await t.hasher.digest("address", EMAIL)}`))
      ?.count ?? 0;
  return { ...t, code, link, addressCount };
}

describe("rule: sign-in mail caps per address", () => {
  it("error: requestCode answers mail_limited at perAddressClient, and another client still gets a code", async () => {
    const t = capSetup();
    for (let i = 0; i < caps.perAddressClient.max; i += 1) {
      expect((await t.code("203.0.113.1")).status).toBe("sent");
      t.clock.advanceSeconds(COOLDOWN);
    }
    expect(await t.code("203.0.113.1")).toEqual({ status: "mail_limited" });
    expect((await t.code("203.0.113.2")).status).toBe("sent");
    expect(t.mail.sent).toHaveLength(caps.perAddressClient.max + 1);
    expect(t.audit.ofType("otp.send_refused")).toMatchObject([
      { reason: "mail_limit", purpose: "sign_in" },
    ]);
    // The refused request spent no count of the address.
    expect(await t.addressCount()).toBe(caps.perAddressClient.max + 1);
  });

  it("error: requestCode and requestLink answer mail_limited at perAddress, codes and links counted together", async () => {
    const t = capSetup();
    for (let i = 0; i < caps.perAddress.max; i += 1) {
      const clientKey = `198.51.100.${i}`;
      const result = i % 2 === 0 ? await t.code(clientKey) : await t.link(clientKey);
      expect(result.status, clientKey).toBe("sent");
    }
    expect(await t.code("203.0.113.50")).toEqual({ status: "mail_limited" });
    expect(await t.link("203.0.113.51")).toEqual({ status: "mail_limited" });
    expect(t.mail.sent.length + t.mail.links.length).toBe(caps.perAddress.max);
    expect(t.audit.ofType("otp.send_refused").map((e) => [e.purpose, e.reason])).toEqual([
      ["sign_in", "mail_limit"],
      ["sign_in_link", "mail_limit"],
    ]);
    // Another address is not affected.
    expect(
      (
        await t.ik.emailSignIn.requestCode({
          email: "other@example.org",
          clientKey: "203.0.113.50",
        })
      ).status,
    ).toBe("sent");
  });

  it("error: requestLink stops at perAddressClient; another client gets a link", async () => {
    const t = capSetup();
    for (let i = 0; i < caps.perAddressClient.max; i += 1) {
      expect((await t.link("203.0.113.1")).status).toBe("sent");
      t.clock.advanceSeconds(COOLDOWN);
    }
    expect(await t.link("203.0.113.1")).toEqual({ status: "mail_limited" });
    expect((await t.link("203.0.113.2")).status).toBe("sent");
    expect(t.audit.ofType("otp.send_refused")).toMatchObject([
      { reason: "mail_limit", purpose: "sign_in_link" },
    ]);
  });

  it("one client cannot fill perAddress under the tightest caps the options accept", async () => {
    // One hour overlaps at most five windows of 1000 s: 5 x 3 = 15 mails, so 16 is the least.
    const tight = {
      perAddress: { max: 16, windowSeconds: 3600 },
      perAddressClient: { max: 3, windowSeconds: 1000 },
    };
    const t = setup({ sendLimits: tight });
    // An hour that starts 800 s into a 1000 s window overlaps five of them.
    t.clock.advanceSeconds(3 * 3600);
    expect(Math.floor(t.clock.now().getTime() / 1000) % 1000).toBe(800);
    const end = t.clock.now().getTime() + 3600 * 1000;
    let sent = 0;
    while (t.clock.now().getTime() < end - COOLDOWN * 1000) {
      const answer = await t.ik.emailSignIn.requestCode({ email: EMAIL, clientKey: "203.0.113.1" });
      if (answer.status === "sent") sent += 1;
      t.clock.advanceSeconds(COOLDOWN);
    }
    expect(sent).toBe(15);
    expect((await t.ik.emailSignIn.requestCode({ email: EMAIL, clientKey: CLIENT })).status).toBe(
      "sent",
    );
  });

  it("a request inside the cooldown spends no cap", async () => {
    const t = capSetup();
    expect((await t.code("203.0.113.1")).status).toBe("sent");
    for (let i = 0; i < 5; i += 1) expect((await t.code("203.0.113.1")).status).toBe("cooldown");
    t.clock.advanceSeconds(COOLDOWN);
    expect((await t.code("203.0.113.1")).status).toBe("sent");
    expect(await t.addressCount()).toBe(2);
  });

  it("the caps open again in the next window", async () => {
    const t = capSetup();
    for (let i = 0; i < caps.perAddress.max; i += 1) await t.code(`198.51.100.${i}`);
    expect(await t.code("203.0.113.50")).toEqual({ status: "mail_limited" });
    t.clock.advanceSeconds(caps.perAddress.windowSeconds);
    expect((await t.code("203.0.113.50")).status).toBe("sent");
  });

  it("step-up codes do not count against the caps and are not refused by them", async () => {
    const t = capSetup();
    const session = await t.signIn(EMAIL);
    // The sign-in counted once; other clients than CLIENT fill the rest of the cap.
    for (let i = 1; i < caps.perAddress.max; i += 1) await t.code(`192.0.2.${i}`);
    expect(await t.code("203.0.113.50")).toEqual({ status: "mail_limited" });
    expect((await t.ik.stepUp.requestEmailCode(session.token)).status).toBe("sent");
    expect(await t.addressCount()).toBe(caps.perAddress.max);
  });

  it("known and unknown addresses count alike under signInMailRecipients known", async () => {
    const t = setup({
      sendLimits: {
        perAddress: { max: 2, windowSeconds: 3600 },
        perAddressClient: { max: 1, windowSeconds: 3600 },
      },
      policy: {
        signInMethods: ["email_otp"],
        secondFactor: "none",
        secondFactorMethods: ["passkey"],
        stepUpMethods: ["email_otp"],
        approvalEvidenceLevels: ["signature"],
        createAccountOnFirstSignIn: true,
        signInMailRecipients: "known",
      },
    });
    await t.ik.accounts.create({ email: "known@example.org" });
    const answers = [];
    for (const email of ["known@example.org", "unknown@example.org"]) {
      const statuses = [];
      for (const clientKey of ["203.0.113.1", "203.0.113.2", "203.0.113.3"]) {
        statuses.push((await t.ik.emailSignIn.requestCode({ email, clientKey })).status);
      }
      answers.push(statuses);
    }
    expect(answers).toEqual([
      ["sent", "sent", "mail_limited"],
      ["sent", "sent", "mail_limited"],
    ]);
  });
});

/** Runs `refuse` after `prepare` and returns the answer, the store calls and the mails. */
async function refusal(
  options: Parameters<typeof setup>[0],
  prepare: (t: ReturnType<typeof setup>) => Promise<unknown>,
  refuse: (t: ReturnType<typeof setup>) => Promise<{ status: string }>,
) {
  const { store, calls } = tracingStore();
  const t = setup({ ...options, store });
  await prepare(t);
  calls.length = 0;
  const mails = t.mail.sent.length;
  const answer = await refuse(t);
  return { status: answer.status, calls: [...calls], mailed: t.mail.sent.length - mails };
}

const request = (t: ReturnType<typeof setup>, clientKey = "203.0.113.1") =>
  t.ik.emailSignIn.requestCode({ email: EMAIL, clientKey });

describe("rule: refused requests write nothing", () => {
  it("no supersede, no flow and no mail for each refusal: client limit, cooldown, client lock, budget, mail cap", async () => {
    const cases = {
      rate_limited: await refusal(
        { sendLimits: { perClient: { max: 1, windowSeconds: 900 } } },
        (t) => request(t),
        (t) => request(t),
      ),
      cooldown: await refusal(
        {},
        (t) => request(t),
        (t) => request(t),
      ),
      client_lock: await refusal(
        {},
        async (t) => {
          const key = lockoutKey(
            "sign_in",
            await t.hasher.digest("address", EMAIL),
            await t.hasher.digest("otp-client-key", "203.0.113.1"),
          );
          const rule = testConfig.emailOtp.lockout;
          for (let i = 0; i <= rule.maxFailures; i += 1) {
            await t.store.throttle.reserve(key, t.clock.now(), rule);
          }
        },
        (t) => request(t),
      ),
      address_budget: await refusal(
        { config: budgetConfig },
        async (t) => {
          const budget = {
            key: attemptBudgetKey("sign_in", await t.hasher.digest("address", EMAIL)),
            windowStart: windowStartAt(t.clock.now(), 86_400),
            max: budgetConfig.emailOtp.addressAttempts.max,
          };
          for (let i = 0; i < budget.max; i += 1) await t.store.windowCounts.reserve([budget]);
        },
        (t) => request(t),
      ),
      mail_limited: await refusal(
        {
          sendLimits: {
            perAddress: { max: 2, windowSeconds: 3600 },
            perAddressClient: { max: 1, windowSeconds: 3600 },
          },
        },
        async (t) => {
          await request(t, "203.0.113.2");
          await request(t, "203.0.113.3");
        },
        (t) => request(t),
      ),
    };
    expect(Object.fromEntries(Object.entries(cases).map(([k, v]) => [k, v.status]))).toEqual({
      rate_limited: "rate_limited",
      cooldown: "cooldown",
      client_lock: "locked",
      address_budget: "locked",
      mail_limited: "mail_limited",
    });
    for (const [name, { calls, mailed }] of Object.entries(cases)) {
      expect(calls, name).not.toContain("otp.supersedeOpen");
      expect(calls, name).not.toContain("otp.insert");
      expect(mailed, name).toBe(0);
    }
  });
});
