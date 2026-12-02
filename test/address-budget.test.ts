import { describe, expect, it } from "vitest";
import { windowStartAt } from "../src/clock.js";
import { attemptBudgetKey, lockoutKey } from "../src/otp-keys.js";
import { readFileSync } from "node:fs";
import { maxClientChecks } from "../src/attempt-bound.js";
import { budgetConfig, CLIENT, otherCode, setup, tracingStore } from "./helpers.js";

const { max, windowSeconds } = budgetConfig.emailOtp.addressAttempts;
const { maxFailures } = budgetConfig.emailOtp.lockout;
const { maxAttemptsPerCode, resendCooldownSeconds } = budgetConfig.emailOtp;
const EMAIL = "person@example.org";

/** Attacker clients: one network address each. */
const client = (n: number) => `203.0.113.${n}`;

function budgetSetup(config: object = budgetConfig, options: Parameters<typeof setup>[0] = {}) {
  const t = setup({ ...options, config });

  /** Requests a code for the client, after the resend cooldown. */
  async function request(clientKey: string) {
    t.clock.advanceSeconds(resendCooldownSeconds);
    return t.ik.emailSignIn.requestCode({ email: EMAIL, clientKey });
  }

  /** Requests a code for the client and sends `count` wrong codes. Returns the answers. */
  async function guess(clientKey: string, count: number) {
    const requested = await request(clientKey);
    if (requested.status !== "sent") throw new Error(`code not sent: ${requested.status}`);
    const code = t.mail.last()?.code ?? "";
    const answers = [];
    for (let i = 0; i < count; i += 1) {
      answers.push(
        await t.ik.emailSignIn.verifyCode({ flowId: requested.flowId, code: otherCode(code) }),
      );
    }
    return answers;
  }

  /** Spends the rest of the sign-in budget through the store, as other instances would. */
  async function spendBudget() {
    const key = attemptBudgetKey("sign_in", await t.hasher.digest("address", EMAIL));
    const windowStart = windowStartAt(t.clock.now(), windowSeconds);
    let reserved;
    do {
      reserved = await t.store.windowCounts.reserve([{ key, windowStart, max }]);
    } while (reserved === "reserved");
  }

  const compared = () =>
    t.audit.ofType("otp.verify_failed").filter((e) => e.reason === "wrong_code").length;
  const budgetRefusals = () =>
    t.audit.ofType("otp.verify_failed").filter((e) => e.reason === "address_budget").length;

  return { ...t, request, guess, spendBudget, compared, budgetRefusals };
}

describe("rule: address attempt budget", () => {
  it("many clients together get at most `max` code checks per address and window", async () => {
    const t = budgetSetup();
    const clients = max / maxFailures;
    for (let n = 1; n <= clients; n += 1) await t.guess(client(n), maxFailures);
    expect(t.compared()).toBe(max);

    // A fresh client gets no code: none could be checked. The answer has no end time.
    const mails = t.mail.sent.length;
    expect(await t.request(client(clients + 1))).toEqual({ status: "locked" });
    expect(await t.request(client(clients + 2))).toEqual({ status: "locked" });
    expect(t.mail.sent).toHaveLength(mails);
    expect(t.audit.ofType("otp.send_refused")).toMatchObject([
      { reason: "address_budget", purpose: "sign_in" },
      { reason: "address_budget", purpose: "sign_in" },
    ]);
    // One event per window, for the first refusal.
    expect(t.audit.ofType("address.attempts_exhausted")).toEqual([
      expect.objectContaining({
        addressDigest: await t.hasher.digest("address", EMAIL),
        purpose: "sign_in",
      }),
    ]);
  });

  it("error: verifyCode answers locked for the right code of an open flow when the budget is spent", async () => {
    const t = budgetSetup();
    const { flowId, code } = await t.codeFor(EMAIL);
    await t.spendBudget();
    expect(await t.ik.emailSignIn.verifyCode({ flowId, code })).toEqual({
      status: "failed",
      reason: "locked",
    });
    expect(t.budgetRefusals()).toBe(1);
    expect(t.audit.ofType("address.attempts_exhausted")).toHaveLength(1);
    expect(t.audit.ofType("session.created")).toHaveLength(0);
  });

  it("a success does not reset the budget: after the owner's sign-in, attackers get only the rest", async () => {
    const t = budgetSetup();
    await t.guess(client(1), maxFailures);
    const requested = await t.request(CLIENT);
    if (requested.status !== "sent") throw new Error(requested.status);
    const owner = await t.ik.emailSignIn.verifyCode({
      flowId: requested.flowId,
      code: t.mail.last()?.code ?? "",
    });
    expect(owner.status).toBe("signed_in");

    // max - maxFailures - 1 checks are left; the attackers try one more than that.
    let left = max - maxFailures - 1;
    let n = 2;
    while (left >= 0) {
      await t.guess(client(n), Math.min(maxFailures, left + 1));
      left -= maxFailures;
      n += 1;
    }
    expect(t.compared()).toBe(max - 1);
    expect(t.budgetRefusals()).toBe(1);
  });

  it("one client cannot spend the tightest budget the config accepts", async () => {
    const lockout = budgetConfig.emailOtp.lockout;
    const tightest = maxClientChecks(lockout, windowSeconds) + 1;
    const t = budgetSetup({
      ...budgetConfig,
      emailOtp: { ...budgetConfig.emailOtp, addressAttempts: { max: tightest, windowSeconds } },
    });
    const attacker = client(1);
    const lock = lockoutKey(
      "sign_in",
      await t.hasher.digest("address", EMAIL),
      await t.hasher.digest("otp-client-key", attacker),
    );
    // The densest timing: the consecutive failures in failure windows without a lock, so the
    // locks start short, then one guess at every lock end.
    for (let n = 0; n < lockout.maxConsecutiveFailures; n += lockout.maxFailures) {
      await t.guess(attacker, lockout.maxFailures);
      t.clock.advanceSeconds(lockout.windowSeconds);
    }
    const end = windowStartAt(t.clock.now(), windowSeconds).getTime() + windowSeconds * 1000;
    while (t.clock.now().getTime() < end) {
      const requested = await t.request(attacker);
      if (requested.status === "locked") {
        const until = await t.store.throttle.peek(lock, t.clock.now());
        if (!until) throw new Error("locked by the address budget");
        t.clock.set(until);
        continue;
      }
      if (requested.status === "mail_limited") throw new Error("mail cap on");
      if (requested.status !== "sent") {
        t.clock.advanceSeconds(requested.retryAfterSeconds);
        continue;
      }
      const code = t.mail.last()?.code ?? "";
      for (let i = 0; i < maxAttemptsPerCode; i += 1) {
        const result = await t.ik.emailSignIn.verifyCode({
          flowId: requested.flowId,
          code: otherCode(code),
        });
        if (result.status === "failed" && result.reason === "locked") break;
      }
    }
    expect(t.compared()).toBe(tightest - 1);
    expect(t.budgetRefusals()).toBe(0);
    expect(t.audit.ofType("address.attempts_exhausted")).toHaveLength(0);
    // The owner, from another client, still signs in in the same window.
    t.clock.set(new Date(end - 60_000));
    const owner = await t.ik.emailSignIn.requestCode({ email: EMAIL, clientKey: CLIENT });
    if (owner.status !== "sent") throw new Error(owner.status);
    const signedIn = await t.ik.emailSignIn.verifyCode({
      flowId: owner.flowId,
      code: t.mail.last()?.code ?? "",
    });
    expect(signedIn.status).toBe("signed_in");
  });

  it("a check refused for a spent budget costs neither the flow nor the client", async () => {
    const { store, calls } = tracingStore();
    const t = budgetSetup(budgetConfig, { store });
    const { flowId, code } = await t.codeFor(EMAIL);
    await t.spendBudget();
    calls.length = 0;
    for (let i = 0; i < maxAttemptsPerCode + 1; i += 1) {
      expect(await t.ik.emailSignIn.verifyCode({ flowId, code })).toEqual({
        status: "failed",
        reason: "locked",
      });
    }
    expect(calls).not.toContain("otp.reserveAttempt");
    expect(calls).not.toContain("throttle.reserve");
    expect((await t.store.otp.findById(flowId))?.attempts).toBe(0);
  });

  it("a locked client's further checks do not count against the budget", async () => {
    // Twice the client's window limit on one code.
    const attempts = 2 * maxFailures;
    const t = budgetSetup({
      ...budgetConfig,
      emailOtp: { ...budgetConfig.emailOtp, maxAttemptsPerCode: attempts },
    });
    const answers = await t.guess(client(1), attempts);
    expect(answers.at(-1)).toEqual({ status: "failed", reason: "locked" });
    expect(t.compared()).toBe(maxFailures);
    const budget = await t.store.windowCounts.get(
      attemptBudgetKey("sign_in", await t.hasher.digest("address", EMAIL)),
    );
    expect(budget?.count).toBe(maxFailures);
  });

  it("the budget opens again in the next window", async () => {
    const t = budgetSetup();
    await t.codeFor(EMAIL);
    await t.spendBudget();
    expect(await t.request(client(1))).toEqual({ status: "locked" });
    t.clock.set(
      new Date(windowStartAt(t.clock.now(), windowSeconds).getTime() + windowSeconds * 1000),
    );
    expect((await t.request(client(1))).status).toBe("sent");
  });

  it("sign-in and step-up have their own budgets", async () => {
    const t = budgetSetup();
    const session = await t.signIn(EMAIL);
    await t.spendBudget();
    expect(await t.request(client(1))).toEqual({ status: "locked" });
    const stepUp = await t.ik.stepUp.requestEmailCode(session.token);
    expect(stepUp.status).toBe("sent");
    if (stepUp.status !== "sent") return;
    const result = await t.ik.stepUp.verifyEmailCode(session.token, {
      flowId: stepUp.flowId,
      code: t.mail.last()?.code ?? "",
    });
    expect(result.status).toBe("granted");
  });

  it("an operator unlock resets the budget of both purposes", async () => {
    const t = budgetSetup();
    await t.signIn(EMAIL);
    await t.spendBudget();
    expect(await t.request(client(1))).toEqual({ status: "locked" });
    await t.ik.accounts.unlockAddress(EMAIL);
    expect((await t.request(client(1))).status).toBe("sent");
    const digest = await t.hasher.digest("address", EMAIL);
    expect(await t.store.windowCounts.get(attemptBudgetKey("sign_in", digest))).toBeNull();
    // A new exhaustion in the same window is reported again.
    await t.spendBudget();
    await t.request(client(2));
    expect(t.audit.ofType("address.attempts_exhausted")).toHaveLength(2);
  });
});

/** Percent with two significant digits, as the README table prints it. */
const percent = (p: number) =>
  `${(p * 100).toLocaleString("en-US", { maximumSignificantDigits: 2 })} %`;

/** The chance that at least one of `guesses` uniform guesses hits a code from `space` codes. */
const hitChance = (guesses: number, space: number) => -Math.expm1(guesses * Math.log1p(-1 / space));

const readme = readFileSync(new URL("../README.md", import.meta.url), "utf8");

/** The body rows of the README table whose header line starts with `header`. */
function readmeTable(header: string): string[][] {
  const lines = readme.split("\n");
  const start = lines.findIndex((line) => line.startsWith(header));
  const rows = [];
  for (const line of lines.slice(start + 2)) {
    if (!line.startsWith("|")) break;
    rows.push(
      line
        .split("|")
        .slice(1, -1)
        .map((cell) => cell.trim()),
    );
  }
  return rows;
}

describe("guess odds: the README table", () => {
  it("many clients get `max` checks per address and window, every window", async () => {
    const t = budgetSetup();
    let n = 0;
    for (let window = 0; window < 3; window += 1) {
      const start = windowStartAt(t.clock.now(), windowSeconds).getTime();
      if (window > 0) t.clock.set(new Date(start + windowSeconds * 1000));
      for (;;) {
        n += 1;
        const requested = await t.request(client(n));
        if (requested.status !== "sent") break;
        const code = t.mail.last()?.code ?? "";
        for (let i = 0; i < maxAttemptsPerCode; i += 1) {
          await t.ik.emailSignIn.verifyCode({ flowId: requested.flowId, code: otherCode(code) });
        }
      }
    }
    expect(t.compared()).toBe(3 * max);
    expect(t.audit.ofType("address.attempts_exhausted")).toHaveLength(3);
  });

  it("the README table and day count match the README example values", () => {
    // README values: 20 checks per address and day, whatever the owner does.
    expect({ max, windowSeconds }).toEqual({ max: 20, windowSeconds: 86_400 });
    const guesses = max * 365;
    const rows = [
      ["6 digits", 10 ** 6],
      ["8 digits", 10 ** 8],
      ["10 digits", 10 ** 10],
      ["base32, 8 characters", 32 ** 8],
    ] as const;
    const table = rows.map(([format, space]) => {
      const one = hitChance(guesses, space);
      return [format, percent(one), percent(-Math.expm1(50 * Math.log1p(-one)))];
    });
    expect(readme.match(/an address gets at most\s+([\d,]+)\s+guesses a year/)?.[1]).toBe(
      guesses.toLocaleString("en-US"),
    );
    expect(readmeTable("| Code format")).toEqual(table);
    const day = readme.match(/one client gets at most\s+(\d+)\s+wrong codes in a day/)?.[1];
    expect(Number(day)).toBe(maxClientChecks(budgetConfig.emailOtp.lockout, windowSeconds));
  });
});
