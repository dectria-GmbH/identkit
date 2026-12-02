import { describe, expect, it } from "vitest";
import { InvalidArgumentError } from "../src/errors.js";
import { lockoutKey } from "../src/otp-keys.js";
import { CLIENT, setup, testConfig } from "./helpers.js";

const DAY = 86_400;

/** A store rule that locks at the second attempt for `lockSeconds`. */
const lockRule = (lockSeconds: number) => ({
  maxFailures: 1,
  windowSeconds: 900,
  maxConsecutiveFailures: 1,
  lockSeconds,
  maxLockSeconds: lockSeconds,
});

describe("emailSignIn.purge", () => {
  it("deletes expired flows, old send gates and idle sign-in failure counters, not a running lock", async () => {
    const t = setup();
    const session = await t.signIn("owner@example.org");
    expect((await t.ik.stepUp.requestEmailCode(session.token)).status).toBe("sent");
    await t.codeFor("other@example.org");
    const victim = await t.hasher.digest("address", "victim@example.org");
    const client = await t.hasher.digest("otp-client-key", CLIENT);
    const now = t.clock.now();
    const idle = lockoutKey("sign_in", victim, await t.hasher.digest("otp-client-key", "x"));
    const beforeClientKeys = `otp:sign_in:${victim}`;
    const stepUp = lockoutKey("step_up", victim, null);
    for (const key of [idle, beforeClientKeys, stepUp]) {
      await t.store.throttle.reserve(key, now, lockRule(900));
    }
    // An escalated lock that outlasts the purge age.
    const running = lockoutKey("sign_in", victim, client);
    await t.store.throttle.reserve(running, now, lockRule(30 * DAY));
    await t.store.throttle.reserve(running, now, lockRule(30 * DAY));

    expect(await t.ik.emailSignIn.purge()).toEqual({ flows: 0, sendGates: 0, throttles: 0 });
    t.clock.advanceSeconds(2 * DAY);
    // Sign-in flow, step-up flow and code flow, with their gates; step-up counters stay.
    expect(await t.ik.emailSignIn.purge()).toEqual({ flows: 3, sendGates: 3, throttles: 2 });
    expect(await t.ik.emailSignIn.purge()).toEqual({ flows: 0, sendGates: 0, throttles: 0 });
    expect(
      await t.ik.emailSignIn.requestCode({ email: "victim@example.org", clientKey: CLIENT }),
    ).toEqual({ status: "locked" });
    expect(await t.store.throttle.peek(running, t.clock.now())).not.toBeNull();
  });

  it("keeps a sign-in counter until a day after its failure window ended", async () => {
    const t = setup();
    const victim = await t.hasher.digest("address", "victim@example.org");
    const key = lockoutKey("sign_in", victim, await t.hasher.digest("otp-client-key", CLIENT));
    const { windowSeconds } = testConfig.emailOtp.lockout;
    await t.store.throttle.reserve(key, t.clock.now(), { ...lockRule(900), windowSeconds });
    t.clock.advanceSeconds(DAY + windowSeconds - 1);
    expect((await t.ik.emailSignIn.purge()).throttles).toBe(0);
    t.clock.advanceSeconds(2);
    expect((await t.ik.emailSignIn.purge()).throttles).toBe(1);
  });

  it("deletes at most `limit` rows per table", async () => {
    const t = setup();
    await t.codeFor("a@example.org");
    await t.codeFor("b@example.org");
    t.clock.advanceSeconds(2 * DAY);
    expect(await t.ik.emailSignIn.purge({ limit: 1 })).toEqual({
      flows: 1,
      sendGates: 1,
      throttles: 0,
    });
    expect(await t.ik.emailSignIn.purge({ limit: 1 })).toEqual({
      flows: 1,
      sendGates: 1,
      throttles: 0,
    });
  });

  it("error: purge throws InvalidArgumentError for options that are not an object or a bad limit", async () => {
    const t = setup();
    for (const options of ["x", null, { limit: 0 }, { limit: 10_001 }, { limit: 1.5 }]) {
      await expect(
        t.ik.emailSignIn.purge(options as never),
        JSON.stringify(options),
      ).rejects.toThrow(InvalidArgumentError);
    }
  });
});
