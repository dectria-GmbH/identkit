import { describe, expect, it } from "vitest";
import {
  createHmacHasher,
  createIdentkit,
  createMemoryStore,
  InvalidArgumentError,
  InvalidEmailError,
  NotConfiguredError,
  type IdentkitStore,
  type SendLimitOptions,
} from "../src/index.js";
import {
  createFakeClock,
  createRecordingAuditSink,
  createRecordingMailSender,
  createTestSealer,
} from "../src/testing/index.js";
import { emailFirstPolicy, setup, testConfig, tracingStore } from "./helpers.js";

const CLIENT = "203.0.113.7";

/** A tracing store and the counter keys that reach `windowCounts.reserve`. */
function recordingStore() {
  const { store, calls, log } = tracingStore();
  const counterKeys = () =>
    log
      .filter((entry) => entry.call === "windowCounts.reserve")
      .flatMap((entry) => (entry.args[0] as { key: string }[]).map((k) => k.key));
  return { store, calls, counterKeys };
}

const statusOf = (result: { status: string; retryAfterSeconds?: number }) => ({
  status: result.status,
  retryAfterSeconds: result.retryAfterSeconds,
});

describe("send limit per client", () => {
  it("the 31st request of a client in the window is rate_limited and sends no mail", async () => {
    const t = setup();
    t.clock.advanceSeconds(100);
    for (let i = 0; i < 30; i += 1) {
      const result = await t.ik.emailSignIn.requestCode({
        email: `person${i}@example.org`,
        clientKey: CLIENT,
      });
      expect(result.status).toBe("sent");
    }
    expect(
      await t.ik.emailSignIn.requestCode({ email: "person30@example.org", clientKey: CLIENT }),
    ).toEqual({ status: "rate_limited", retryAfterSeconds: 800 });
    expect(t.mail.sent).toHaveLength(30);
    expect(t.audit.ofType("otp.send_refused").map((e) => e.reason)).toEqual(["client_limit"]);
    // The next window starts again.
    t.clock.advanceSeconds(800);
    expect(
      (await t.ik.emailSignIn.requestCode({ email: "person30@example.org", clientKey: CLIENT }))
        .status,
    ).toBe("sent");
  });

  it("a refused request writes no flow, no send gate and sends no mail", async () => {
    const { store, calls } = recordingStore();
    const t = setup({ store, sendLimits: { perClient: { max: 1, windowSeconds: 900 } } });
    await t.ik.emailSignIn.requestCode({ email: "first@example.org", clientKey: CLIENT });
    calls.length = 0;
    const mails = t.mail.sent.length;
    const refused = await t.ik.emailSignIn.requestCode({
      email: "second@example.org",
      clientKey: CLIENT,
    });
    expect(refused.status).toBe("rate_limited");
    expect(calls).toEqual(["windowCounts.reserve"]);
    expect(t.mail.sent).toHaveLength(mails);
    // Another client gets a code for the address at once.
    expect(
      (await t.ik.emailSignIn.requestCode({ email: "second@example.org", clientKey: "192.0.2.1" }))
        .status,
    ).toBe("sent");
  });

  it("at the last second of a window retryAfterSeconds is 1; the next window allows", async () => {
    const t = setup({ sendLimits: { perClient: { max: 1, windowSeconds: 900 } } });
    const request = (email: string) => t.ik.emailSignIn.requestCode({ email, clientKey: CLIENT });
    expect((await request("first@example.org")).status).toBe("sent");
    t.clock.advanceSeconds(899);
    expect(await request("second@example.org")).toEqual({
      status: "rate_limited",
      retryAfterSeconds: 1,
    });
    t.clock.advanceSeconds(1);
    expect((await request("second@example.org")).status).toBe("sent");
  });

  it("clients at their limit cannot get a fresh client's request refused", async () => {
    const t = setup({ sendLimits: { perClient: { max: 2, windowSeconds: 900 } } });
    let address = 0;
    const request = (clientKey: string) =>
      t.ik.emailSignIn.requestCode({ email: `p${(address += 1)}@example.org`, clientKey });
    for (let client = 0; client < 20; client += 1) {
      const key = `198.51.100.${client}`;
      await request(key);
      await request(key);
      expect((await request(key)).status).toBe("rate_limited");
    }
    expect((await request("192.0.2.1")).status).toBe("sent");
  });

  it("a known and an unknown address get the same answers under the client limit", async () => {
    const t = setup({ sendLimits: { perClient: { max: 2, windowSeconds: 900 } } });
    await t.signIn("known@example.org");
    t.clock.advanceSeconds(testConfig.emailOtp.resendCooldownSeconds);
    const sequence = async (email: string, clientKey: string) => {
      const answers = [];
      for (let i = 0; i < 3; i += 1) {
        answers.push(statusOf(await t.ik.emailSignIn.requestCode({ email, clientKey })));
      }
      return answers;
    };
    const known = await sequence("known@example.org", "198.51.100.1");
    const unknown = await sequence("unknown@example.org", "198.51.100.2");
    expect(known.map((a) => a.status)).toEqual(["sent", "cooldown", "rate_limited"]);
    expect(known).toEqual(unknown);
  });

  it("error: requestCode and requestLink without a clientKey throw InvalidArgumentError before any store call", async () => {
    const { store, calls } = recordingStore();
    const t = setup({ store, signInLinks: { ttlSeconds: 600 } });
    const input = { email: "person@example.org" } as { email: string; clientKey: string };
    await expect(t.ik.emailSignIn.requestCode(input)).rejects.toThrow(
      new InvalidArgumentError("clientKey must be a string of 1 to 256 characters"),
    );
    await expect(t.ik.emailSignIn.requestLink(input)).rejects.toThrow(
      new InvalidArgumentError("clientKey must be a string of 1 to 256 characters"),
    );
    expect(calls).toEqual([]);
    expect(t.mail.sent).toHaveLength(0);
    expect(t.mail.links).toHaveLength(0);
  });

  it("the store holds no client key in a counter key", async () => {
    const { store, counterKeys } = recordingStore();
    const t = setup({ store });
    await t.ik.emailSignIn.requestCode({ email: "person@example.org", clientKey: CLIENT });
    expect(counterKeys()).toHaveLength(1);
    expect(counterKeys()[0]).toMatch(/^mail:client:[0-9a-f]{64}$/);
    expect(counterKeys()[0]).not.toContain(CLIENT);
  });

  it("refuses a client key that is not a string of 1 to 256 characters", async () => {
    const { store, calls } = recordingStore();
    const t = setup({ store });
    for (const clientKey of ["", "x".repeat(257), 42]) {
      await expect(
        t.ik.emailSignIn.requestCode({
          email: "person@example.org",
          clientKey: clientKey as string,
        }),
      ).rejects.toThrow(InvalidArgumentError);
    }
    expect(calls).toEqual([]);
    expect(
      (await t.ik.emailSignIn.requestCode({ email: "person@example.org", clientKey: "x" })).status,
    ).toBe("sent");
  });

  it("a malformed address is refused before the client is counted", async () => {
    const { store, calls } = recordingStore();
    const t = setup({ store });
    await expect(
      t.ik.emailSignIn.requestCode({ email: "not an address", clientKey: CLIENT }),
    ).rejects.toThrow(InvalidEmailError);
    expect(calls).toEqual([]);
  });
});

/** identkit with the given send limit options; the policy uses TOTP, so it needs a sealer. */
const create = (sendLimits: unknown, store: IdentkitStore = createMemoryStore()) =>
  createIdentkit({
    config: testConfig,
    store,
    hasher: createHmacHasher(new Uint8Array(32)),
    mail: createRecordingMailSender(),
    audit: createRecordingAuditSink(),
    clock: createFakeClock(),
    policy: emailFirstPolicy,
    isPrivilegedAccount: () => false,
    sealer: createTestSealer(),
    sendLimits: sendLimits as SendLimitOptions,
  });

const hour = (max: number) => ({ max, windowSeconds: 3600 });

describe("send limit options", () => {
  it("refuses values outside the bounds and unknown members", () => {
    for (const name of ["perClient", "perAddress", "perAddressClient"]) {
      for (const rule of [
        { max: 0, windowSeconds: 900 },
        { max: 10_001, windowSeconds: 900 },
        { max: 30, windowSeconds: 59 },
        { max: 30, windowSeconds: 86_401 },
        { max: 1.5, windowSeconds: 900 },
        { max: 30 },
        { max: 30, windowSeconds: 900, burst: 2 },
      ]) {
        const label = `${name} ${JSON.stringify(rule)}`;
        expect(() => create({ [name]: rule }), label).toThrow(InvalidArgumentError);
        expect(() => create({ [name]: rule }), label).toThrow(`sendLimits: ${name}`);
      }
    }
    expect(() => create({ perSender: null })).toThrow(InvalidArgumentError);
    expect(() => create("on")).toThrow(InvalidArgumentError);
  });

  it("accepts the bounds and null", () => {
    expect(() => create({ perClient: { max: 1, windowSeconds: 60 } })).not.toThrow();
    expect(() => create({ perClient: { max: 10_000, windowSeconds: 86_400 } })).not.toThrow();
    expect(() => create({ perClient: null })).not.toThrow();
    expect(() => create({ perAddress: null, perAddressClient: null })).not.toThrow();
    expect(() => create(undefined)).not.toThrow();
  });

  it("error: refuses address caps that one client can fill", () => {
    const refused = [
      // No client cap while the address cap is on.
      [
        { perAddress: hour(10), perAddressClient: null },
        "sendLimits: perAddressClient must be set",
      ],
      [{ perAddress: hour(3) }, "sendLimits: perAddressClient.max lets one client fill"],
      [{ perAddress: hour(10), perAddressClient: hour(10) }, "perAddressClient.max"],
      // A shorter client window: one hour overlaps 60 windows of 60 s.
      [{ perAddress: hour(10), perAddressClient: { max: 1, windowSeconds: 60 } }, "fill"],
      // One hour overlaps five windows of 1000 s: 5 x 3 = 15.
      [{ perAddress: hour(15), perAddressClient: { max: 3, windowSeconds: 1000 } }, "fill"],
    ] as const;
    for (const [limits, message] of refused) {
      expect(() => create(limits), JSON.stringify(limits)).toThrow(InvalidArgumentError);
      expect(() => create(limits), JSON.stringify(limits)).toThrow(message);
    }
    for (const limits of [
      { perAddress: hour(16), perAddressClient: { max: 3, windowSeconds: 1000 } },
      { perAddress: hour(4) },
      { perAddress: { max: 2, windowSeconds: 60 }, perAddressClient: hour(1) },
      { perAddress: null, perAddressClient: hour(3) },
    ]) {
      expect(() => create(limits), JSON.stringify(limits)).not.toThrow();
    }
  });

  it("the address caps are on by default: 3 mails per address and client, 10 per address, per hour", async () => {
    const clock = createFakeClock();
    const ik = createIdentkit({
      config: testConfig,
      store: createMemoryStore(),
      hasher: createHmacHasher(new Uint8Array(32)),
      mail: createRecordingMailSender(),
      audit: createRecordingAuditSink(),
      clock,
      policy: emailFirstPolicy,
      isPrivilegedAccount: () => false,
      sealer: createTestSealer(),
    });
    const email = "person@example.org";
    const request = (clientKey: string) => ik.emailSignIn.requestCode({ email, clientKey });
    for (let i = 0; i < 3; i += 1) {
      expect((await request(CLIENT)).status).toBe("sent");
      clock.advanceSeconds(testConfig.emailOtp.resendCooldownSeconds);
    }
    expect(await request(CLIENT)).toEqual({ status: "mail_limited" });
    for (let i = 0; i < 7; i += 1) expect((await request(`198.51.100.${i}`)).status).toBe("sent");
    expect(await request("198.51.100.99")).toEqual({ status: "mail_limited" });
  });

  it("error: createIdentkit refuses a store without windowCounts, also with every send limit off", () => {
    const { windowCounts: _, ...withoutCounts } = createMemoryStore();
    const store = withoutCounts as IdentkitStore;
    expect(() => create(undefined, store)).toThrow(new NotConfiguredError("store.windowCounts"));
    expect(() => create({ perClient: null }, store)).toThrow(
      new NotConfiguredError("store.windowCounts"),
    );
  });
});

describe("sendLimits.purge", () => {
  it("deletes counters of windows older than a day and keeps the running window", async () => {
    const t = setup({ sendLimits: { perClient: { max: 1, windowSeconds: 900 } } });
    await t.ik.emailSignIn.requestCode({ email: "a@example.org", clientKey: "198.51.100.1" });
    t.clock.advanceSeconds(86_400 + 900);
    await t.ik.emailSignIn.requestCode({ email: "b@example.org", clientKey: "198.51.100.2" });
    expect(await t.ik.sendLimits.purge()).toBe(1);
    expect(await t.ik.sendLimits.purge()).toBe(0);
    expect(
      (await t.ik.emailSignIn.requestCode({ email: "c@example.org", clientKey: "198.51.100.2" }))
        .status,
    ).toBe("rate_limited");
  });

  it("deletes at most limit counters and refuses an invalid limit", async () => {
    const t = setup();
    for (let i = 0; i < 3; i += 1) {
      await t.ik.emailSignIn.requestCode({
        email: `p${i}@example.org`,
        clientKey: `198.51.100.${i}`,
      });
    }
    t.clock.advanceSeconds(2 * 86_400);
    expect(await t.ik.sendLimits.purge({ limit: 2 })).toBe(2);
    expect(await t.ik.sendLimits.purge({ limit: 2 })).toBe(1);
    for (const limit of [0, 10_001, 1.5, "2"]) {
      await expect(t.ik.sendLimits.purge({ limit: limit as number })).rejects.toThrow(
        InvalidArgumentError,
      );
    }
  });
});
