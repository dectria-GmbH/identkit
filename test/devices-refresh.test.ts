import { randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  createMemoryStore,
  type DeviceAdmitRequest,
  type DeviceOptions,
  type RefreshDeviceSessionResult,
} from "../src/index.js";
import type { IdentkitStore } from "../src/storage/types.js";
import { createSoftwareDeviceKey, type SoftwareDeviceKey } from "../src/testing/index.js";
import { runDeviceReuseCases } from "./device-reuse-cases.js";
import { setup } from "./helpers.js";

/** A device session with refresh on, made from a fresh sign-in. */
async function deviceWithRefresh(
  devices: DeviceOptions = {},
  key: SoftwareDeviceKey | null = null,
  store: IdentkitStore | null = null,
) {
  const t = setup({
    ...(store ? { store } : {}),
    devices: {
      endSourceSession: false,
      ...devices,
      refresh: { enabled: true, ...devices.refresh },
    },
  });
  const user = await t.signIn("refresh@example.org");
  const result = await t.ik.devices.create({
    sessionToken: user.token,
    deviceId: "phone",
    ...(key ? { publicKey: key.publicJwk } : {}),
  });
  if (result.status !== "created") throw new Error(result.status);
  return { t, user, token: result.token, session: result.session };
}

interface Round {
  size: number;
  arrived: number;
  reads: number;
  all: PromiseWithResolvers<void>;
}

/**
 * Holds device refreshes in rounds, with a memory store that counts device session reads. After
 * `hold(n)`, each of the next n refreshes waits at `admit` (after its read, before its
 * compare-and-set) until all n are there. The round fails at once if a call settles before it
 * reaches `admit`, or if fewer than n reads happened when the last call arrives.
 */
function refreshRounds() {
  const inner = createMemoryStore();
  const sessions = inner.deviceSessions;
  if (!sessions) throw new Error("the store has no device sessions");
  let round: Round | null = null;
  const store: IdentkitStore = {
    ...inner,
    deviceSessions: {
      ...sessions,
      findByAnyDigest: (digest) => {
        if (round) round.reads += 1;
        return sessions.findByAnyDigest(digest);
      },
    },
  };
  const fail = (current: Round, message: string): never => {
    const error = new Error(message);
    if (round === current) round = null;
    current.all.reject(error);
    throw error;
  };
  const admit = async (request: DeviceAdmitRequest) => {
    const current = round;
    if (request.operation === "refresh" && current) {
      current.arrived += 1;
      if (current.arrived === current.size) {
        if (current.reads !== current.size) {
          fail(current, `${current.reads} of ${current.size} calls read before the round went on`);
        }
        round = null;
        current.all.resolve();
      }
      await current.all.promise;
    }
    return true;
  };
  const hold = (size: number) => {
    const all = Promise.withResolvers<void>();
    // A round can fail with no call waiting at `admit`; `settled` then throws the error.
    all.promise.catch(() => undefined);
    round = { size, arrived: 0, reads: 0, all };
  };
  /** Passes a call's result through, or fails the round if the call never reached `admit`. */
  const settled = (index: number, result: RefreshDeviceSessionResult) => {
    const current = round;
    if (current) {
      const call = `refresh ${index + 1} of ${current.size}`;
      fail(current, `${call} settled before it reached admit: ${JSON.stringify(result)}`);
    }
    return result;
  };
  return { store, admit, hold, settled };
}

/**
 * Refreshes with `token` in rounds of the given sizes, one round after another. In a round, all
 * calls read the session before any of them writes.
 */
async function refreshInRounds(
  t: ReturnType<typeof setup>,
  token: string,
  rounds: ReturnType<typeof refreshRounds>,
  sizes: readonly number[],
) {
  const results: RefreshDeviceSessionResult[] = [];
  for (const size of sizes) {
    rounds.hold(size);
    const calls = Array.from({ length: size }, (_, index) =>
      t.ik.devices.refresh({ token }).then((result) => rounds.settled(index, result)),
    );
    results.push(...(await Promise.all(calls)));
  }
  return results;
}

/** Which digest of its session the token matches in the store, read without side effects. */
async function tokenState(t: ReturnType<typeof setup>, token: string) {
  const store = t.store.deviceSessions;
  if (!store) throw new Error("the store has no device sessions");
  const found = await store.findByAnyDigest(await t.hasher.digest("device-session-token", token));
  return found?.matched ?? "unknown";
}

async function refreshed(t: ReturnType<typeof setup>, token: string) {
  const result = await t.ik.devices.refresh({ token });
  if (result.status !== "refreshed") throw new Error(`refresh: ${result.reason}`);
  return result;
}

/** The signature with one bit of its first byte flipped, so it always differs from the input. */
function flippedSignature(signature: string): string {
  const bytes = Buffer.from(signature, "base64url");
  bytes[0] = (bytes[0] ?? 0) ^ 1;
  return bytes.toString("base64url");
}

describe("device session refresh", () => {
  it("is off by default; challenge answers null then", async () => {
    const t = setup({ devices: { endSourceSession: false } });
    const user = await t.signIn("off@example.org");
    const result = await t.ik.devices.create({ sessionToken: user.token, deviceId: "phone" });
    if (result.status !== "created") throw new Error(result.status);
    expect(result.session.chainExpiresAt).toBeNull();
    expect(await t.ik.devices.refresh({ token: result.token })).toEqual({
      status: "refused",
      reason: "not_enabled",
    });
    expect(await t.ik.devices.challenge(result.token)).toBeNull();
  });

  it("rotates the token and sets a new fixed end; the old token stops validating", async () => {
    const { t, token, session } = await deviceWithRefresh();
    t.clock.advanceSeconds(3600);
    expect(await t.ik.devices.validate(token)).not.toBeNull();
    const next = await refreshed(t, token);
    expect(next.token).not.toBe(token);
    expect(next.token.startsWith("ikds_")).toBe(true);
    expect(next.session.id).toBe(session.id);
    expect(next.session.expiresAt).toEqual(new Date(t.clock.now().getTime() + 259_200_000));
    expect(next.session.refreshedAt).toEqual(t.clock.now());
    expect(await t.ik.devices.validate(token)).toBeNull();
    expect(await t.ik.devices.validate(next.token)).not.toBeNull();
    expect(t.audit.ofType("device_session.refreshed").at(-1)).toMatchObject({
      sessionId: session.id,
      deviceId: "phone",
      reason: "current",
    });
  });

  it("reuse: the previous token after the current one was used revokes the session", async () => {
    const { t, token, session } = await deviceWithRefresh();
    const next = await refreshed(t, token);
    expect(await t.ik.devices.validate(next.token)).not.toBeNull();
    expect(await t.ik.devices.refresh({ token })).toEqual({ status: "refused", reason: "reused" });
    expect(await t.ik.devices.validate(next.token)).toBeNull();
    expect(await t.ik.devices.validate(token)).toBeNull();
    expect(await t.ik.devices.refresh({ token: next.token })).toEqual({
      status: "refused",
      reason: "no_session",
    });
    expect(t.audit.ofType("session.revoked").at(-1)).toMatchObject({
      sessionId: session.id,
      reason: "refresh_reuse",
    });
  });

  it("validate with the previous token ends nothing; an older generation is reuse", async () => {
    const { t, token, session } = await deviceWithRefresh();
    const second = await refreshed(t, token);
    expect(await t.ik.devices.validate(token)).toBeNull();
    expect(await t.ik.devices.validate(second.token)).not.toBeNull();
    const third = await refreshed(t, second.token);
    expect(await t.ik.devices.validate(third.token)).not.toBeNull();
    // `token` is retired now: two refreshes later it still ends the session.
    expect(await t.ik.devices.refresh({ token })).toEqual({ status: "refused", reason: "reused" });
    expect(await t.ik.devices.validate(third.token)).toBeNull();
    expect((await t.store.sessions.findById(session.id))?.revokeReason).toBe("refresh_reuse");
  });

  it("lost response: the previous token refreshes again while the current is unused", async () => {
    const { t, token } = await deviceWithRefresh();
    const lost = await refreshed(t, token);
    const retry = await t.ik.devices.refresh({ token });
    if (retry.status !== "refreshed") throw new Error(retry.reason);
    expect(retry.token).not.toBe(lost.token);
    // The device never received `lost`; presenting it would be reuse (see the retired-token tests).
    expect(await t.ik.devices.validate(retry.token)).not.toBeNull();
    expect(t.audit.ofType("device_session.refreshed").at(-1)).toMatchObject({
      reason: "lost_response",
    });
    // Now the current token was used: the previous one counts as reuse.
    expect(await t.ik.devices.refresh({ token })).toEqual({ status: "refused", reason: "reused" });
  });

  it("parallel refreshes that all read before any write: exactly one wins", async () => {
    const rounds = refreshRounds();
    const { t, token } = await deviceWithRefresh({ admit: rounds.admit }, null, rounds.store);
    const results = await refreshInRounds(t, token, rounds, [10]);
    const winners = results.filter((r) => r.status === "refreshed");
    expect(winners).toHaveLength(1);
    expect(results.filter((r) => r.status === "refused" && r.reason === "no_session")).toHaveLength(
      9,
    );
    const [winner] = winners;
    if (winner?.status !== "refreshed") throw new Error("no winner");
    expect(await t.ik.devices.validate(winner.token)).not.toBeNull();
  });

  // One by one, each later call reads after the earlier write: it sees the token as previous
  // with an unused current token, so it is a lost-response refresh and wins.
  const refreshOrders: [string, number[]][] = [
    ["one by one", Array.from({ length: 10 }, () => 1)],
    ["in mixed rounds", [3, 4, 3]],
  ];
  it.each(refreshOrders)(
    "refreshes %s: one current token, the original previous, every other answer retired",
    async (_, sizes) => {
      const rounds = refreshRounds();
      const { t, token, session } = await deviceWithRefresh(
        { admit: rounds.admit },
        null,
        rounds.store,
      );
      const results = await refreshInRounds(t, token, rounds, sizes);
      const answers = results.flatMap((r) => (r.status === "refreshed" ? [r.token] : []));
      // One winner per round; every other call answers no_session.
      expect(answers).toHaveLength(sizes.length);
      expect(results.filter((r) => r.status === "refused" && r.reason !== "no_session")).toEqual(
        [],
      );
      const last = answers.at(-1);
      if (last === undefined) throw new Error("no winner");
      const earlier = answers.slice(0, -1);
      expect(await tokenState(t, last)).toBe("current");
      for (const answer of earlier) expect(await tokenState(t, answer)).toBe("retired");
      expect(await tokenState(t, token)).toBe("previous");
      expect((await t.store.sessions.findById(session.id))?.revokedAt).toBeNull();

      // A retired answer comes back: two parties hold tokens, so the session ends.
      const [retired] = earlier;
      if (retired === undefined) throw new Error("no retired token");
      expect(await t.ik.devices.refresh({ token: retired })).toEqual({
        status: "refused",
        reason: "reused",
      });
      expect((await t.store.sessions.findById(session.id))?.revokeReason).toBe("refresh_reuse");
      expect(await t.ik.devices.validate(last)).toBeNull();
    },
  );

  it("chain: refreshes never pass the chain's first creation plus maxChainSeconds", async () => {
    const { t, token, session } = await deviceWithRefresh({
      lifetimeSeconds: 3600,
      refresh: { maxChainSeconds: 7200 },
    });
    const chainEnd = new Date(session.createdAt.getTime() + 7_200_000);
    expect(session.chainExpiresAt).toEqual(chainEnd);
    t.clock.advanceSeconds(3000);
    const first = await refreshed(t, token);
    expect(first.session.expiresAt).toEqual(new Date(t.clock.now().getTime() + 3_600_000));
    t.clock.advanceSeconds(3000);
    const second = await refreshed(t, first.token);
    expect(second.session.expiresAt).toEqual(chainEnd);
    expect(second.session.chainExpiresAt).toEqual(chainEnd);
    t.clock.advanceSeconds(1199);
    expect(await t.ik.devices.refresh({ token: second.token })).toEqual({
      status: "refused",
      reason: "chain_ended",
    });
    t.clock.advanceSeconds(1);
    expect(await t.ik.devices.validate(second.token)).toBeNull();
  });

  it("proof: a bound key needs a fresh single-use challenge of this session", async () => {
    const key = await createSoftwareDeviceKey();
    const { t, user, token, session } = await deviceWithRefresh({}, key);
    expect(await t.ik.devices.refresh({ token })).toEqual({
      status: "refused",
      reason: "proof_required",
    });

    // A challenge of another session of the same key.
    const tablet = await t.ik.devices.create({
      sessionToken: user.token,
      deviceId: "tablet",
      publicKey: key.publicJwk,
    });
    if (tablet.status !== "created") throw new Error(tablet.status);
    const foreign = await t.ik.devices.challenge(tablet.token);
    if (!foreign) throw new Error("no challenge");
    const foreignProof = {
      challenge: foreign.challenge,
      signature: await key.prove(session.id, foreign.challenge),
    };
    expect(await t.ik.devices.refresh({ token, proof: foreignProof })).toEqual({
      status: "refused",
      reason: "proof_failed",
    });

    // A wrong key.
    const other = await createSoftwareDeviceKey();
    const c1 = await t.ik.devices.challenge(token);
    if (!c1) throw new Error("no challenge");
    expect(
      await t.ik.devices.refresh({
        token,
        proof: { challenge: c1.challenge, signature: await other.prove(session.id, c1.challenge) },
      }),
    ).toEqual({ status: "refused", reason: "proof_failed" });
    // The challenge is used now, also by a failed attempt.
    expect(
      await t.ik.devices.refresh({
        token,
        proof: { challenge: c1.challenge, signature: await key.prove(session.id, c1.challenge) },
      }),
    ).toEqual({ status: "refused", reason: "proof_failed" });

    // An expired challenge.
    const c2 = await t.ik.devices.challenge(token);
    if (!c2) throw new Error("no challenge");
    expect(c2.expiresAt).toEqual(new Date(t.clock.now().getTime() + 120_000));
    t.clock.advanceSeconds(120);
    expect(
      await t.ik.devices.refresh({
        token,
        proof: { challenge: c2.challenge, signature: await key.prove(session.id, c2.challenge) },
      }),
    ).toEqual({ status: "refused", reason: "proof_failed" });

    const c3 = await t.ik.devices.challenge(token);
    if (!c3) throw new Error("no challenge");
    const ok = await t.ik.devices.refresh({
      token,
      proof: { challenge: c3.challenge, signature: await key.prove(session.id, c3.challenge) },
    });
    expect(ok.status).toBe("refreshed");
    expect(t.audit.ofType("device_session.proof_failed").map((e) => e.reason)).toEqual([
      "missing",
      "wrong_session",
      "bad_signature",
      "unknown_challenge",
      "expired_challenge",
    ]);
  });

  it("proof binding: a signature over this challenge with another session id fails", async () => {
    const key = await createSoftwareDeviceKey("EdDSA");
    const { t, user, token, session } = await deviceWithRefresh({ keyAlgorithms: ["EdDSA"] }, key);
    const tablet = await t.ik.devices.create({
      sessionToken: user.token,
      deviceId: "tablet",
      publicKey: key.publicJwk,
    });
    if (tablet.status !== "created") throw new Error(tablet.status);
    const challenge = await t.ik.devices.challenge(token);
    if (!challenge) throw new Error("no challenge");
    expect(
      await t.ik.devices.refresh({
        token,
        proof: {
          challenge: challenge.challenge,
          signature: await key.prove(tablet.session.id, challenge.challenge),
        },
      }),
    ).toEqual({ status: "refused", reason: "proof_failed" });
    // The control: the same key and a fresh challenge with this session's id pass.
    const fresh = await t.ik.devices.challenge(token);
    if (!fresh) throw new Error("no challenge");
    expect(
      (
        await t.ik.devices.refresh({
          token,
          proof: {
            challenge: fresh.challenge,
            signature: await key.prove(session.id, fresh.challenge),
          },
        })
      ).status,
    ).toBe("refreshed");
  });

  it("challenge: only for a live session with a key; previous token only when lost", async () => {
    const key = await createSoftwareDeviceKey();
    const { t, user, token, session } = await deviceWithRefresh({}, key);
    const keyless = await t.ik.devices.create({ sessionToken: user.token, deviceId: "tablet" });
    if (keyless.status !== "created") throw new Error(keyless.status);
    expect(await t.ik.devices.challenge(keyless.token)).toBeNull();
    expect(await t.ik.devices.challenge(user.token)).toBeNull();

    const c1 = await t.ik.devices.challenge(token);
    if (!c1) throw new Error("no challenge");
    const lost = await t.ik.devices.refresh({
      token,
      proof: { challenge: c1.challenge, signature: await key.prove(session.id, c1.challenge) },
    });
    if (lost.status !== "refreshed") throw new Error(lost.reason);
    // The answer was lost: the previous token gets a challenge and refreshes again.
    const c2 = await t.ik.devices.challenge(token);
    if (!c2) throw new Error("no challenge for the previous token");
    const retry = await t.ik.devices.refresh({
      token,
      proof: { challenge: c2.challenge, signature: await key.prove(session.id, c2.challenge) },
    });
    if (retry.status !== "refreshed") throw new Error(retry.reason);
    expect(await t.ik.devices.validate(retry.token)).not.toBeNull();
    expect(await t.ik.devices.challenge(token)).toBeNull();
    await t.ik.devices.revokeAll(user.account.id);
    expect(await t.ik.devices.challenge(retry.token)).toBeNull();
  });

  it("admit can refuse a refresh", async () => {
    let allow = true;
    const { t, token } = await deviceWithRefresh({
      admit: (request) => request.operation === "create" || allow,
    });
    allow = false;
    expect(await t.ik.devices.refresh({ token })).toEqual({
      status: "refused",
      reason: "refused_by_policy",
    });
    allow = true;
    expect((await t.ik.devices.refresh({ token })).status).toBe("refreshed");
  });

  it("a refused device_session.refreshed throws; the device refreshes again", async () => {
    const { t, token } = await deviceWithRefresh();
    const emit = t.audit.emit.bind(t.audit);
    let failing = true;
    t.audit.emit = (event) => {
      if (failing && event.type === "device_session.refreshed") throw new Error("sink down");
      return emit(event);
    };
    await expect(t.ik.devices.refresh({ token })).rejects.toThrow("sink down");
    failing = false;
    const again = await refreshed(t, token);
    expect(await t.ik.devices.validate(again.token)).not.toBeNull();
  });

  it("secrets: refresh and proof events carry no token, challenge, signature or key", async () => {
    const key = await createSoftwareDeviceKey();
    const { t, token, session } = await deviceWithRefresh({}, key);
    const c1 = await t.ik.devices.challenge(token);
    if (!c1) throw new Error("no challenge");
    const signature = await key.prove(session.id, c1.challenge);
    const bad = await t.ik.devices.refresh({
      token,
      proof: { challenge: c1.challenge, signature: flippedSignature(signature) },
    });
    expect(bad).toEqual({ status: "refused", reason: "proof_failed" });
    const c2 = await t.ik.devices.challenge(token);
    if (!c2) throw new Error("no challenge");
    const signature2 = await key.prove(session.id, c2.challenge);
    const next = await t.ik.devices.refresh({
      token,
      proof: { challenge: c2.challenge, signature: signature2 },
    });
    if (next.status !== "refreshed") throw new Error(next.reason);
    const events = JSON.stringify(t.audit.events);
    expect(events).toContain("device_session.refreshed");
    for (const secret of [
      token,
      next.token,
      c1.challenge,
      c2.challenge,
      signature,
      signature2,
      String(key.publicJwk.x),
      String(key.publicJwk.y),
    ]) {
      expect(events).not.toContain(secret);
    }
  });

  it("requireKey refuses a keyless session made before the switch with key_required", async () => {
    const store = createMemoryStore();
    const hashKey = new Uint8Array(randomBytes(32));
    const before = setup({
      store,
      hashKey,
      devices: { endSourceSession: false, refresh: { enabled: true } },
    });
    const user = await before.signIn("switch@example.org");
    const keyless = await before.ik.devices.create({ sessionToken: user.token, deviceId: "old" });
    if (keyless.status !== "created") throw new Error(keyless.status);
    const key = await createSoftwareDeviceKey();
    const keyed = await before.ik.devices.create({
      sessionToken: user.token,
      deviceId: "new",
      publicKey: key.publicJwk,
    });
    if (keyed.status !== "created") throw new Error(keyed.status);

    const after = setup({
      store,
      hashKey,
      devices: { endSourceSession: false, requireKey: true, refresh: { enabled: true } },
    });
    expect(await after.ik.devices.refresh({ token: keyless.token })).toEqual({
      status: "refused",
      reason: "key_required",
    });
    // The refusal ends nothing: the session runs to its fixed end, then a new sign-in is needed.
    expect(await after.ik.devices.validate(keyless.token)).not.toBeNull();
    expect(after.audit.ofType("device_session.refreshed")).toEqual([]);

    const challenge = await after.ik.devices.challenge(keyed.token);
    if (!challenge) throw new Error("no challenge");
    const proof = {
      challenge: challenge.challenge,
      signature: await key.prove(keyed.session.id, challenge.challenge),
    };
    expect((await after.ik.devices.refresh({ token: keyed.token, proof })).status).toBe(
      "refreshed",
    );
  });

  it("requireKey keeps reuse detection for a keyless session", async () => {
    const store = createMemoryStore();
    const hashKey = new Uint8Array(randomBytes(32));
    const before = setup({
      store,
      hashKey,
      devices: { endSourceSession: false, refresh: { enabled: true } },
    });
    const user = await before.signIn("reuse-switch@example.org");
    const created = await before.ik.devices.create({ sessionToken: user.token, deviceId: "old" });
    if (created.status !== "created") throw new Error(created.status);
    const t0 = created.token;
    const refreshed = await before.ik.devices.refresh({ token: t0 });
    if (refreshed.status !== "refreshed") throw new Error(refreshed.status);
    const t1 = refreshed.token;

    const after = setup({
      store,
      hashKey,
      devices: { endSourceSession: false, requireKey: true, refresh: { enabled: true } },
    });
    // t1 is used, so t0 at refresh means that two parties hold tokens of the session.
    expect(await after.ik.devices.validate(t1)).not.toBeNull();
    expect(await after.ik.devices.refresh({ token: t0 })).toEqual({
      status: "refused",
      reason: "reused",
    });
    expect(await after.ik.devices.validate(t1)).toBeNull();
  });

  it("a missing account row at admit answers no_session", async () => {
    let asked = 0;
    const { t, token } = await deviceWithRefresh({
      admit: () => {
        asked += 1;
        return true;
      },
    });
    const findById = t.store.accounts.findById.bind(t.store.accounts);
    let reads = 0;
    t.store.accounts.findById = async (id) => {
      reads += 1;
      // The live check reads the account; the read at admit finds no row.
      return reads > 1 ? null : findById(id);
    };
    const before = asked;
    expect(await t.ik.devices.refresh({ token })).toEqual({
      status: "refused",
      reason: "no_session",
    });
    expect(asked).toBe(before);
  });
});

describe("device session refresh: refresh chains and reuse in the memory store", () => {
  runDeviceReuseCases("memory", () => createMemoryStore());
});

describe("device session refresh: retired tokens", () => {
  it("the previous token takes the lost-response path; the device's token revokes", async () => {
    const { t, token: t1, session } = await deviceWithRefresh();
    expect(await t.ik.devices.validate(t1)).not.toBeNull();
    // The device refreshes ahead and keeps T2 unused.
    const device = await refreshed(t, t1);
    // A copy of T1 refreshes: the lost-response path retires T2.
    const attacker = await refreshed(t, t1);
    expect(t.audit.ofType("device_session.refreshed").at(-1)).toMatchObject({
      reason: "lost_response",
    });
    expect(await t.ik.devices.validate(attacker.token)).not.toBeNull();
    // The device comes back with T2: two holders, the session ends.
    expect(await t.ik.devices.validate(device.token)).toBeNull();
    expect(await t.ik.devices.validate(attacker.token)).toBeNull();
    expect(t.audit.ofType("session.revoked").at(-1)).toMatchObject({
      sessionId: session.id,
      reason: "refresh_reuse",
    });
  });

  it("the retired token answers reused, also after the other holder refreshed on", async () => {
    const { t, token: t1, session } = await deviceWithRefresh();
    expect(await t.ik.devices.validate(t1)).not.toBeNull();
    const device = await refreshed(t, t1);
    const attacker = await refreshed(t, t1);
    expect(await t.ik.devices.validate(attacker.token)).not.toBeNull();
    const onward = await refreshed(t, attacker.token);
    expect(await t.ik.devices.validate(onward.token)).not.toBeNull();
    expect(await t.ik.devices.refresh({ token: device.token })).toEqual({
      status: "refused",
      reason: "reused",
    });
    expect(await t.ik.devices.validate(onward.token)).toBeNull();
    expect((await t.store.sessions.findById(session.id))?.revokeReason).toBe("refresh_reuse");
  });

  it("without a key, a second lost-response refresh is allowed; the old one revokes", async () => {
    const { t, token: t1, session } = await deviceWithRefresh();
    await refreshed(t, t1);
    const retry = await refreshed(t, t1);
    const again = await refreshed(t, t1);
    expect(t.audit.ofType("device_session.refreshed").at(-1)).toMatchObject({
      reason: "lost_response",
    });
    expect(await t.ik.devices.validate(retry.token)).toBeNull();
    expect((await t.store.sessions.findById(session.id))?.revokeReason).toBe("refresh_reuse");
    expect(await t.ik.devices.validate(again.token)).toBeNull();
  });

  it("with a key, lost-response refreshes may repeat; each replaced token revokes", async () => {
    const key = await createSoftwareDeviceKey();
    const { t, token: t1, session } = await deviceWithRefresh({}, key);
    const proved = async (token: string) => {
      const c = await t.ik.devices.challenge(token);
      if (!c) throw new Error("no challenge");
      const result = await t.ik.devices.refresh({
        token,
        proof: { challenge: c.challenge, signature: await key.prove(session.id, c.challenge) },
      });
      if (result.status !== "refreshed") throw new Error(result.reason);
      return result.token;
    };
    const lost1 = await proved(t1);
    const lost2 = await proved(t1);
    const kept = await proved(t1);
    expect(await t.ik.devices.validate(kept)).not.toBeNull();
    expect(lost1).not.toBe(lost2);
    // lost2 is a retired token now: a challenge for it ends the session.
    expect(await t.ik.devices.challenge(lost2)).toBeNull();
    expect(await t.ik.devices.validate(kept)).toBeNull();
    expect((await t.store.sessions.findById(session.id))?.revokeReason).toBe("refresh_reuse");
  });

  it("with a key, the first replaced token of several lost responses revokes", async () => {
    const key = await createSoftwareDeviceKey();
    const { t, token: t1, session } = await deviceWithRefresh({}, key);
    const proved = async (token: string) => {
      const c = await t.ik.devices.challenge(token);
      if (!c) throw new Error("no challenge");
      const result = await t.ik.devices.refresh({
        token,
        proof: { challenge: c.challenge, signature: await key.prove(session.id, c.challenge) },
      });
      if (result.status !== "refreshed") throw new Error(result.reason);
      return result.token;
    };
    const lost1 = await proved(t1);
    await proved(t1);
    const kept = await proved(t1);
    expect(await t.ik.devices.validate(kept)).not.toBeNull();
    // The later lost-response refreshes leave lost1 retired.
    expect(await t.ik.devices.validate(lost1)).toBeNull();
    expect(await t.ik.devices.validate(kept)).toBeNull();
    expect((await t.store.sessions.findById(session.id))?.revokeReason).toBe("refresh_reuse");
  });
});
