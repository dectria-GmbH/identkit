import { randomBytes } from "node:crypto";
import { expect, it } from "vitest";
import {
  createIdentkit,
  OperationRolledBackError,
  type DeviceAdmitRequest,
  type DeviceOptions,
} from "../src/index.js";
import type { IdentkitStore } from "../src/storage/types.js";
import { emailFirstPolicy, setup, testConfig } from "./helpers.js";

/**
 * Device session refresh chains, reuse and the rollback of `create`, against any store. `store`
 * returns the store to use; a database store is shared between tests, so every case uses its own
 * e-mail address and device id.
 */
const unique = () => randomBytes(6).toString("hex");

/**
 * An `admit` hook that can hold the next refresh after its read and before its
 * compare-and-set: `arm()` returns `atAdmit` (the refresh waits there) and `release`.
 */
function admitPause() {
  let pause: { reached: () => void; gate: Promise<void> } | null = null;
  const admit = async (request: DeviceAdmitRequest) => {
    const current = pause;
    if (request.operation === "refresh" && current) {
      pause = null;
      current.reached();
      await current.gate;
    }
    return true;
  };
  const arm = () => {
    const gate = Promise.withResolvers<void>();
    const atAdmit = Promise.withResolvers<void>();
    pause = { reached: () => atAdmit.resolve(), gate: gate.promise };
    return { atAdmit: atAdmit.promise, release: () => gate.resolve() };
  };
  return { admit, arm };
}

/**
 * A store whose device `markSeen` can be held: `arm()` returns `atWrite` (the next first-use or
 * `lastSeenAt` write waits there, after the read of `validate`) and `release`.
 */
function markSeenPause(inner: IdentkitStore) {
  let pause: { reached: () => void; gate: Promise<void> } | null = null;
  const sessions = inner.deviceSessions;
  if (!sessions) throw new Error("the store has no device sessions");
  const store: IdentkitStore = {
    ...inner,
    deviceSessions: {
      ...sessions,
      markSeen: async (...args: Parameters<typeof sessions.markSeen>) => {
        const current = pause;
        if (current) {
          pause = null;
          current.reached();
          await current.gate;
        }
        return sessions.markSeen(...args);
      },
    },
  };
  const arm = () => {
    const gate = Promise.withResolvers<void>();
    const atWrite = Promise.withResolvers<void>();
    pause = { reached: () => atWrite.resolve(), gate: gate.promise };
    return { atWrite: atWrite.promise, release: () => gate.resolve() };
  };
  return { store, arm };
}

export function runDeviceReuseCases(name: string, store: () => IdentkitStore) {
  /** A keyless device session with refresh on, from a fresh sign-in, and its first use. */
  async function device(options: { devices?: DeviceOptions; store?: IdentkitStore } = {}) {
    const t = setup({
      store: options.store ?? store(),
      devices: {
        endSourceSession: false,
        ...options.devices,
        refresh: { enabled: true, ...options.devices?.refresh },
      },
    });
    const user = await t.signIn(`reuse-${unique()}@example.org`);
    const result = await t.ik.devices.create({ sessionToken: user.token, deviceId: unique() });
    if (result.status !== "created") throw new Error(result.status);
    expect(await t.ik.devices.validate(result.token)).not.toBeNull();
    const refresh = async (token: string) => {
      const r = await t.ik.devices.refresh({ token });
      if (r.status !== "refreshed") throw new Error(`refresh: ${r.reason}`);
      return r.token;
    };
    const revokeReason = async () =>
      (await t.store.sessions.findById(result.session.id))?.revokeReason ?? null;
    return { t, user, token: result.token, sessionId: result.session.id, refresh, revokeReason };
  }

  it(`a thief who refreshes twice from the current token is caught by the device's token against ${name}`, async () => {
    const { t, token: t1, refresh, revokeReason } = await device();
    // The thief copies T1 (current, used) and refreshes twice: T1 is two generations old.
    const t2 = await refresh(t1);
    const t3 = await refresh(t2);
    expect(await t.ik.devices.validate(t3)).not.toBeNull();
    // The device comes back with T1: retired, so the session ends.
    expect(await t.ik.devices.refresh({ token: t1 })).toEqual({
      status: "refused",
      reason: "reused",
    });
    expect(await revokeReason()).toBe("refresh_reuse");
    expect(await t.ik.devices.validate(t3)).toBeNull();
  });

  it(`a retired token at validate or challenge ends the session against ${name}`, async () => {
    for (const call of ["validate", "challenge"] as const) {
      const { t, token: t1, refresh, revokeReason } = await device();
      // The thief intercepts the answer T2 and refreshes it once; the device keeps T1.
      const t2 = await refresh(t1);
      const t3 = await refresh(t2);
      expect(await t.ik.devices[call](t1)).toBeNull();
      expect(await revokeReason()).toBe("refresh_reuse");
      expect(await t.ik.devices.validate(t3)).toBeNull();
    }
  });

  it(`the previous token at validate ends nothing (the lost-response path stays open) against ${name}`, async () => {
    const { t, token: t1, refresh, revokeReason } = await device();
    const t2 = await refresh(t1);
    // T1 is the previous token, not retired: null, and nothing ends.
    expect(await t.ik.devices.validate(t1)).toBeNull();
    expect(await revokeReason()).toBeNull();
    expect(await t.ik.devices.validate(t2)).not.toBeNull();
  });

  it(`without a key, a device survives repeated lost answers, and each lost token still ends the session against ${name}`, async () => {
    const { t, token: t1, refresh, revokeReason } = await device();
    await refresh(t1); // answer lost
    const t3 = await refresh(t1); // lost-response retry
    expect(await t.ik.devices.validate(t3)).not.toBeNull();
    t.clock.advanceSeconds(86_400);
    const lost = await refresh(t3); // answer lost again
    const t5 = await refresh(t3); // a second lost-response retry in the same session
    const lostAgain = await refresh(t3); // and a third, from one previous token
    expect(lostAgain).not.toBe(t5);
    expect(await revokeReason()).toBeNull();
    // A token that a retry replaced comes back: two holders, the session ends.
    expect(await t.ik.devices.validate(lost)).toBeNull();
    expect(await revokeReason()).toBe("refresh_reuse");
    expect(await t.ik.devices.validate(lostAgain)).toBeNull();
  });

  it(`parallel lost-response retries leave at most one live token against ${name}`, async () => {
    const { t, token: t1, refresh, revokeReason } = await device();
    await refresh(t1);
    const retries = await Promise.all(
      Array.from({ length: 6 }, () => t.ik.devices.refresh({ token: t1 })),
    );
    const tokens = retries.flatMap((r) => (r.status === "refreshed" ? [r.token] : []));
    expect(tokens.length).toBeGreaterThanOrEqual(1);
    // Every loser that did not win the store's compare-and-set answers no_session.
    for (const r of retries) {
      if (r.status === "refused") expect(r.reason).toBe("no_session");
    }
    // Of the tokens handed out, at most one validates: any other is retired and ends the session.
    let live = 0;
    for (const token of tokens) if ((await t.ik.devices.validate(token)) !== null) live += 1;
    expect(live).toBeLessThanOrEqual(1);
    if (tokens.length > 1) expect(await revokeReason()).toBe("refresh_reuse");
  });

  it(`a refresh that loses to another holder's lost-response refresh ends the session against ${name}`, async () => {
    const pause = admitPause();
    const {
      t,
      token: t1,
      refresh,
      revokeReason,
    } = await device({
      devices: { admit: pause.admit },
    });
    const t2 = await refresh(t1); // the device holds T2, unused; a copy of T1 is elsewhere
    const { atAdmit, release } = pause.arm();
    // The device's refresh with T2 reads the row and waits before its compare-and-set.
    const deviceRefresh = t.ik.devices.refresh({ token: t2 });
    await atAdmit;
    // The other holder of T1 takes the lost-response path: T2 is retired.
    const other = await refresh(t1);
    release();
    expect(await deviceRefresh).toEqual({ status: "refused", reason: "reused" });
    expect(await revokeReason()).toBe("refresh_reuse");
    expect(await t.ik.devices.validate(other)).toBeNull();
  });

  it(`a refresh that loses to a refresh with the same token answers no_session and ends nothing against ${name}`, async () => {
    const pause = admitPause();
    const {
      t,
      token: t1,
      refresh,
      revokeReason,
    } = await device({
      devices: { admit: pause.admit },
    });
    const { atAdmit, release } = pause.arm();
    const slow = t.ik.devices.refresh({ token: t1 });
    await atAdmit;
    const winner = await refresh(t1);
    release();
    expect(await slow).toEqual({ status: "refused", reason: "no_session" });
    expect(await revokeReason()).toBeNull();
    expect(await t.ik.devices.validate(winner)).not.toBeNull();
  });

  it(`validate whose first-use write loses to another holder's lost-response refresh ends the session against ${name}`, async () => {
    const pause = markSeenPause(store());
    const { t, token: t1, refresh, revokeReason } = await device({ store: pause.store });
    const t2 = await refresh(t1); // the device holds T2, unused; a copy of T1 is elsewhere
    const { atWrite, release } = pause.arm();
    // The device's first use of T2 reads T2 as current and waits before its first-use write.
    const deviceValidate = t.ik.devices.validate(t2);
    await atWrite;
    // The other holder of T1 takes the lost-response path: T2 is retired.
    const other = await refresh(t1);
    release();
    expect(await deviceValidate).toBeNull();
    expect(await revokeReason()).toBe("refresh_reuse");
    expect(await t.ik.devices.validate(other)).toBeNull();
  });

  it(`validate whose first-use write loses to a refresh with the same token ends nothing against ${name}`, async () => {
    const pause = markSeenPause(store());
    const { t, token: t1, refresh, revokeReason } = await device({ store: pause.store });
    const t2 = await refresh(t1);
    const { atWrite, release } = pause.arm();
    const slow = t.ik.devices.validate(t2);
    await atWrite;
    // The device refreshes with T2 meanwhile: T2 becomes the previous token, not retired.
    const t3 = await refresh(t2);
    release();
    expect(await slow).toBeNull();
    expect(await revokeReason()).toBeNull();
    expect(await t.ik.devices.validate(t3)).not.toBeNull();
  });

  it(`challenge with a retired token ends the session also after refresh is turned off against ${name}`, async () => {
    const { t, token: t1, refresh, revokeReason } = await device();
    const t2 = await refresh(t1);
    await refresh(t2); // T1 is retired
    const refreshOff = createIdentkit({
      config: testConfig,
      policy: emailFirstPolicy,
      isPrivilegedAccount: () => false,
      store: t.store,
      hasher: t.hasher,
      sealer: t.sealer,
      mail: t.mail,
      audit: t.audit,
      clock: t.clock,
      devices: { endSourceSession: false },
    });
    expect(await refreshOff.devices.challenge(t2)).toBeNull(); // previous: nothing ends
    expect(await revokeReason()).toBeNull();
    expect(await refreshOff.devices.challenge(t1)).toBeNull();
    expect(await revokeReason()).toBe("refresh_reuse");
  });

  it(`signOut with a retired token ends the session as reuse against ${name}`, async () => {
    const { t, token: t1, refresh, revokeReason } = await device();
    const t2 = await refresh(t1);
    // The control: the previous token signs nothing out and ends nothing.
    expect(await t.ik.devices.signOut(t1)).toBe(false);
    expect(await revokeReason()).toBeNull();
    expect(await t.ik.devices.validate(t2)).not.toBeNull();
    const t3 = await refresh(t2);
    expect(await t.ik.devices.signOut(t1)).toBe(false);
    expect(await revokeReason()).toBe("refresh_reuse");
    expect(await t.ik.devices.validate(t3)).toBeNull();
  });

  it(`a store error at the rollback revoke of create gets a second attempt against ${name}`, async () => {
    const inner = store();
    let failures = 0;
    const flaky: IdentkitStore = {
      ...inner,
      sessions: {
        ...inner.sessions,
        revoke: async (id, at, reason) => {
          if (reason === "rolled_back" && failures > 0) {
            failures -= 1;
            throw new Error("store down");
          }
          return inner.sessions.revoke(id, at, reason);
        },
      },
    };
    const t = setup({ store: flaky, devices: { endSourceSession: false } });
    const user = await t.signIn(`rollback-retry-${unique()}@example.org`);
    const emit = t.audit.emit.bind(t.audit);
    let refused: string | null = null;
    t.audit.emit = (event) => {
      if (event.type === refused) throw new Error("sink down");
      return emit(event);
    };
    // Branch 1: the sink refuses device_session.created; the first revoke attempt fails.
    const first = unique();
    refused = "device_session.created";
    failures = 1;
    await expect(
      t.ik.devices.create({ sessionToken: user.token, deviceId: first }),
    ).rejects.toBeInstanceOf(OperationRolledBackError);
    expect(failures).toBe(0);
    refused = null;
    expect((await t.ik.devices.list(user.account.id)).map((s) => s.device.id)).not.toContain(first);

    // Branch 2: the sink refuses session.revoked of the replaced session.
    const second = unique();
    expect((await t.ik.devices.create({ sessionToken: user.token, deviceId: second })).status).toBe(
      "created",
    );
    refused = "session.revoked";
    failures = 1;
    await expect(
      t.ik.devices.create({ sessionToken: user.token, deviceId: second }),
    ).rejects.toThrow("sink down");
    expect(failures).toBe(0);
    refused = null;
    expect((await t.ik.devices.list(user.account.id)).map((s) => s.device.id)).not.toContain(
      second,
    );
  });

  it(`create reports its own failure when the rollback cannot read an ended session against ${name}`, async () => {
    const inner = store();
    let armed = false;
    let attempts = 0;
    let readFails = false;
    const flaky: IdentkitStore = {
      ...inner,
      sessions: {
        ...inner.sessions,
        revoke: async (id, at, reason) => {
          if (reason === "rolled_back" && armed) {
            attempts += 1;
            if (attempts === 1) throw new Error("store down");
            // Between the two attempts, another call ended the session.
            armed = false;
            await inner.sessions.revoke(id, at, "signed_out");
            readFails = true;
            return false;
          }
          return inner.sessions.revoke(id, at, reason);
        },
        findById: async (id) => {
          if (readFails) {
            readFails = false;
            throw new Error("read down");
          }
          return inner.sessions.findById(id);
        },
      },
    };
    const t = setup({ store: flaky, devices: { endSourceSession: false } });
    const user = await t.signIn(`reuse-rollback-read-${unique()}@example.org`);
    const emit = t.audit.emit.bind(t.audit);
    let refused: string | null = null;
    t.audit.emit = (event) => {
      if (event.type === refused) throw new Error("sink down");
      return emit(event);
    };
    const arm = () => {
      armed = true;
      attempts = 0;
    };

    // The sink refuses device_session.created.
    const first = unique();
    refused = "device_session.created";
    arm();
    await expect(
      t.ik.devices.create({ sessionToken: user.token, deviceId: first }),
    ).rejects.toBeInstanceOf(OperationRolledBackError);
    expect(attempts).toBe(2);
    expect(readFails).toBe(false);
    refused = null;
    expect((await t.ik.devices.list(user.account.id)).map((s) => s.device.id)).not.toContain(first);

    // The sink refuses session.revoked of the replaced session.
    const second = unique();
    expect((await t.ik.devices.create({ sessionToken: user.token, deviceId: second })).status).toBe(
      "created",
    );
    refused = "session.revoked";
    arm();
    await expect(
      t.ik.devices.create({ sessionToken: user.token, deviceId: second }),
    ).rejects.toThrow("sink down");
    expect(attempts).toBe(2);
    expect(readFails).toBe(false);
    refused = null;
    expect((await t.ik.devices.list(user.account.id)).map((s) => s.device.id)).not.toContain(
      second,
    );
  });

  it(`create records the revoked sessions when its rollback fails or loses its reply against ${name}`, async () => {
    const inner = store();
    let failures = 0;
    let commitThenFail = false;
    const flaky: IdentkitStore = {
      ...inner,
      sessions: {
        ...inner.sessions,
        revoke: async (id, at, reason) => {
          if (reason === "rolled_back" && commitThenFail) {
            commitThenFail = false;
            await inner.sessions.revoke(id, at, reason);
            throw new Error("reply lost");
          }
          if (reason === "rolled_back" && failures > 0) {
            failures -= 1;
            throw new Error("store down");
          }
          return inner.sessions.revoke(id, at, reason);
        },
      },
    };
    const t = setup({ store: flaky, devices: { endSourceSession: false } });
    const user = await t.signIn(`reuse-r3n2-${unique()}@example.org`);
    const deviceId = unique();
    const first = await t.ik.devices.create({ sessionToken: user.token, deviceId });
    if (first.status !== "created") throw new Error(first.status);
    const emit = t.audit.emit.bind(t.audit);
    let refuseOnce: string | null = null;
    t.audit.emit = (event) => {
      if (event.type === refuseOnce) {
        refuseOnce = null;
        throw new Error("sink down");
      }
      return emit(event);
    };
    const revoked = () =>
      t.audit.ofType("session.revoked").map((e) => [e.sessionId, e.reason] as const);

    // Both rollback attempts fail: the store's error goes up, the replaced session is recorded.
    refuseOnce = "device_session.created";
    failures = 2;
    await expect(t.ik.devices.create({ sessionToken: user.token, deviceId })).rejects.toThrow(
      "store down",
    );
    expect(failures).toBe(0);
    expect(revoked()).toContainEqual([first.session.id, "replaced"]);

    // The first rollback attempt commits and loses its reply: the rollback is recorded.
    const second = unique();
    expect((await t.ik.devices.create({ sessionToken: user.token, deviceId: second })).status).toBe(
      "created",
    );
    const before = new Set(revoked().map(([id]) => id));
    refuseOnce = "session.revoked";
    commitThenFail = true;
    await expect(
      t.ik.devices.create({ sessionToken: user.token, deviceId: second }),
    ).rejects.toThrow("sink down");
    expect(commitThenFail).toBe(false);
    const rolledBack = revoked().filter(
      ([id, reason]) => !before.has(id) && reason === "rolled_back",
    );
    expect(rolledBack).toHaveLength(1);
  });
}
