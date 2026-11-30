import { randomBytes } from "node:crypto";
import { expect, it } from "vitest";
import {
  OperationRolledBackError,
  type DeviceAdmitRequest,
  type DeviceOptions,
} from "../src/index.js";
import type { IdentkitStore } from "../src/storage/types.js";
import { setup } from "./helpers.js";

/**
 * Device session refresh chains and reuse (review r2), against any store. `store` returns the
 * store to use; a database store is shared between tests, so every case uses its own e-mail
 * address and device id.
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

  it(`R2-L1: a thief who refreshes twice from the current token is caught by the device's token against ${name}`, async () => {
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

  it(`R2-L1: a retired token at validate or challenge ends the session against ${name}`, async () => {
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

  it(`R2-L1: the previous token at validate ends nothing (the lost-response path stays open) against ${name}`, async () => {
    const { t, token: t1, refresh, revokeReason } = await device();
    const t2 = await refresh(t1);
    // T1 is the previous token, not retired: null, and nothing ends.
    expect(await t.ik.devices.validate(t1)).toBeNull();
    expect(await revokeReason()).toBeNull();
    expect(await t.ik.devices.validate(t2)).not.toBeNull();
  });

  it(`R2-L4: without a key, a device survives repeated lost answers, and each lost token still ends the session against ${name}`, async () => {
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

  it(`R2-L4: parallel lost-response retries leave at most one live token against ${name}`, async () => {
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

  it(`R2-L2: a refresh that loses to another holder's lost-response refresh ends the session against ${name}`, async () => {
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

  it(`R2-L2: a refresh that loses to a refresh with the same token answers no_session and ends nothing against ${name}`, async () => {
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

  it(`R2-N1: signOut with a retired token ends the session as reuse against ${name}`, async () => {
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

  it(`R2-N3: a store error at the rollback revoke of create gets a second attempt against ${name}`, async () => {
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
    const user = await t.signIn(`reuse-n3-${unique()}@example.org`);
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
}
