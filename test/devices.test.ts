import { generateKeyPairSync } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  createMemoryStore,
  InvalidArgumentError,
  NotConfiguredError,
  OperationRolledBackError,
  type AllSessionsRevokedEvent,
  type CreateDeviceSessionInput,
  type DeviceOptions,
  type DevicePublicJwk,
} from "../src/index.js";
import type { SessionRecord } from "../src/storage/types.js";
import { RELEASED_SESSION_TOKEN_PATTERN } from "./compat-vectors.js";
import { deviceRow, token43 } from "./device-helpers.js";
import { emailFirstPolicy, setup, type SetupOptions } from "./helpers.js";

const PAYLOAD = "a".repeat(64);
/** Both approval levels, so every approval path is reachable. */
const bothLevels = {
  policy: { ...emailFirstPolicy, approvalEvidenceLevels: ["signature", "code-confirmation"] },
} satisfies SetupOptions;

/** Puts a device session row into the store, as `devices.create` would. */
async function insertDevice(t: ReturnType<typeof setup>, row: SessionRecord): Promise<void> {
  const devices = t.store.deviceSessions;
  if (!devices) throw new Error("store has no deviceSessions");
  const result = await devices.insert(row, {
    maxLive: 10,
    at: t.clock.now(),
    idleSince: null,
    exclusiveDeviceId: false,
  });
  if (result.status !== "inserted") throw new Error(result.status);
}

/** Every interactive path that takes a session token, with its refusal for a missing session. */
async function interactivePaths(t: ReturnType<typeof setup>, token: string) {
  return {
    validate: await t.ik.sessions.validate(token),
    requireStepUp: await t.ik.sessions.requireStepUp(token),
    rotate: await t.ik.sessions.rotate(token),
    requestEmailCode: await t.ik.stepUp.requestEmailCode(token),
    startPasskey: await t.ik.stepUp.startPasskey(token),
    verifyTotp: await t.ik.stepUp.verifyTotp(token, { code: "000000" }),
    approvalStart: await t.ik.approvals.start({ sessionToken: token, payloadHash: PAYLOAD }),
    approvalVerify: await t.ik.approvals.verify({
      sessionToken: token,
      payloadHash: PAYLOAD,
      approvalId: token43(),
      code: "000000",
    }),
  };
}

const refusedEverywhere = {
  validate: null,
  requireStepUp: { ok: false, reason: "no_session" },
  rotate: null,
  requestEmailCode: { status: "denied", reason: "no_session" },
  startPasskey: { status: "denied", reason: "no_session" },
  verifyTotp: expect.objectContaining({ status: "denied", reason: "no_session" }),
  approvalStart: { status: "denied", reason: "no_session" },
  approvalVerify: { status: "failed", reason: "no_session" },
};

describe("device sessions on the interactive paths (D2)", () => {
  it("D2 shape: a prefixed device token is refused before any read, even where an interactive row holds its digest", async () => {
    const t = setup(bothLevels);
    const user = await t.signIn("shape@example.org");
    // The control first: a 43-character token of an interactive row passes every check.
    expect(await t.ik.sessions.validate(user.token)).not.toBeNull();
    const deviceToken = `ikds_${token43()}`;
    // An interactive row under the device token's digest: only the shape check stands between.
    const row = deviceRow(
      user.account.id,
      await t.hasher.digest("session-token", deviceToken),
      t.clock.now(),
      {
        kind: "interactive",
        device: null,
        stepUp: { method: "email_otp", at: t.clock.now() },
      },
    );
    await t.store.sessions.insert(row);
    expect(await interactivePaths(t, deviceToken)).toEqual(refusedEverywhere);
    expect(await t.ik.sessions.revoke(deviceToken)).toBe(false);
    expect((await t.store.sessions.findById(row.id))?.revokedAt).toBeNull();
  });

  it("D2 kind: a device row found by a 43-character token is refused by every interactive path", async () => {
    const t = setup(bothLevels);
    const user = await t.signIn("kind@example.org");
    const token = token43();
    const row = deviceRow(
      user.account.id,
      await t.hasher.digest("session-token", token),
      t.clock.now(),
      {
        stepUp: { method: "email_otp", at: t.clock.now() },
      },
    );
    await insertDevice(t, row);
    expect(await interactivePaths(t, token)).toEqual(refusedEverywhere);
    // The row is untouched: the kind check refuses, it does not revoke.
    expect((await t.store.sessions.findById(row.id))?.revokedAt).toBeNull();
  });
});

describe("revocation paths end device sessions (D5)", () => {
  it("D5 disable: accounts.disable revokes the account's device sessions", async () => {
    const t = setup();
    const user = await t.signIn("disable@example.org");
    const row = deviceRow(user.account.id, token43(), t.clock.now());
    await insertDevice(t, row);
    await t.ik.accounts.disable(user.account.id);
    const after = await t.store.sessions.findById(row.id);
    expect(after?.revokedAt).not.toBeNull();
    expect(after?.revokeReason).toBe("revoked_all");
  });

  it("D5 sign-out everywhere: sessions.revokeAll ends device sessions; the hook names them; a device session can be the one kept", async () => {
    const events: AllSessionsRevokedEvent[] = [];
    const t = setup({ onAllSessionsRevoked: (event) => void events.push(event) });
    const user = await t.signIn("everywhere@example.org");
    const phone = deviceRow(user.account.id, token43(), t.clock.now());
    const tablet = deviceRow(user.account.id, token43(), t.clock.now());
    await insertDevice(t, phone);
    await insertDevice(t, tablet);
    expect(await t.ik.sessions.revokeAll(user.account.id, { exceptSessionId: tablet.id })).toBe(2);
    expect(events.at(-1)).toEqual({
      accountId: user.account.id,
      exceptSessionId: tablet.id,
      revokedSessionIds: [user.session.id, phone.id],
      revokedDeviceSessionIds: [phone.id],
    });
    expect((await t.store.sessions.findById(phone.id))?.revokedAt).not.toBeNull();
    expect((await t.store.sessions.findById(tablet.id))?.revokedAt).toBeNull();
    expect(await t.ik.sessions.validate(user.token)).toBeNull();
  });

  it("D5 credential change: a passkey registration ends device sessions by default", async () => {
    const t = setup();
    const user = await t.signIn("passkey@example.org");
    const row = deviceRow(user.account.id, token43(), t.clock.now());
    await insertDevice(t, row);
    await t.registerPasskey(user.token);
    expect((await t.store.sessions.findById(row.id))?.revokedAt).not.toBeNull();
  });
});

/** Signs in and returns the identkit with device sessions on. */
async function deviceUser(options: SetupOptions = {}, email = "device@example.org") {
  const t = setup({ ...options, devices: options.devices ?? {} });
  const user = await t.signIn(email);
  return { t, user };
}

async function created(
  t: ReturnType<typeof setup>,
  input: Partial<CreateDeviceSessionInput> & { sessionToken: string },
) {
  const result = await t.ik.devices.create({ deviceId: "device-1", ...input });
  if (result.status !== "created") throw new Error(`create: ${result.status}`);
  return result;
}

/** A P-256 key pair as public JWK, from node:crypto. */
function p256() {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  return { publicJwk: publicKey.export({ format: "jwk" }) as DevicePublicJwk, privateKey };
}

/** A thunk that sets identkit up with these device options. */
const base =
  (devices: DeviceOptions, extra: Partial<SetupOptions> = {}) =>
  () =>
    setup({ ...extra, devices });

describe("device sessions: options and setup", () => {
  it("without the option every devices call throws NotConfiguredError", async () => {
    const t = setup();
    const calls = [
      t.ik.devices.create({ sessionToken: "x", deviceId: "d" }),
      t.ik.devices.validate("x"),
      t.ik.devices.challenge("x"),
      t.ik.devices.refresh({ token: "x" }),
      t.ik.devices.signOut("x"),
      t.ik.devices.list("a"),
      t.ik.devices.revoke({ accountId: "a", sessionId: "s", by: "principal" }),
      t.ik.devices.revokeAll("a"),
    ];
    for (const call of calls) {
      await expect(call).rejects.toThrow(NotConfiguredError);
      await expect(call).rejects.toMatchObject({ message: expect.stringContaining("devices") });
    }
  });

  it("refuses invalid options, an overlapping prefix and a store without device sessions", () => {
    expect(base({ unknown: true } as DeviceOptions)).toThrow(InvalidArgumentError);
    expect(base({ lifetimeSeconds: 60 })).toThrow(InvalidArgumentError);
    expect(base({ lifetimeSeconds: 7200, idleTimeoutSeconds: 10_800 })).toThrow(
      /idleTimeoutSeconds/,
    );
    expect(base({ lifetimeSeconds: 86_400, refresh: { maxChainSeconds: 3600 } })).toThrow(
      /maxChainSeconds/,
    );
    expect(base({ refresh: { enabled: true, other: 1 } as never })).toThrow(InvalidArgumentError);
    expect(base({ keyAlgorithms: [] })).toThrow(InvalidArgumentError);
    expect(
      base({ prefix: "pat_" }, { apiTokens: { prefix: "pat_", allowedScopes: ["a"] } }),
    ).toThrow(/overlap/);
    expect(base({ prefix: "ik" }, { apiTokens: { prefix: "ikx_", allowedScopes: ["a"] } })).toThrow(
      /overlap/,
    );
    const store = createMemoryStore();
    delete (store as { deviceSessions?: unknown }).deviceSessions;
    expect(base({}, { store })).toThrow(NotConfiguredError);
    expect(base({})).not.toThrow();
  });
});

describe("device sessions: create (D1, D3, D7, D14, D16)", () => {
  it("D1 freshness: a source older than maxSourceAgeSeconds is refused; a step-up makes it fresh; the source ends", async () => {
    const { t, user } = await deviceUser();
    t.clock.advanceSeconds(660);
    expect(await t.ik.devices.create({ sessionToken: user.token, deviceId: "d1" })).toEqual({
      status: "source_not_fresh",
    });
    const code = await t.ik.stepUp.requestEmailCode(user.token);
    if (code.status !== "sent") throw new Error(code.status);
    const stepped = await t.ik.stepUp.verifyEmailCode(user.token, {
      flowId: code.flowId,
      code: t.mail.last()?.code ?? "",
    });
    if (stepped.status !== "granted") throw new Error(stepped.status);
    t.clock.advanceSeconds(60);
    const result = await created(t, { sessionToken: stepped.token, deviceId: "d1" });
    expect(result.session.expiresAt).toEqual(new Date(t.clock.now().getTime() + 259_200_000));
    expect(await t.ik.sessions.validate(stepped.token)).toBeNull();
    expect(t.audit.ofType("session.revoked").at(-1)).toMatchObject({
      sessionId: user.session.id,
      reason: "device_session_created",
    });
    expect(await t.ik.devices.validate(result.token)).not.toBeNull();
  });

  it("D1 endSourceSession false keeps the interactive session", async () => {
    const { t, user } = await deviceUser({ devices: { endSourceSession: false } });
    const result = await created(t, { sessionToken: user.token });
    expect(await t.ik.sessions.validate(user.token)).not.toBeNull();
    expect(await t.ik.devices.validate(result.token)).not.toBeNull();
  });

  it("D1 race: a source revoked between its check and the insert leaves no device session", async () => {
    for (const endSourceSession of [true, false]) {
      const inner = createMemoryStore();
      const devicesStore = inner.deviceSessions;
      if (!devicesStore) throw new Error("no device store");
      let revokeSource: (() => Promise<void>) | null = null;
      const store = {
        ...inner,
        deviceSessions: {
          ...devicesStore,
          insert: async (...args: Parameters<typeof devicesStore.insert>) => {
            await revokeSource?.();
            return devicesStore.insert(...args);
          },
        },
      };
      const t = setup({ store, devices: { endSourceSession } });
      const user = await t.signIn("race@example.org");
      revokeSource = async () => {
        await t.ik.sessions.revokeAll(user.account.id);
      };
      expect(await t.ik.devices.create({ sessionToken: user.token, deviceId: "d1" })).toEqual({
        status: "no_session",
      });
      expect(await t.ik.devices.list(user.account.id)).toEqual([]);
    }
  });

  it("D3 rollback: a device token fails the shape check of the released 0.2.x", async () => {
    const { t, user } = await deviceUser();
    const result = await created(t, { sessionToken: user.token });
    expect(RELEASED_SESSION_TOKEN_PATTERN.test(result.token)).toBe(false);
    // The control: an interactive token passes it.
    const other = await t.signIn("other@example.org");
    expect(RELEASED_SESSION_TOKEN_PATTERN.test(other.token)).toBe(true);
  });

  it("D2: a session token is not a device token", async () => {
    const { t, user } = await deviceUser({ devices: { endSourceSession: false } });
    const result = await created(t, { sessionToken: user.token });
    expect(await t.ik.devices.validate(user.token)).toBeNull();
    expect(await t.ik.devices.validate(result.token)).not.toBeNull();
    expect(await t.ik.devices.signOut(user.token)).toBe(false);
    expect(await t.ik.sessions.validate(result.token)).toBeNull();
  });

  it("D7 exclusive device ids: another account's live device id is refused only with the option", async () => {
    for (const exclusiveDeviceIds of [true, false]) {
      const t = setup({ devices: { exclusiveDeviceIds } });
      const a = await t.signIn("a@example.org");
      const b = await t.signIn("b@example.org");
      await created(t, { sessionToken: a.token, deviceId: "shared-phone" });
      const result = await t.ik.devices.create({ sessionToken: b.token, deviceId: "shared-phone" });
      expect(result.status).toBe(exclusiveDeviceIds ? "device_taken" : "created");
    }
  });

  it("D14 keys: private members, other curves and key types, and disallowed algorithms are refused", async () => {
    const { t, user } = await deviceUser({ devices: { endSourceSession: false } });
    const ec = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const p384 = generateKeyPairSync("ec", { namedCurve: "P-384" });
    const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
    const ed = generateKeyPairSync("ed25519");
    const bad: unknown[] = [
      ec.privateKey.export({ format: "jwk" }),
      p384.publicKey.export({ format: "jwk" }),
      rsa.publicKey.export({ format: "jwk" }),
      ed.publicKey.export({ format: "jwk" }),
      { ...ec.publicKey.export({ format: "jwk" }), x: "AAAA" },
      { ...ec.publicKey.export({ format: "jwk" }), alg: "EdDSA" },
      { kty: "oct", k: "c2VjcmV0" },
      "not a key",
    ];
    for (const publicKey of bad) {
      expect(
        await t.ik.devices.create({
          sessionToken: user.token,
          deviceId: "d1",
          publicKey: publicKey as DevicePublicJwk,
        }),
      ).toEqual({ status: "key_invalid" });
    }
    const good = await created(t, {
      sessionToken: user.token,
      publicKey: ec.publicKey.export({ format: "jwk" }) as DevicePublicJwk,
    });
    expect(good.session.device.keyAlgorithm).toBe("ES256");
    const stored = await t.store.sessions.findById(good.session.id);
    expect(Object.keys(JSON.parse(stored?.device?.publicKey ?? "{}")).toSorted()).toEqual([
      "crv",
      "kty",
      "x",
      "y",
    ]);
    // EdDSA only when listed.
    const edOnly = await deviceUser({
      devices: { keyAlgorithms: ["EdDSA"], endSourceSession: false },
    });
    expect(
      (
        await edOnly.t.ik.devices.create({
          sessionToken: edOnly.user.token,
          deviceId: "d1",
          publicKey: ed.publicKey.export({ format: "jwk" }) as DevicePublicJwk,
        })
      ).status,
    ).toBe("created");
  });

  it("requireKey answers key_required without a key", async () => {
    const { t, user } = await deviceUser({ devices: { requireKey: true } });
    expect(await t.ik.devices.create({ sessionToken: user.token, deviceId: "d1" })).toEqual({
      status: "key_required",
    });
    expect(
      (await created(t, { sessionToken: user.token, publicKey: p256().publicJwk })).status,
    ).toBe("created");
  });

  it("D16 input: a hostile name or platform throws; ids are visible ASCII", async () => {
    const { t, user } = await deviceUser();
    const bad = [
      { name: "phone‮gnp.exe" },
      { name: "a\u0000b" },
      { name: "ㅤㅤ" },
      { name: "x".repeat(65) },
      { platform: "iOS 18" },
      { platform: "IOS" },
      { deviceId: "" },
      { deviceId: "has space" },
      { deviceId: "x".repeat(129) },
      { id: "é" },
    ];
    for (const input of bad) {
      await expect(
        t.ik.devices.create({ sessionToken: user.token, deviceId: "d1", ...input }),
      ).rejects.toThrow(InvalidArgumentError);
    }
    const ok = await created(t, {
      sessionToken: user.token,
      name: "Field phone 2",
      platform: "ios",
      id: "session-chosen-1",
    });
    expect(ok.session).toMatchObject({
      id: "session-chosen-1",
      device: { id: "device-1", name: "Field phone 2", platform: "ios", keyAlgorithm: null },
    });
  });

  it("one device holds one live session: a new create replaces it; the cap counts other devices", async () => {
    const { t } = await deviceUser({ devices: { maxPerAccount: 2, endSourceSession: false } });
    const user = await t.signIn("cap@example.org");
    const first = await created(t, { sessionToken: user.token, deviceId: "phone" });
    const second = await created(t, { sessionToken: user.token, deviceId: "phone" });
    expect(second.replacedSessionIds).toEqual([first.session.id]);
    expect(await t.ik.devices.validate(first.token)).toBeNull();
    expect(t.audit.ofType("session.revoked").at(-1)).toMatchObject({
      sessionId: first.session.id,
      reason: "replaced",
    });
    await created(t, { sessionToken: user.token, deviceId: "tablet" });
    expect(await t.ik.devices.create({ sessionToken: user.token, deviceId: "laptop" })).toEqual({
      status: "limit_reached",
    });
    expect((await created(t, { sessionToken: user.token, deviceId: "tablet" })).status).toBe(
      "created",
    );
    expect(
      await t.ik.devices.create({
        sessionToken: user.token,
        deviceId: "phone",
        id: second.session.id,
      }),
    ).toEqual({ status: "id_taken" });
    expect(await t.ik.devices.validate(second.token)).not.toBeNull();
  });

  it("admit can refuse; a non-boolean answer throws", async () => {
    const answers: unknown[] = [];
    const { t, user } = await deviceUser({
      devices: {
        endSourceSession: false,
        admit: (request) => {
          answers.push(request);
          return answers.length === 1 ? false : (undefined as unknown as boolean);
        },
      },
    });
    expect(await t.ik.devices.create({ sessionToken: user.token, deviceId: "d1" })).toEqual({
      status: "refused_by_policy",
    });
    await expect(t.ik.devices.create({ sessionToken: user.token, deviceId: "d1" })).rejects.toThrow(
      TypeError,
    );
    expect(answers[0]).toMatchObject({
      operation: "create",
      account: { id: user.account.id },
      sourceSessionId: user.session.id,
      device: { id: "d1", platform: null, keyAlgorithm: null },
    });
    expect(await t.ik.devices.list(user.account.id)).toEqual([]);
  });

  it("a refused device_session.created rolls the session back", async () => {
    const { t, user } = await deviceUser({ devices: { endSourceSession: false } });
    let token: string | null = null;
    const emit = t.audit.emit.bind(t.audit);
    t.audit.emit = (event) => {
      if (event.type === "device_session.created") throw new Error("sink down");
      return emit(event);
    };
    const error = await t.ik.devices
      .create({ sessionToken: user.token, deviceId: "d1" })
      .then((r) => {
        token = r.status === "created" ? r.token : null;
        return null;
      })
      .catch((e: unknown) => e);
    expect(error).toBeInstanceOf(OperationRolledBackError);
    expect(token).toBeNull();
    expect(await t.ik.devices.list(user.account.id)).toEqual([]);
    const rows = await t.store.deviceSessions?.listLive(user.account.id, new Date(0), 10, null);
    expect(rows).toEqual([]);
  });
});

describe("device sessions: validate, list, revoke (D4, D5, D15, D17)", () => {
  it("D4 revoke: one revoke and revokeAll end device sessions at the next validate; interactive sessions stay", async () => {
    const { t, user } = await deviceUser({ devices: { endSourceSession: false } });
    const phone = await created(t, { sessionToken: user.token, deviceId: "phone" });
    const tablet = await created(t, { sessionToken: user.token, deviceId: "tablet" });
    const laptop = await created(t, { sessionToken: user.token, deviceId: "laptop" });
    expect(await t.ik.devices.validate(phone.token)).not.toBeNull();
    expect(
      await t.ik.devices.revoke({
        accountId: user.account.id,
        sessionId: phone.session.id,
        by: "principal",
      }),
    ).toBe(true);
    expect(await t.ik.devices.validate(phone.token)).toBeNull();
    expect(t.audit.ofType("session.revoked").at(-1)).toMatchObject({
      reason: "revoked_by_principal",
    });
    // Another account cannot end it.
    const other = await t.signIn("other@example.org");
    expect(
      await t.ik.devices.revoke({
        accountId: other.account.id,
        sessionId: tablet.session.id,
        by: "administrator",
      }),
    ).toBe(false);
    expect(
      await t.ik.devices.revokeAll(user.account.id, { exceptSessionId: laptop.session.id }),
    ).toBe(1);
    expect(await t.ik.devices.validate(tablet.token)).toBeNull();
    expect(await t.ik.devices.validate(laptop.token)).not.toBeNull();
    expect(await t.ik.sessions.validate(user.token)).not.toBeNull();
    expect(await t.ik.devices.signOut(laptop.token)).toBe(true);
    expect(await t.ik.devices.validate(laptop.token)).toBeNull();
    expect(await t.ik.devices.signOut(laptop.token)).toBe(false);
  });

  it("D5 disable and sign-out everywhere end device sessions", async () => {
    const { t, user } = await deviceUser({ devices: { endSourceSession: false } });
    const phone = await created(t, { sessionToken: user.token, deviceId: "phone" });
    await t.ik.sessions.revokeAll(user.account.id);
    expect(await t.ik.devices.validate(phone.token)).toBeNull();

    t.clock.advanceSeconds(30);
    const second = await t.signIn("device@example.org");
    const tablet = await created(t, { sessionToken: second.token, deviceId: "tablet" });
    await t.ik.accounts.disable(user.account.id);
    expect(await t.ik.devices.validate(tablet.token)).toBeNull();
  });

  it("D5 credential change: endOnCredentialChange true ends device sessions, false keeps them", async () => {
    for (const endOnCredentialChange of [true, false]) {
      const { t, user } = await deviceUser({
        devices: { endSourceSession: false, endOnCredentialChange },
      });
      const phone = await created(t, { sessionToken: user.token, deviceId: "phone" });
      await t.registerPasskey(user.token);
      expect((await t.ik.devices.validate(phone.token)) !== null).toBe(!endOnCredentialChange);
      // A disable ends them either way.
      await t.ik.accounts.disable(user.account.id);
      expect(await t.ik.devices.validate(phone.token)).toBeNull();
    }
  });

  it("validate: a fixed end without sliding renewal, an optional idle end, and a disabled account", async () => {
    const { t, user } = await deviceUser({
      devices: { endSourceSession: false, lifetimeSeconds: 7200 },
    });
    const phone = await created(t, { sessionToken: user.token });
    t.clock.advanceSeconds(3000);
    expect((await t.ik.devices.validate(phone.token))?.expiresAt).toEqual(phone.session.expiresAt);
    t.clock.advanceSeconds(4199);
    expect((await t.ik.devices.validate(phone.token))?.expiresAt).toEqual(phone.session.expiresAt);
    t.clock.advanceSeconds(1);
    expect(await t.ik.devices.validate(phone.token)).toBeNull();
    expect(t.audit.ofType("session.expired").at(-1)).toMatchObject({
      sessionId: phone.session.id,
      deviceId: "device-1",
    });

    const idle = await deviceUser({
      devices: { endSourceSession: false, idleTimeoutSeconds: 3600 },
    });
    const tablet = await created(idle.t, { sessionToken: idle.user.token });
    idle.t.clock.advanceSeconds(3000);
    expect(await idle.t.ik.devices.validate(tablet.token)).not.toBeNull();
    idle.t.clock.advanceSeconds(3599);
    expect(await idle.t.ik.devices.validate(tablet.token)).not.toBeNull();
    idle.t.clock.advanceSeconds(3601);
    expect(await idle.t.ik.devices.validate(tablet.token)).toBeNull();

    const disabled = await deviceUser({ devices: { endSourceSession: false } });
    const laptop = await created(disabled.t, { sessionToken: disabled.user.token });
    await disabled.t.store.accounts.setStatus(disabled.user.account.id, "disabled");
    expect(await disabled.t.ik.devices.validate(laptop.token)).toBeNull();
    expect((await disabled.t.store.sessions.findById(laptop.session.id))?.revokeReason).toBe(
      "account_disabled",
    );
  });

  it("list: live device sessions, oldest first, bounded", async () => {
    const { t, user } = await deviceUser({ devices: { endSourceSession: false } });
    const ids: string[] = [];
    for (const deviceId of ["a", "b", "c"]) {
      ids.push((await created(t, { sessionToken: user.token, deviceId })).session.id);
      t.clock.advanceSeconds(1);
    }
    expect((await t.ik.devices.list(user.account.id)).map((s) => s.id)).toEqual(ids);
    expect((await t.ik.devices.list(user.account.id, { limit: 2 })).map((s) => s.id)).toEqual(
      ids.slice(0, 2),
    );
    await expect(t.ik.devices.list(user.account.id, { limit: 0 })).rejects.toThrow(
      InvalidArgumentError,
    );
  });

  it("D15 first use: a failed first-use write fails validate; a later lastSeenAt write error goes to onStoreError", async () => {
    const inner = createMemoryStore();
    const devicesStore = inner.deviceSessions;
    if (!devicesStore) throw new Error("no device store");
    let failing = false;
    const store = {
      ...inner,
      deviceSessions: {
        ...devicesStore,
        markSeen: (...args: Parameters<typeof devicesStore.markSeen>) =>
          failing ? Promise.reject(new Error("store down")) : devicesStore.markSeen(...args),
      },
    };
    const reported: unknown[] = [];
    const t = setup({
      store,
      devices: {
        endSourceSession: false,
        onStoreError: (error, write) => void reported.push({ error, write }),
      },
    });
    const user = await t.signIn("seen@example.org");
    const phone = await created(t, { sessionToken: user.token });
    failing = true;
    await expect(t.ik.devices.validate(phone.token)).rejects.toThrow("store down");
    failing = false;
    expect(await t.ik.devices.validate(phone.token)).not.toBeNull();
    t.clock.advanceSeconds(301);
    failing = true;
    expect(await t.ik.devices.validate(phone.token)).not.toBeNull();
    expect(reported).toEqual([
      { error: expect.any(Error), write: { kind: "last_seen", sessionId: phone.session.id } },
    ]);
  });

  it("D17 secrets: no token, key, name or platform in any event", async () => {
    const { t, user } = await deviceUser({ devices: { endSourceSession: false } });
    const key = p256();
    const phone = await created(t, {
      sessionToken: user.token,
      deviceId: "device-secret-check",
      name: "Hidden name 7",
      platform: "hidden_platform",
      publicKey: key.publicJwk,
    });
    await t.ik.devices.validate(phone.token);
    await t.ik.devices.revoke({
      accountId: user.account.id,
      sessionId: phone.session.id,
      by: "administrator",
    });
    const events = JSON.stringify(t.audit.events);
    expect(events).toContain("device-secret-check");
    for (const secret of [
      phone.token,
      phone.token.slice(5),
      "Hidden name 7",
      "hidden_platform",
      String(key.publicJwk.x),
      String(key.publicJwk.y),
    ]) {
      expect(events).not.toContain(secret);
    }
  });
});

describe("device sessions: review r1 fixes (L1, L2, L4, N5)", () => {
  it("L1: a create that answers no_session leaves the device's earlier session live", async () => {
    const inner = createMemoryStore();
    const devicesStore = inner.deviceSessions;
    if (!devicesStore) throw new Error("no device store");
    let beforeInsert: (() => Promise<void>) | null = null;
    const store = {
      ...inner,
      deviceSessions: {
        ...devicesStore,
        insert: async (...args: Parameters<typeof devicesStore.insert>) => {
          await beforeInsert?.();
          return devicesStore.insert(...args);
        },
      },
    };
    const t = setup({
      store,
      devices: { endSourceSession: false, endOnCredentialChange: false },
    });
    const user = await t.signIn("l1@example.org");
    const phone = await created(t, { sessionToken: user.token, deviceId: "phone" });
    // The interactive sessions end between the source check and the insert, as a passkey
    // registration in the office does with endOnCredentialChange false.
    beforeInsert = async () => {
      await inner.sessions.revokeAllForAccount(user.account.id, t.clock.now(), "test", undefined, {
        kinds: ["interactive"],
      });
    };
    expect(await t.ik.devices.create({ sessionToken: user.token, deviceId: "phone" })).toEqual({
      status: "no_session",
    });
    expect(await t.ik.devices.validate(phone.token)).not.toBeNull();
    expect((await t.ik.devices.list(user.account.id)).map((s) => s.id)).toEqual([phone.session.id]);
    expect(
      t.audit.ofType("session.revoked").filter((e) => e.sessionId === phone.session.id),
    ).toEqual([]);
  });

  it("L2: a refused session.revoked after create revokes the new session too", async () => {
    const { t, user } = await deviceUser({ devices: { exclusiveDeviceIds: true } });
    const emit = t.audit.emit.bind(t.audit);
    let failing = true;
    t.audit.emit = (event) => {
      if (failing && event.type === "session.revoked") throw new Error("sink down");
      return emit(event);
    };
    await expect(
      t.ik.devices.create({ sessionToken: user.token, deviceId: "shared" }),
    ).rejects.toThrow("sink down");
    failing = false;
    expect(await t.ik.devices.list(user.account.id)).toEqual([]);
    const rows = await t.store.deviceSessions?.listLive(user.account.id, new Date(0), 10, null);
    expect(rows).toEqual([]);
    const [event] = t.audit.ofType("device_session.created");
    const row = await t.store.sessions.findById(event?.sessionId ?? "");
    expect(row?.revokeReason).toBe("rolled_back");
    // The device id is free: another account takes it.
    const other = await t.signIn("l2-other@example.org");
    expect(
      (await t.ik.devices.create({ sessionToken: other.token, deviceId: "shared" })).status,
    ).toBe("created");
  });

  it("L4: list leaves out sessions past their idle end, as validate does", async () => {
    const { t, user } = await deviceUser({
      devices: { endSourceSession: false, idleTimeoutSeconds: 3600 },
    });
    const idle = await created(t, { sessionToken: user.token, deviceId: "idle" });
    // list orders by creation time, then id: one second apart keeps the order fixed.
    t.clock.advanceSeconds(1);
    const active = await created(t, { sessionToken: user.token, deviceId: "active" });
    expect((await t.ik.devices.list(user.account.id)).map((s) => s.id)).toEqual([
      idle.session.id,
      active.session.id,
    ]);
    t.clock.advanceSeconds(3000);
    expect(await t.ik.devices.validate(active.token)).not.toBeNull();
    t.clock.advanceSeconds(700);
    expect((await t.ik.devices.list(user.account.id)).map((s) => s.id)).toEqual([
      active.session.id,
    ]);
    expect(await t.ik.devices.validate(idle.token)).toBeNull();
  });

  it("N5: a missing account row at admit answers no_session, not refused_by_policy", async () => {
    const inner = createMemoryStore();
    let missingAfter = Number.POSITIVE_INFINITY;
    let reads = 0;
    const store = {
      ...inner,
      accounts: {
        ...inner.accounts,
        findById: async (id: string) => {
          reads += 1;
          return reads > missingAfter ? null : inner.accounts.findById(id);
        },
      },
    };
    let asked = 0;
    const t = setup({
      store,
      devices: {
        endSourceSession: false,
        admit: () => {
          asked += 1;
          return true;
        },
      },
    });
    const user = await t.signIn("n5@example.org");
    // The source load reads the account once; the read at admit finds no row.
    reads = 0;
    missingAfter = 1;
    expect(await t.ik.devices.create({ sessionToken: user.token, deviceId: "phone" })).toEqual({
      status: "no_session",
    });
    expect(asked).toBe(0);
  });
});
