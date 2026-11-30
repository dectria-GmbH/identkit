import { describe, expect, it } from "vitest";
import type { AllSessionsRevokedEvent } from "../src/index.js";
import type { SessionRecord } from "../src/storage/types.js";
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
