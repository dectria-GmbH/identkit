import { describe, expect, it } from "vitest";
import {
  AllSessionsRevokedHookError,
  parseConfig,
  type AllSessionsRevokedEvent,
} from "../src/index.js";
import { randomToken } from "../src/crypto.js";
import { setup, testConfig } from "./helpers.js";

const TWELVE_HOURS = 43_200;
const DAY = 86_400;
const SEVEN_DAYS = 7 * DAY;

/** The test configuration with these session timeouts. */
const sessions = (idleTimeoutSeconds: number, absoluteTimeoutSeconds: number) => ({
  ...testConfig,
  sessions: { idleTimeoutSeconds, absoluteTimeoutSeconds, pendingTimeoutSeconds: 300 },
});

/** A session that ends only at its absolute limit: idle timeout equal to the absolute one. */
const noIdleConfig = {
  ...testConfig,
  sessions: {
    idleTimeoutSeconds: TWELVE_HOURS,
    absoluteTimeoutSeconds: TWELVE_HOURS,
    pendingTimeoutSeconds: 300,
  },
};

describe("session bridge", () => {
  it("rule: idle equal to absolute - a session unused for 12 hours less a second still validates", async () => {
    expect(parseConfig(noIdleConfig).sessions.idleTimeoutSeconds).toBe(TWELVE_HOURS);
    const t = setup({ config: noIdleConfig });
    const { token, session } = await t.signIn("person@example.org");
    expect(session.expiresAt.getTime() - session.createdAt.getTime()).toBe(TWELVE_HOURS * 1000);
    t.clock.advanceSeconds(TWELVE_HOURS - 1);
    const view = await t.ik.sessions.validate(token);
    expect(view).not.toBeNull();
    // Use does not extend it: the absolute end stays the earlier one.
    expect(view?.expiresAt.getTime()).toBe(session.createdAt.getTime() + TWELVE_HOURS * 1000);
    t.clock.advanceSeconds(1);
    expect(await t.ik.sessions.validate(token)).toBeNull();
    expect(t.audit.ofType("session.expired")).toHaveLength(1);
  });

  it("rule: idle equal to absolute - an untouched session never ends before the absolute limit", async () => {
    const t = setup({ config: noIdleConfig });
    const { token } = await t.signIn("person@example.org");
    // The default test config ends an unused session after 900 seconds; this one does not.
    t.clock.advanceSeconds(testConfig.sessions.idleTimeoutSeconds * 10);
    expect(await t.ik.sessions.validate(token)).not.toBeNull();
  });

  it("rule: an idle timeout above the absolute one is still refused", () => {
    expect(() =>
      parseConfig({
        ...testConfig,
        sessions: { ...noIdleConfig.sessions, idleTimeoutSeconds: TWELVE_HOURS + 1 },
      }),
    ).toThrow(/absoluteTimeoutSeconds/);
  });

  it("rule: idle timeout up to 7 days - an unused session lives the whole idle time", async () => {
    const config = {
      ...testConfig,
      sessions: {
        idleTimeoutSeconds: SEVEN_DAYS,
        absoluteTimeoutSeconds: 30 * DAY,
        pendingTimeoutSeconds: 300,
      },
    };
    const t = setup({ config });
    const { token } = await t.signIn("person@example.org");
    t.clock.advanceSeconds(SEVEN_DAYS - 1);
    expect(await t.ik.sessions.validate(token)).not.toBeNull();
    // Use restarts the idle time; a week without use then ends the session.
    t.clock.advanceSeconds(SEVEN_DAYS);
    expect(await t.ik.sessions.validate(token)).toBeNull();
    expect(t.audit.ofType("session.expired")).toHaveLength(1);
  });

  it("rule: idle timeout up to 7 days - one second more is refused", () => {
    expect(parseConfig(sessions(SEVEN_DAYS, SEVEN_DAYS)).sessions.idleTimeoutSeconds).toBe(
      SEVEN_DAYS,
    );
    expect(() => parseConfig(sessions(SEVEN_DAYS + 1, 30 * DAY))).toThrow(/idleTimeoutSeconds/);
    // The absolute timeout keeps its rule: at least the idle time, at most 30 days.
    expect(() => parseConfig(sessions(SEVEN_DAYS, SEVEN_DAYS - 1))).toThrow(
      /absoluteTimeoutSeconds/,
    );
    expect(() => parseConfig(sessions(SEVEN_DAYS, 30 * DAY + 1))).toThrow(/absoluteTimeoutSeconds/);
  });

  it("rule: unknown methods fail closed - a session of a later release reads with fewer methods and no extra rights", async () => {
    const t = setup();
    const { account } = await t.signIn("person@example.org");
    const token = randomToken();
    const now = t.clock.now();
    await t.store.sessions.insert({
      id: "later-session",
      accountId: account.id,
      tokenDigest: await t.hasher.digest("session-token", token),
      state: "complete",
      authMethods: ["later_method" as never],
      createdAt: now,
      lastSeenAt: now,
      absoluteExpiresAt: new Date(now.getTime() + 3_600_000),
      stepUp: null,
      revokedAt: null,
      revokeReason: null,
    });
    const view = await t.ik.sessions.validate(token);
    expect(view?.authMethods).toEqual([]);
    // An empty method list grants nothing: a step-up is still required.
    expect(await t.ik.sessions.requireStepUp(token)).toEqual({
      ok: false,
      reason: "step_up_required",
    });
    expect(await t.ik.sessions.requireStepUp(token, { methods: ["email_otp"] })).toEqual({
      ok: false,
      reason: "step_up_required",
    });
    const rotated = await t.ik.sessions.rotate(token);
    expect(rotated?.session.authMethods).toEqual([]);
    expect(rotated?.session.stepUp).toBeNull();
  });

  it("rule: revoke-all hook - every revokeAll reports to the hook, also from other services", async () => {
    const events: AllSessionsRevokedEvent[] = [];
    const t = setup({ onAllSessionsRevoked: (event) => void events.push(event) });
    const a = await t.signIn("person@example.org");
    t.clock.advanceSeconds(30);
    const b = await t.signIn("person@example.org");

    expect(await t.ik.sessions.revokeAll(a.account.id, { exceptSessionId: b.session.id })).toBe(1);
    expect(events).toEqual([
      {
        accountId: a.account.id,
        exceptSessionId: b.session.id,
        revokedSessionIds: [a.session.id],
        revokedDeviceSessionIds: [],
      },
    ]);

    // Through a passkey registration (revokes the other sessions) and a disable (all of them).
    t.clock.advanceSeconds(30);
    const c = await t.signIn("person@example.org");
    await t.registerPasskey(c.token);
    expect(events.at(-1)).toMatchObject({ accountId: a.account.id, exceptSessionId: c.session.id });
    expect(events.at(-1)?.revokedSessionIds).toContain(b.session.id);
    await t.ik.accounts.disable(a.account.id);
    expect(events.at(-1)).toEqual({
      accountId: a.account.id,
      exceptSessionId: null,
      revokedSessionIds: [c.session.id],
      revokedDeviceSessionIds: [],
    });

    // Also with no live session left, so the application can end its own sessions.
    await t.ik.sessions.revokeAll(a.account.id);
    expect(events.at(-1)).toEqual({
      accountId: a.account.id,
      exceptSessionId: null,
      revokedSessionIds: [],
      revokedDeviceSessionIds: [],
    });
  });

  it("rule: revoke-all hook - a failing hook fails the call, the sessions stay revoked, a retry reaches it", async () => {
    let fail = true;
    const calls: AllSessionsRevokedEvent[] = [];
    const t = setup({
      onAllSessionsRevoked: (event) => {
        calls.push(event);
        if (fail) throw new Error("application store down");
      },
    });
    const a = await t.signIn("person@example.org");
    const error: unknown = await t.ik.sessions.revokeAll(a.account.id).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(AllSessionsRevokedHookError);
    expect(error).toMatchObject({ accountId: a.account.id, exceptSessionId: null });
    expect((error as Error).cause).toEqual(new Error("application store down"));
    expect(await t.ik.sessions.validate(a.token)).toBeNull();
    expect(t.audit.ofType("session.revoked")).toHaveLength(1);
    fail = false;
    expect(await t.ik.sessions.revokeAll(a.account.id)).toBe(0);
    expect(calls).toHaveLength(2);
  });
});
