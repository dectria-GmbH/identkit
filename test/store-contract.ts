import { describe, expect, it } from "vitest";
import { addSeconds } from "../src/clock.js";
import { runRecoveryCodeStoreContract } from "./recovery-code-store-contract.js";
import type {
  AgentRecord,
  ApiTokenRecord,
  IdentkitStore,
  InvitationRecord,
  OAuthAccessTokenRecord,
  OAuthClientRecord,
  OAuthCodeRecord,
  OAuthGrantRecord,
  OidcLinkRecord,
  OtpFlowRecord,
  SessionRecord,
  TotpFactorRecord,
} from "../src/storage/types.js";

const T0 = new Date("2030-01-01T00:00:00.000Z");
let seq = 0;
const uid = (prefix: string) =>
  `${prefix}-${process.pid}-${(seq += 1)}-${Math.random().toString(36).slice(2, 8)}`;

function account(email = `${uid("a")}@example.org`) {
  return {
    id: uid("acc"),
    email,
    webauthnUserId: uid("wu"),
    status: "active" as const,
    createdAt: T0,
    personKeyDigest: null,
    assuranceLevel: null,
    identityVerifiedAt: null,
  };
}

/** A throttle rule that locks at the second attempt for `lockSeconds`. */
function lockRule(lockSeconds: number) {
  return {
    maxFailures: 1,
    windowSeconds: 900,
    maxConsecutiveFailures: 1,
    lockSeconds,
    maxLockSeconds: lockSeconds,
  };
}

function flow(overrides: Partial<OtpFlowRecord> = {}): OtpFlowRecord {
  return {
    id: uid("flow"),
    purpose: "sign_in",
    email: "x@example.org",
    addressDigest: uid("addr"),
    sessionId: null,
    clientDigest: uid("client"),
    codeDigest: "c",
    createdAt: T0,
    expiresAt: addSeconds(T0, 600),
    attempts: 0,
    maxAttempts: 3,
    consumedAt: null,
    supersededAt: null,
    ...overrides,
  };
}

function session(accountId: string, overrides: Partial<SessionRecord> = {}): SessionRecord {
  return {
    id: uid("ses"),
    accountId,
    tokenDigest: uid("tok"),
    state: "complete",
    authMethods: ["email_otp"],
    createdAt: T0,
    lastSeenAt: T0,
    absoluteExpiresAt: addSeconds(T0, 3600),
    stepUp: { method: "email_otp", at: T0 },
    revokedAt: null,
    revokeReason: null,
    ...overrides,
  };
}

function deviceSession(
  accountId: string,
  deviceId: string,
  overrides: Partial<SessionRecord> = {},
): SessionRecord {
  return session(accountId, {
    id: uid("dev"),
    stepUp: null,
    absoluteExpiresAt: addSeconds(T0, 72 * 3600),
    kind: "device",
    device: {
      id: deviceId,
      name: "Field phone",
      platform: "ios",
      publicKey: null,
      keyAlgorithm: null,
      chainStartedAt: T0,
      previousTokenDigest: null,
      tokenUsedAt: null,
      refreshedAt: null,
    },
    ...overrides,
  });
}

/** The `read` argument of `deviceSessions.refresh` for a refresh with `matched`. */
const asRead = (
  matched: "current" | "previous",
  tokenDigest: string,
  previousTokenDigest: string | null,
) => ({ matched, tokenDigest, previousTokenDigest });

const deviceInsert = (
  overrides: Partial<{ maxLive: number; exclusiveDeviceId: boolean }> = {},
) => ({
  maxLive: 10,
  at: T0,
  idleSince: null,
  exclusiveDeviceId: false,
  ...overrides,
});

function totpFactor(
  accountId: string,
  overrides: Partial<TotpFactorRecord> = {},
): TotpFactorRecord {
  return {
    id: uid("totp"),
    accountId,
    sealedSecret: `v1.k.${uid("sealed")}`,
    algorithm: "SHA1",
    digits: 6,
    createdAt: T0,
    enrolmentSessionId: null,
    activatedAt: null,
    lastUsedStep: null,
    lastUsedAt: null,
    ...overrides,
  };
}

function oidcLink(accountId: string, overrides: Partial<OidcLinkRecord> = {}): OidcLinkRecord {
  const subject = uid("sub");
  return {
    id: uid("link"),
    accountId,
    linkKey: JSON.stringify(["google", subject]),
    provider: "google",
    issuer: "https://accounts.google.com",
    subject,
    tenantId: null,
    source: "sign_in",
    createdAt: T0,
    ...overrides,
  };
}

function apiToken(accountId: string, overrides: Partial<ApiTokenRecord> = {}): ApiTokenRecord {
  return {
    id: uid("tok"),
    accountId,
    name: "deploy script",
    scopes: ["read:items", "write:items"],
    digest: uid("digest"),
    digestAlgorithm: "hmac-sha256",
    source: "created",
    createdAt: T0,
    expiresAt: addSeconds(T0, 30 * 86_400),
    lastUsedAt: null,
    revokedAt: null,
    revokeReason: null,
    ...overrides,
  };
}

function agentRecord(accountId: string, overrides: Partial<AgentRecord> = {}): AgentRecord {
  return {
    id: uid("agent"),
    accountId,
    name: "sync helper",
    scopes: ["jobs:read", "jobs:write"],
    ref: null,
    digest: uid("agent-digest"),
    digestAlgorithm: "hmac-sha256",
    source: "created",
    // Null: the insert then checks no session (see the case "insert checks the creating
    // session" for the check).
    createdBySessionId: null,
    createdAt: T0,
    expiresAt: addSeconds(T0, 30 * 86_400),
    lastUsedAt: null,
    revokedAt: null,
    revokeReason: null,
    ...overrides,
  };
}

function oauthClient(overrides: Partial<OAuthClientRecord> = {}): OAuthClientRecord {
  return {
    id: uid("client"),
    secretDigest: uid("secret"),
    secretDigestAlgorithm: "hmac-sha256",
    authMethod: "client_secret_basic",
    grantTypes: ["authorization_code", "refresh_token"],
    redirectUris: ["https://app.example.com/cb", "http://127.0.0.1/cb"],
    name: "Example client",
    source: "dynamic",
    createdAt: T0,
    lastUsedAt: null,
    ...overrides,
  };
}

function oauthGrant(
  accountId: string,
  clientId: string,
  overrides: Partial<OAuthGrantRecord> = {},
): OAuthGrantRecord {
  return {
    id: uid("grant"),
    accountId,
    clientId,
    scopes: ["mcp:read", "mcp:events"],
    resource: "https://example.com/mcp",
    createdAt: T0,
    expiresAt: addSeconds(T0, 90 * 86_400),
    generation: 1,
    refreshRefDigest: uid("ref"),
    refreshDigest: uid("refresh"),
    refreshDigestAlgorithm: "hmac-sha256",
    previousRefreshDigest: null,
    refreshedAt: null,
    refreshExpiresAt: addSeconds(T0, 30 * 86_400),
    codeDigest: uid("code"),
    source: "created",
    ...overrides,
  };
}

function oauthAccessToken(
  grantId: string,
  overrides: Partial<OAuthAccessTokenRecord> = {},
): OAuthAccessTokenRecord {
  return {
    digest: uid("access"),
    grantId,
    generation: 1,
    scopes: ["mcp:read"],
    createdAt: T0,
    expiresAt: addSeconds(T0, 3600),
    ...overrides,
  };
}

function oauthCode(
  clientId: string,
  accountId: string,
  overrides: Partial<OAuthCodeRecord> = {},
): OAuthCodeRecord {
  return {
    digest: uid("code"),
    clientId,
    accountId,
    redirectUri: "http://127.0.0.1:5000/cb",
    redirectUriExplicit: true,
    codeChallenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
    resource: "https://example.com/mcp",
    scopes: ["mcp:read"],
    createdAt: T0,
    expiresAt: addSeconds(T0, 300),
    ...overrides,
  };
}

const byId = (a: { id: string }, b: { id: string }) => (a.id < b.id ? -1 : 1);

function invitationsOf(store: IdentkitStore) {
  if (!store.invitations) throw new Error("store has no invitations");
  return store.invitations;
}

function invitation(overrides: Partial<InvitationRecord> = {}): InvitationRecord {
  return {
    id: uid("inv"),
    email: `${uid("invited")}@example.org`,
    addressDigest: uid("addr"),
    displayName: null,
    ref: null,
    tokenDigest: uid("itok"),
    createdAt: T0,
    expiresAt: addSeconds(T0, 7 * 86_400),
    lastSentAt: T0,
    acceptedAt: null,
    acceptedAccountId: null,
    endedAt: null,
    endReason: null,
    ...overrides,
  };
}

/** A sign-in challenge created at T0 that expires at `expiresAt`. */
function challengeAt(challengeDigest: string, expiresAt: Date) {
  return {
    id: uid("cid"),
    challengeDigest,
    purpose: "sign_in" as const,
    accountId: null,
    sessionId: null,
    enrollmentTokenDigest: null,
    payloadHash: null,
    nonce: null,
    createdAt: T0,
    expiresAt,
  };
}

/**
 * The store's `challenges.purge`, after it deleted every challenge of earlier cases: a database
 * store is shared by the cases of this file, so later counts see only the case's own rows.
 */
async function drainedChallengePurge(store: IdentkitStore) {
  const purge = store.challenges.purge?.bind(store.challenges);
  if (!purge) throw new Error("store has no challenges.purge");
  const everything = { before: addSeconds(T0, 10_000 * 86_400), limit: 1000 };
  for (let round = 0; (await purge(everything)) > 0; round += 1) {
    if (round === 100) throw new Error("challenges.purge never reaches 0");
  }
  return purge;
}

/**
 * The store's `totp.purgePending`, after it deleted every pending factor of earlier cases: a
 * database store is shared by the cases of this file, so later counts see only the case's rows.
 */
async function drainedTotpPurge(store: IdentkitStore) {
  const purge = store.totp.purgePending?.bind(store.totp);
  if (!purge) throw new Error("store has no totp.purgePending");
  const everything = { createdBefore: addSeconds(T0, 10_000 * 86_400), limit: 1000 };
  for (let round = 0; (await purge(everything)) > 0; round += 1) {
    if (round === 100) throw new Error("totp.purgePending never reaches 0");
  }
  return purge;
}

/** Behaviour every `IdentkitStore` implementation must show. */
export function runStoreContract(
  name: string,
  factory: () => Promise<IdentkitStore> | IdentkitStore,
) {
  /** The store's `oauth` member, with an active account and a client in it. */
  async function oauthFixture() {
    const store = await factory();
    const oauth = store.oauth;
    if (!oauth) throw new Error("store has no oauth");
    const a = account();
    await store.accounts.insert(a);
    const client = oauthClient();
    expect(await oauth.insertClient(client)).toBe("inserted");
    return { store, oauth, accountId: a.id, client };
  }

  describe(`store contract: ${name}`, () => {
    runRecoveryCodeStoreContract(factory);

    it("accounts: one account per address, and one person per account", async () => {
      const store = await factory();
      const a = account();
      expect(await store.accounts.insert(a)).toBe("inserted");
      expect(await store.accounts.insert({ ...account(), email: a.email })).toBe("email_taken");
      expect((await store.accounts.findByEmail(a.email))?.id).toBe(a.id);
      const b = account();
      await store.accounts.insert(b);
      const person = uid("person");
      expect(await store.accounts.linkPerson(a.id, person, "high", T0)).toBe("linked");
      expect(await store.accounts.linkPerson(a.id, person, "high", T0)).toBe("already_linked");
      expect(await store.accounts.linkPerson(b.id, person, "high", T0)).toBe(
        "person_linked_elsewhere",
      );
      expect(await store.accounts.linkPerson(a.id, uid("person"), "high", T0)).toBe(
        "account_has_other_person",
      );
      expect((await store.accounts.findById(a.id))?.assuranceLevel).toBe("high");
      await store.accounts.setStatus(a.id, "disabled");
      expect((await store.accounts.findById(a.id))?.status).toBe("disabled");
    });

    it("otp: send slot honours the cooldown", async () => {
      const store = await factory();
      const key = uid("gate");
      expect((await store.otp.claimSendSlot(key, T0, 30)).claimed).toBe(true);
      const blocked = await store.otp.claimSendSlot(key, addSeconds(T0, 29), 30);
      expect(blocked.claimed).toBe(false);
      expect(blocked.nextAllowedAt.getTime()).toBe(addSeconds(T0, 30).getTime());
      expect((await store.otp.claimSendSlot(key, addSeconds(T0, 30), 30)).claimed).toBe(true);
    });

    it("otp: a flow reads back with its client digest, also a null one", async () => {
      const store = await factory();
      const withClient = flow();
      const withoutClient = flow({ purpose: "step_up", sessionId: uid("ses"), clientDigest: null });
      await store.otp.insert(withClient);
      await store.otp.insert(withoutClient);
      expect(await store.otp.findById(withClient.id)).toEqual(withClient);
      expect(await store.otp.findById(withoutClient.id)).toEqual(withoutClient);
    });

    it("otp: attempts are capped, also under concurrency", async () => {
      const store = await factory();
      const f = flow({ maxAttempts: 3 });
      await store.otp.insert(f);
      const results = await Promise.all(
        Array.from({ length: 10 }, () => store.otp.reserveAttempt(f.id, T0)),
      );
      expect(results.filter((r) => r.status === "reserved")).toHaveLength(3);
      expect(results.filter((r) => r.status === "exhausted")).toHaveLength(7);
      expect((await store.otp.findById(f.id))?.attempts).toBe(3);
    });

    it("otp: expired, consumed and superseded flows are unavailable", async () => {
      const store = await factory();
      const f = flow();
      await store.otp.insert(f);
      expect(await store.otp.reserveAttempt(f.id, f.expiresAt)).toEqual({ status: "unavailable" });
      expect(await store.otp.consume(f.id, f.expiresAt)).toBe(false);
      const g = flow();
      await store.otp.insert(g);
      const scope = { addressDigest: g.addressDigest, clientDigest: g.clientDigest };
      await store.otp.supersedeOpen({ ...scope, purpose: "step_up" }, T0);
      expect((await store.otp.reserveAttempt(g.id, T0)).status).toBe("reserved");
      await store.otp.supersedeOpen({ ...scope, purpose: "sign_in" }, T0);
      expect(await store.otp.reserveAttempt(g.id, T0)).toEqual({ status: "unavailable" });
      expect(await store.otp.reserveAttempt("missing", T0)).toEqual({ status: "unavailable" });
    });

    it("otp: supersedeOpen ends only open flows of its address, purpose and client", async () => {
      const store = await factory();
      const addressDigest = uid("addr");
      const mine = uid("client");
      const target = flow({ addressDigest, clientDigest: mine });
      const kept = [
        flow({ addressDigest, clientDigest: uid("client") }),
        flow({ addressDigest, clientDigest: null }),
        flow({ addressDigest, clientDigest: mine, purpose: "sign_in_link" }),
        flow({ clientDigest: mine }),
      ];
      for (const f of [target, ...kept]) await store.otp.insert(f);
      await store.otp.supersedeOpen({ addressDigest, purpose: "sign_in", clientDigest: mine }, T0);
      expect((await store.otp.findById(target.id))?.supersededAt).toEqual(T0);
      for (const f of kept) {
        expect((await store.otp.findById(f.id))?.supersededAt, f.id).toBeNull();
      }
      // A null client matches only the flows without one.
      await store.otp.supersedeOpen({ addressDigest, purpose: "sign_in", clientDigest: null }, T0);
      expect((await store.otp.findById(kept[1]?.id ?? ""))?.supersededAt).toEqual(T0);
      expect((await store.otp.findById(kept[0]?.id ?? ""))?.supersededAt).toBeNull();
    });

    it("otp: a flow is consumed once, also under concurrency", async () => {
      const store = await factory();
      const f = flow();
      await store.otp.insert(f);
      const results = await Promise.all(
        Array.from({ length: 10 }, () => store.otp.consume(f.id, T0)),
      );
      expect(results.filter(Boolean)).toHaveLength(1);
      expect(await store.otp.reserveAttempt(f.id, T0)).toEqual({ status: "unavailable" });
    });

    it("otp: a sign-in link row reads back and redeems once, also under concurrency", async () => {
      const store = await factory();
      const f = flow({ purpose: "sign_in_link", maxAttempts: 1, codeDigest: uid("digest") });
      await store.otp.insert(f);
      expect(await store.otp.findById(f.id)).toEqual(f);
      const reserved = await Promise.all([
        store.otp.reserveAttempt(f.id, T0),
        store.otp.reserveAttempt(f.id, T0),
      ]);
      expect(reserved.filter((r) => r.status === "reserved")).toHaveLength(1);
      expect(await store.otp.consume(f.id, T0)).toBe(true);
      expect(await store.otp.consume(f.id, T0)).toBe(false);
    });

    it("throttle: resetPrefix resets only the keys that start with the prefix", async () => {
      const store = await factory();
      const rule = {
        maxFailures: 1,
        windowSeconds: 900,
        maxConsecutiveFailures: 1,
        lockSeconds: 900,
        maxLockSeconds: 900,
      };
      // `_` and `%` are pattern characters of LIKE; the prefix must match them literally.
      const prefix = `${uid("thr")}_%:`;
      const reset = [`${prefix}a`, `${prefix}b`, prefix];
      const kept = [
        prefix.slice(0, -1),
        `${prefix.slice(0, -1)};a`,
        `${prefix.slice(0, -3)}xx:a`,
        `x${prefix}a`,
      ];
      for (const key of [...reset, ...kept]) {
        await store.throttle.reserve(key, T0, rule);
        expect((await store.throttle.reserve(key, T0, rule)).lockedNow, key).toBe(true);
      }
      await store.throttle.resetPrefix(prefix);
      for (const key of reset) expect(await store.throttle.peek(key, T0), key).toBeNull();
      for (const key of kept) expect(await store.throttle.peek(key, T0), key).not.toBeNull();
    });

    it("throttle: purge deletes idle keys of the prefix, never a running lock", async () => {
      const store = await factory();
      // Long before the rows of the other cases, so a shared database gives exact counts.
      const old = new Date("2000-01-01T00:00:00.000Z");
      const before = addSeconds(old, 2 * 86_400);
      const prefix = `${uid("thr")}_%:`;
      const idle = [`${prefix}a`, `${prefix}b`];
      const endedLock = `${prefix}ended`;
      const runningLock = `${prefix}running-lock`;
      const runningWindow = `${prefix}running-window`;
      const outside = [`${prefix.slice(0, -3)}xx:a`, `x${prefix}a`];
      for (const key of [...idle, ...outside])
        await store.throttle.reserve(key, old, lockRule(900));
      await store.throttle.reserve(endedLock, old, lockRule(900));
      expect((await store.throttle.reserve(endedLock, old, lockRule(900))).lockedNow).toBe(true);
      // The window started before `before`; the lock ends after it.
      const late = addSeconds(before, -60);
      await store.throttle.reserve(runningLock, late, lockRule(3600));
      expect((await store.throttle.reserve(runningLock, late, lockRule(3600))).lockedNow).toBe(
        true,
      );
      await store.throttle.reserve(runningWindow, before, lockRule(900));

      expect(await store.throttle.purge({ prefix, before, limit: 2 })).toBe(2);
      expect(await store.throttle.purge({ prefix, before, limit: 1000 })).toBe(1);
      expect(await store.throttle.purge({ prefix, before, limit: 1000 })).toBe(0);

      // A deleted key starts again; a kept key still counts its earlier attempt or lock.
      for (const key of [...idle, endedLock]) {
        expect((await store.throttle.reserve(key, old, lockRule(900))).allowed, key).toBe(true);
      }
      for (const key of outside) {
        expect((await store.throttle.reserve(key, old, lockRule(900))).allowed, key).toBe(false);
      }
      expect(await store.throttle.peek(runningLock, before)).not.toBeNull();
      expect((await store.throttle.reserve(runningWindow, before, lockRule(900))).allowed).toBe(
        false,
      );
    });

    it("otp: purge deletes expired flows and old gates up to its limit per table", async () => {
      const store = await factory();
      const old = new Date("2000-01-01T00:00:00.000Z");
      const before = addSeconds(old, 2 * 86_400);
      const expired = [0, 1, 2].map(() =>
        flow({ createdAt: old, expiresAt: addSeconds(old, 600) }),
      );
      const kept = [
        flow({ createdAt: old, expiresAt: before }),
        flow({ createdAt: before, expiresAt: addSeconds(before, 600) }),
      ];
      for (const f of [...expired, ...kept]) await store.otp.insert(f);
      const oldGates = [uid("gate"), uid("gate"), uid("gate")];
      const recentGate = uid("gate");
      for (const gate of oldGates) await store.otp.claimSendSlot(gate, old, 30);
      await store.otp.claimSendSlot(recentGate, before, 30);

      expect(await store.otp.purge({ before, limit: 2 })).toEqual({ flows: 2, sendGates: 2 });
      expect(await store.otp.purge({ before, limit: 1000 })).toEqual({ flows: 1, sendGates: 1 });
      expect(await store.otp.purge({ before, limit: 1000 })).toEqual({ flows: 0, sendGates: 0 });

      for (const f of expired) expect(await store.otp.findById(f.id)).toBeNull();
      for (const f of kept) expect(await store.otp.findById(f.id)).toEqual(f);
      // A deleted gate has no cooldown; the kept one still has its own.
      for (const gate of oldGates) {
        expect((await store.otp.claimSendSlot(gate, old, 30)).claimed, gate).toBe(true);
      }
      expect((await store.otp.claimSendSlot(recentGate, before, 30)).claimed).toBe(false);
    });

    it("throttle: locks after the limit, unlocks after the lock time, resets", async () => {
      const store = await factory();
      const key = uid("thr");
      const rule = {
        maxFailures: 2,
        windowSeconds: 60,
        maxConsecutiveFailures: 100,
        lockSeconds: 120,
        maxLockSeconds: 600,
      };
      expect((await store.throttle.reserve(key, T0, rule)).allowed).toBe(true);
      expect((await store.throttle.reserve(key, T0, rule)).allowed).toBe(true);
      const locked = await store.throttle.reserve(key, T0, rule);
      expect(locked).toMatchObject({ allowed: false, lockedNow: true });
      expect((await store.throttle.peek(key, addSeconds(T0, 119)))?.getTime()).toBe(
        addSeconds(T0, 120).getTime(),
      );
      expect(await store.throttle.reserve(key, addSeconds(T0, 60), rule)).toMatchObject({
        allowed: false,
        lockedNow: false,
      });
      expect(await store.throttle.peek(key, addSeconds(T0, 120))).toBeNull();
      expect((await store.throttle.reserve(key, addSeconds(T0, 120), rule)).allowed).toBe(true);
      await store.throttle.reset(key);
      expect(await store.throttle.peek(key, T0)).toBeNull();
    });

    it("throttle: repeated locks double up to the maximum, a reset clears the count", async () => {
      const store = await factory();
      const key = uid("thr");
      const rule = {
        maxFailures: 1,
        windowSeconds: 60,
        maxConsecutiveFailures: 100,
        lockSeconds: 100,
        maxLockSeconds: 300,
      };
      let at = T0;
      const lockLengths: number[] = [];
      for (let i = 0; i < 4; i += 1) {
        await store.throttle.reserve(key, at, rule);
        const locked = await store.throttle.reserve(key, at, rule);
        if (!locked.lockedUntil) throw new Error("not locked");
        lockLengths.push((locked.lockedUntil.getTime() - at.getTime()) / 1000);
        at = locked.lockedUntil;
      }
      expect(lockLengths).toEqual([100, 200, 300, 300]);
      await store.throttle.reset(key);
      await store.throttle.reserve(key, at, rule);
      const again = await store.throttle.reserve(key, at, rule);
      expect(((again.lockedUntil?.getTime() ?? 0) - at.getTime()) / 1000).toBe(100);
    });

    it("throttle: concurrent attempts cannot exceed the limit", async () => {
      const store = await factory();
      const key = uid("thr");
      const rule = {
        maxFailures: 3,
        windowSeconds: 60,
        maxConsecutiveFailures: 100,
        lockSeconds: 60,
        maxLockSeconds: 60,
      };
      const results = await Promise.all(
        Array.from({ length: 10 }, () => store.throttle.reserve(key, T0, rule)),
      );
      expect(results.filter((r) => r.allowed)).toHaveLength(3);
    });

    it("throttle: the consecutive limit holds across windows; past it, each lock lets one attempt through", async () => {
      const store = await factory();
      const key = uid("thr");
      const rule = {
        maxFailures: 2,
        windowSeconds: 60,
        maxConsecutiveFailures: 5,
        lockSeconds: 100,
        maxLockSeconds: 400,
      };
      // Exactly `maxFailures` attempts per window: the window limit never locks.
      let at = T0;
      let allowed = 0;
      let locked = null;
      for (let window = 0; window < 10 && !locked; window += 1) {
        at = addSeconds(T0, window * rule.windowSeconds);
        for (let i = 0; i < rule.maxFailures && !locked; i += 1) {
          const result = await store.throttle.reserve(key, at, rule);
          if (result.allowed) allowed += 1;
          else locked = result;
        }
      }
      expect(allowed).toBe(rule.maxConsecutiveFailures);
      expect(locked).toMatchObject({ allowed: false, lockedNow: true });
      expect(locked?.lockedUntil?.getTime()).toBe(addSeconds(at, 100).getTime());
      // A new window does not release the lock.
      expect((await store.throttle.reserve(key, addSeconds(at, 99), rule)).allowed).toBe(false);

      // Past the limit: one attempt per lock end, and each lock lasts twice as long.
      const lockLengths: number[] = [];
      for (let i = 0; i < 3; i += 1) {
        at = locked?.lockedUntil ?? at;
        expect((await store.throttle.reserve(key, at, rule)).allowed).toBe(true);
        locked = await store.throttle.reserve(key, at, rule);
        expect(locked).toMatchObject({ allowed: false, lockedNow: true });
        lockLengths.push(((locked.lockedUntil?.getTime() ?? 0) - at.getTime()) / 1000);
      }
      expect(lockLengths).toEqual([200, 400, 400]);

      // A success clears both counts.
      await store.throttle.reset(key);
      for (let i = 0; i < rule.maxFailures; i += 1) {
        expect((await store.throttle.reserve(key, at, rule)).allowed).toBe(true);
      }
    });

    it("throttle: concurrent attempts cannot exceed the consecutive limit in a new window", async () => {
      const store = await factory();
      const key = uid("thr");
      const rule = {
        maxFailures: 10,
        windowSeconds: 60,
        maxConsecutiveFailures: 12,
        lockSeconds: 60,
        maxLockSeconds: 60,
      };
      for (let i = 0; i < 8; i += 1) {
        expect((await store.throttle.reserve(key, T0, rule)).allowed).toBe(true);
      }
      const next = addSeconds(T0, rule.windowSeconds);
      const results = await Promise.all(
        Array.from({ length: 10 }, () => store.throttle.reserve(key, next, rule)),
      );
      expect(results.filter((r) => r.allowed)).toHaveLength(4);
      expect(results.filter((r) => r.lockedNow)).toHaveLength(1);
    });

    it("sessions: rotation is compare-and-set, revocation happens once", async () => {
      const store = await factory();
      const a = account();
      await store.accounts.insert(a);
      const s = session(a.id);
      await store.sessions.insert(s);
      expect((await store.sessions.findByTokenDigest(s.tokenDigest))?.id).toBe(s.id);
      const update = {
        state: "complete" as const,
        authMethods: ["email_otp" as const, "passkey" as const],
        stepUp: { method: "passkey" as const, at: addSeconds(T0, 5) },
        lastSeenAt: addSeconds(T0, 5),
        absoluteExpiresAt: s.absoluteExpiresAt,
      };
      const results = await Promise.all([
        store.sessions.rotate(s.id, s.tokenDigest, "new-1", update),
        store.sessions.rotate(s.id, s.tokenDigest, "new-2", update),
      ]);
      expect(results.filter(Boolean)).toHaveLength(1);
      expect(await store.sessions.findByTokenDigest(s.tokenDigest)).toBeNull();
      const after = await store.sessions.findById(s.id);
      expect(after?.stepUp?.method).toBe("passkey");
      expect(after?.authMethods).toEqual(["email_otp", "passkey"]);
      await store.sessions.touch(s.id, addSeconds(T0, 2));
      expect((await store.sessions.findById(s.id))?.lastSeenAt.getTime()).toBe(
        addSeconds(T0, 5).getTime(),
      );
      expect(await store.sessions.revoke(s.id, T0, "test")).toBe(true);
      expect(await store.sessions.revoke(s.id, T0, "test")).toBe(false);
      expect(await store.sessions.rotate(s.id, after?.tokenDigest ?? "", "new-3", update)).toBe(
        false,
      );
    });

    it("sessions: revokeAllForAccount spares the named session and other accounts", async () => {
      const store = await factory();
      const a = account();
      const b = account();
      await store.accounts.insert(a);
      await store.accounts.insert(b);
      const s1 = session(a.id);
      const s2 = session(a.id);
      const s3 = session(b.id);
      for (const s of [s1, s2, s3]) await store.sessions.insert(s);
      expect(await store.sessions.revokeAllForAccount(a.id, T0, "test", s2.id)).toEqual([s1.id]);
      expect((await store.sessions.findById(s2.id))?.revokedAt).toBeNull();
      expect((await store.sessions.findById(s3.id))?.revokedAt).toBeNull();
    });

    it("sessions: a session without a kind reads as interactive; revokeAllForAccount narrows by kind", async () => {
      const store = await factory();
      const devices = store.deviceSessions;
      if (!devices) throw new Error("store has no deviceSessions");
      const a = account();
      await store.accounts.insert(a);
      const s1 = session(a.id);
      const s2 = session(a.id);
      await store.sessions.insert(s1);
      await store.sessions.insert(s2);
      const d1 = deviceSession(a.id, uid("device"));
      const d2 = deviceSession(a.id, uid("device"));
      for (const d of [d1, d2]) {
        expect((await devices.insert(d, deviceInsert())).status).toBe("inserted");
      }
      const read = await store.sessions.findById(s1.id);
      expect(read?.kind ?? "interactive").toBe("interactive");
      expect(read?.device ?? null).toBeNull();
      const readDevice = await store.sessions.findByTokenDigest(d1.tokenDigest);
      expect(readDevice?.kind).toBe("device");
      expect(readDevice?.device).toEqual(d1.device);

      expect(
        await store.sessions.revokeAllForAccount(a.id, T0, "test", undefined, {
          kinds: ["interactive"],
        }),
      ).toEqual(expect.arrayContaining([s1.id, s2.id]));
      expect((await store.sessions.findById(d1.id))?.revokedAt).toBeNull();
      expect(
        (
          await store.sessions.revokeAllForAccount(a.id, T0, "test", d2.id, { kinds: ["device"] })
        ).toSorted(),
      ).toEqual([d1.id]);
      expect((await store.sessions.findById(d2.id))?.revokedAt).toBeNull();
      expect(
        await store.sessions.revokeAllForAccount(a.id, T0, "test", undefined, { kinds: [] }),
      ).toEqual([]);
      expect(await store.sessions.revokeAllForAccount(a.id, T0, "test")).toEqual([d2.id]);
    });

    it("device sessions: insert replaces the device's session, lookups by either digest, bounded list", async () => {
      const store = await factory();
      const devices = store.deviceSessions;
      if (!devices) throw new Error("store has no deviceSessions");
      const a = account();
      await store.accounts.insert(a);
      const deviceId = uid("device");
      const first = deviceSession(a.id, deviceId, { createdAt: T0 });
      expect(await devices.insert(first, deviceInsert())).toEqual({
        status: "inserted",
        replaced: [],
      });
      const second = deviceSession(a.id, deviceId, { createdAt: addSeconds(T0, 1) });
      expect(await devices.insert(second, deviceInsert())).toEqual({
        status: "inserted",
        replaced: [first.id],
      });
      const replaced = await store.sessions.findById(first.id);
      expect(replaced?.revokedAt).toEqual(T0);
      expect(replaced?.revokeReason).toBe("replaced");

      expect(await devices.findByAnyDigest(second.tokenDigest)).toEqual({
        record: expect.objectContaining({ id: second.id, kind: "device" }),
        matched: "current",
      });
      expect(await devices.findByAnyDigest(uid("unknown"))).toBeNull();

      const other = deviceSession(a.id, uid("device"), { createdAt: addSeconds(T0, 2) });
      const expired = deviceSession(a.id, uid("device"), {
        createdAt: addSeconds(T0, 3),
        absoluteExpiresAt: addSeconds(T0, 10),
      });
      for (const d of [other, expired]) await devices.insert(d, deviceInsert());
      await store.sessions.insert(session(a.id));
      const at = addSeconds(T0, 20);
      expect((await devices.listLive(a.id, at, 10, null)).map((r) => r.id)).toEqual([
        second.id,
        other.id,
      ]);
      expect((await devices.listLive(a.id, at, 1, null)).map((r) => r.id)).toEqual([second.id]);

      // An id that exists: nothing changes, the device's session stays.
      const sameId = deviceSession(a.id, deviceId, { id: second.id });
      expect(await devices.insert(sameId, deviceInsert())).toEqual({ status: "id_taken" });
      expect((await store.sessions.findById(second.id))?.revokedAt).toBeNull();
      expect((await store.sessions.findById(second.id))?.tokenDigest).toBe(second.tokenDigest);
      const interactiveId = session(a.id);
      await store.sessions.insert(interactiveId);
      expect(
        await devices.insert(
          deviceSession(a.id, deviceId, { id: interactiveId.id }),
          deviceInsert(),
        ),
      ).toEqual({ status: "id_taken" });
      expect((await store.sessions.findById(second.id))?.revokedAt).toBeNull();

      await store.accounts.setStatus(a.id, "disabled");
      expect(await devices.insert(deviceSession(a.id, uid("device")), deviceInsert())).toEqual({
        status: "account_inactive",
      });
      expect(
        await devices.insert(deviceSession(uid("missing"), uid("device")), deviceInsert()),
      ).toEqual({ status: "account_inactive" });
    });

    it("device sessions: the cap counts live sessions of other devices; exclusive ids are opt-in", async () => {
      const store = await factory();
      const devices = store.deviceSessions;
      if (!devices) throw new Error("store has no deviceSessions");
      const a = account();
      const b = account();
      await store.accounts.insert(a);
      await store.accounts.insert(b);
      const kept = deviceSession(a.id, uid("device"), { lastSeenAt: addSeconds(T0, 5) });
      const ended = deviceSession(a.id, uid("device"), { absoluteExpiresAt: addSeconds(T0, 5) });
      const idle = deviceSession(a.id, uid("device"), { lastSeenAt: T0 });
      const revoked = deviceSession(a.id, uid("device"));
      for (const d of [kept, ended, idle, revoked]) {
        expect((await devices.insert(d, deviceInsert())).status).toBe("inserted");
      }
      await store.sessions.revoke(revoked.id, T0, "test");
      await store.sessions.insert(session(a.id));
      const at = addSeconds(T0, 10);
      // Live now: kept and idle (no idle rule). With max 2 a third device is refused.
      expect(
        await devices.insert(deviceSession(a.id, uid("device")), {
          ...deviceInsert({ maxLive: 2 }),
          at,
        }),
      ).toEqual({ status: "limit_reached" });
      // The same device replaces its own session also at the cap.
      expect(
        (
          await devices.insert(
            deviceSession(a.id, kept.device?.id ?? "", { lastSeenAt: addSeconds(T0, 5) }),
            {
              ...deviceInsert({ maxLive: 2 }),
              at,
            },
          )
        ).status,
      ).toBe("inserted");
      // With an idle rule, the idle session no longer counts.
      expect(
        (
          await devices.insert(deviceSession(a.id, uid("device")), {
            ...deviceInsert({ maxLive: 2 }),
            at,
            idleSince: addSeconds(T0, 1),
          })
        ).status,
      ).toBe("inserted");

      // Exclusive device ids: another account's live session refuses, an ended one does not.
      const shared = uid("device");
      await devices.insert(deviceSession(a.id, shared), deviceInsert());
      expect(
        await devices.insert(
          deviceSession(b.id, shared),
          deviceInsert({ exclusiveDeviceId: true }),
        ),
      ).toEqual({ status: "device_taken" });
      expect((await devices.insert(deviceSession(b.id, shared), deviceInsert())).status).toBe(
        "inserted",
      );
      const late = uid("device");
      await devices.insert(
        deviceSession(a.id, late, { absoluteExpiresAt: addSeconds(T0, 5) }),
        deviceInsert(),
      );
      expect(
        (
          await devices.insert(deviceSession(b.id, late), {
            ...deviceInsert({ exclusiveDeviceId: true }),
            at,
          })
        ).status,
      ).toBe("inserted");
    });

    it("device sessions: parallel inserts leave one live session per device and never pass the cap", async () => {
      const store = await factory();
      const devices = store.deviceSessions;
      if (!devices) throw new Error("store has no deviceSessions");
      const a = account();
      await store.accounts.insert(a);
      const deviceId = uid("device");
      const same = await Promise.all(
        Array.from({ length: 20 }, () =>
          devices.insert(deviceSession(a.id, deviceId), deviceInsert()),
        ),
      );
      expect(same.every((r) => r.status === "inserted")).toBe(true);
      expect(await devices.listLive(a.id, T0, 100, null)).toHaveLength(1);

      const b = account();
      await store.accounts.insert(b);
      const many = await Promise.all(
        Array.from({ length: 20 }, () =>
          devices.insert(deviceSession(b.id, uid("device")), deviceInsert({ maxLive: 10 })),
        ),
      );
      expect(many.filter((r) => r.status === "inserted")).toHaveLength(10);
      expect(many.filter((r) => r.status === "limit_reached")).toHaveLength(10);
      expect(await devices.listLive(b.id, T0, 100, null)).toHaveLength(10);

      // Exclusive inserts of one device id by many accounts: one account holds it.
      const shared = uid("device");
      const owners = await Promise.all(
        Array.from({ length: 6 }, async () => {
          const owner = account();
          await store.accounts.insert(owner);
          return devices.insert(
            deviceSession(owner.id, shared),
            deviceInsert({ exclusiveDeviceId: true }),
          );
        }),
      );
      expect(owners.filter((r) => r.status === "inserted")).toHaveLength(1);
      expect(owners.filter((r) => r.status === "device_taken")).toHaveLength(5);
    });

    it("device sessions: markSeen sets the first use once and lastSeenAt per interval, only for the live token", async () => {
      const store = await factory();
      const devices = store.deviceSessions;
      if (!devices) throw new Error("store has no deviceSessions");
      const a = account();
      await store.accounts.insert(a);
      const d = deviceSession(a.id, uid("device"));
      await devices.insert(d, deviceInsert());
      const t1 = addSeconds(T0, 10);
      expect(await devices.markSeen(d.id, d.tokenDigest, t1, addSeconds(t1, -300))).toBe(true);
      let row = await store.sessions.findById(d.id);
      expect(row?.device?.tokenUsedAt).toEqual(t1);
      // lastSeenAt (T0) is after the cutoff t1 - 300 s, so it stays.
      expect(row?.lastSeenAt).toEqual(T0);
      const t2 = addSeconds(T0, 400);
      expect(await devices.markSeen(d.id, d.tokenDigest, t2, addSeconds(t2, -300))).toBe(true);
      row = await store.sessions.findById(d.id);
      expect(row?.device?.tokenUsedAt).toEqual(t1);
      expect(row?.lastSeenAt).toEqual(t2);
      expect(await devices.markSeen(d.id, uid("other"), t2, t2)).toBe(false);
      await store.sessions.revoke(d.id, t2, "test");
      expect(await devices.markSeen(d.id, d.tokenDigest, t2, t2)).toBe(false);
      const interactive = session(a.id);
      await store.sessions.insert(interactive);
      expect(await devices.markSeen(interactive.id, interactive.tokenDigest, t2, t2)).toBe(false);
    });

    it("device sessions: refresh is compare-and-set on the current token, or on the previous one while the current is unused", async () => {
      const store = await factory();
      const devices = store.deviceSessions;
      if (!devices) throw new Error("store has no deviceSessions");
      const a = account();
      await store.accounts.insert(a);
      const d = deviceSession(a.id, uid("device"));
      await devices.insert(d, deviceInsert());
      const t1 = addSeconds(T0, 60);
      const update = (tokenDigest: string, previousTokenDigest: string) => ({
        tokenDigest,
        previousTokenDigest,
        absoluteExpiresAt: addSeconds(t1, 72 * 3600),
        lastSeenAt: t1,
        refreshedAt: t1,
      });
      const winners = await Promise.all(
        Array.from({ length: 10 }, (_, i) =>
          devices.refresh(
            d.id,
            asRead("current", d.tokenDigest, null),
            update(`${d.tokenDigest}-next-${i}`, d.tokenDigest),
          ),
        ),
      );
      expect(winners.filter(Boolean)).toHaveLength(1);
      const afterFirst = await store.sessions.findById(d.id);
      const t2Digest = afterFirst?.tokenDigest ?? "";
      expect(afterFirst?.device?.previousTokenDigest).toBe(d.tokenDigest);
      expect(afterFirst?.device?.refreshedAt).toEqual(t1);
      expect(afterFirst?.absoluteExpiresAt).toEqual(addSeconds(t1, 72 * 3600));
      expect(await devices.findByAnyDigest(d.tokenDigest)).toEqual({
        record: expect.objectContaining({ id: d.id }),
        matched: "previous",
      });

      // Lost response: the previous token refreshes while the current one is unused. Of ten
      // parallel lost-response refreshes from one read exactly one wins.
      const lost = await Promise.all(
        Array.from({ length: 10 }, (_, i) =>
          devices.refresh(
            d.id,
            asRead("previous", t2Digest, d.tokenDigest),
            update(`${d.tokenDigest}-lost-${i}`, d.tokenDigest),
          ),
        ),
      );
      expect(lost.filter(Boolean)).toHaveLength(1);
      const t3Digest = (await store.sessions.findById(d.id))?.tokenDigest ?? "";
      expect(t3Digest).toMatch(/-lost-\d$/);
      // The unused token that the lost-response refresh replaced is retired.
      expect(await devices.findByAnyDigest(t2Digest)).toEqual({
        record: expect.objectContaining({ id: d.id }),
        matched: "retired",
      });
      // A read that is out of date (the current digest changed) wins nothing.
      expect(
        await devices.refresh(
          d.id,
          asRead("previous", t2Digest, d.tokenDigest),
          update(`${d.tokenDigest}-stale`, d.tokenDigest),
        ),
      ).toBe(false);
      // Once the current token was used, the previous one no longer refreshes.
      expect(await devices.markSeen(d.id, t3Digest, t1, T0)).toBe(true);
      expect(
        await devices.refresh(
          d.id,
          asRead("previous", t3Digest, d.tokenDigest),
          update(`${d.tokenDigest}-late`, d.tokenDigest),
        ),
      ).toBe(false);
      expect(
        await devices.refresh(
          d.id,
          asRead("current", t3Digest, d.tokenDigest),
          update(`${t3Digest}-next`, t3Digest),
        ),
      ).toBe(true);
      expect((await store.sessions.findById(d.id))?.device?.tokenUsedAt).toBeNull();
      await store.sessions.revoke(d.id, t1, "test");
      expect(
        await devices.refresh(
          d.id,
          asRead("current", `${t3Digest}-next`, t3Digest),
          update(`${t3Digest}-again`, `${t3Digest}-next`),
        ),
      ).toBe(false);
    });

    it("device sessions: every digest that a refresh gives up stays retired for the life of the session", async () => {
      const store = await factory();
      const devices = store.deviceSessions;
      if (!devices) throw new Error("store has no deviceSessions");
      const a = account();
      await store.accounts.insert(a);
      const t1 = addSeconds(T0, 60);
      const update = (tokenDigest: string, previousTokenDigest: string) => ({
        tokenDigest,
        previousTokenDigest,
        absoluteExpiresAt: addSeconds(t1, 72 * 3600),
        lastSeenAt: t1,
        refreshedAt: t1,
      });
      for (const publicKey of [null, '{"kty":"OKP","crv":"Ed25519","x":"AA"}']) {
        const base = deviceSession(a.id, uid("device"));
        const d: SessionRecord = {
          ...base,
          device: base.device ? { ...base.device, publicKey } : null,
        };
        await devices.insert(d, deviceInsert());
        const g = (n: number) => `${d.tokenDigest}-${n}`;
        // A chain: d -> 1 -> 2 (normal refreshes), then 3 and 4 from 1 as lost-response
        // refreshes (2 and 3 unused), then 5 from 4.
        expect(
          await devices.refresh(
            d.id,
            asRead("current", d.tokenDigest, null),
            update(g(1), d.tokenDigest),
          ),
        ).toBe(true);
        // The first refresh retires nothing: there was no previous token.
        expect(await devices.findByAnyDigest(d.tokenDigest)).toMatchObject({ matched: "previous" });
        expect(
          await devices.refresh(d.id, asRead("current", g(1), d.tokenDigest), update(g(2), g(1))),
        ).toBe(true);
        expect(
          await devices.refresh(d.id, asRead("previous", g(2), g(1)), update(g(3), g(1))),
        ).toBe(true);
        // A second lost-response refresh in one session wins too, with and without a key.
        expect(
          await devices.refresh(d.id, asRead("previous", g(3), g(1)), update(g(4), g(1))),
        ).toBe(true);
        expect(await devices.refresh(d.id, asRead("current", g(4), g(1)), update(g(5), g(4)))).toBe(
          true,
        );
        const matched = async (digest: string) => (await devices.findByAnyDigest(digest))?.matched;
        expect(await matched(g(5))).toBe("current");
        expect(await matched(g(4))).toBe("previous");
        for (const retired of [d.tokenDigest, g(1), g(2), g(3)]) {
          expect(await devices.findByAnyDigest(retired)).toEqual({
            record: expect.objectContaining({ id: d.id }),
            matched: "retired",
          });
        }
        // The control: a digest that the session never had matches nothing.
        expect(await devices.findByAnyDigest(g(9))).toBeNull();
        // A revoked session keeps its retired digests, so its tokens stay recognised.
        await store.sessions.revoke(d.id, t1, "test");
        expect(await devices.findByAnyDigest(g(2))).toEqual({
          record: expect.objectContaining({ id: d.id, revokedAt: t1 }),
          matched: "retired",
        });
      }
    });

    it("device sessions: insert checks the source session in the same step and can end it", async () => {
      const store = await factory();
      const devices = store.deviceSessions;
      if (!devices) throw new Error("store has no deviceSessions");
      const a = account();
      await store.accounts.insert(a);
      const deviceId = uid("device");
      const earlier = deviceSession(a.id, deviceId);
      expect((await devices.insert(earlier, deviceInsert())).status).toBe("inserted");

      // A revoked source: nothing changes, the device's earlier session stays.
      const revokedSource = session(a.id);
      await store.sessions.insert(revokedSource);
      await store.sessions.revoke(revokedSource.id, T0, "test");
      const refused = deviceSession(a.id, deviceId);
      expect(
        await devices.insert(refused, {
          ...deviceInsert(),
          source: { sessionId: revokedSource.id, revokeReason: "device_session_created" },
        }),
      ).toEqual({ status: "source_revoked" });
      expect(
        await devices.insert(deviceSession(a.id, deviceId), {
          ...deviceInsert(),
          source: { sessionId: uid("missing"), revokeReason: null },
        }),
      ).toEqual({ status: "source_revoked" });
      expect(await store.sessions.findById(refused.id)).toBeNull();
      expect((await store.sessions.findById(earlier.id))?.revokedAt).toBeNull();
      expect((await store.sessions.findById(revokedSource.id))?.revokeReason).toBe("test");

      // A live source without a reason stays; with a reason it ends in the same step.
      const kept = session(a.id);
      await store.sessions.insert(kept);
      const second = deviceSession(a.id, deviceId);
      expect(
        await devices.insert(second, {
          ...deviceInsert(),
          source: { sessionId: kept.id, revokeReason: null },
        }),
      ).toEqual({ status: "inserted", replaced: [earlier.id] });
      expect((await store.sessions.findById(kept.id))?.revokedAt).toBeNull();
      const third = deviceSession(a.id, deviceId);
      expect(
        await devices.insert(third, {
          ...deviceInsert(),
          source: { sessionId: kept.id, revokeReason: "device_session_created" },
        }),
      ).toEqual({ status: "inserted", replaced: [second.id] });
      const ended = await store.sessions.findById(kept.id);
      expect(ended?.revokedAt).toEqual(T0);
      expect(ended?.revokeReason).toBe("device_session_created");

      // A refused insert (the cap) leaves a live source as it was.
      const live = session(a.id);
      await store.sessions.insert(live);
      expect(
        await devices.insert(deviceSession(a.id, uid("device")), {
          ...deviceInsert({ maxLive: 1 }),
          source: { sessionId: live.id, revokeReason: "device_session_created" },
        }),
      ).toEqual({ status: "limit_reached" });
      expect((await store.sessions.findById(live.id))?.revokedAt).toBeNull();
    });

    it("device sessions: listLive leaves out sessions idle since idleSince", async () => {
      const store = await factory();
      const devices = store.deviceSessions;
      if (!devices) throw new Error("store has no deviceSessions");
      const a = account();
      await store.accounts.insert(a);
      const idle = deviceSession(a.id, uid("device"), { lastSeenAt: T0 });
      const active = deviceSession(a.id, uid("device"), {
        createdAt: addSeconds(T0, 1),
        lastSeenAt: addSeconds(T0, 50),
      });
      for (const d of [idle, active]) await devices.insert(d, deviceInsert());
      const at = addSeconds(T0, 60);
      expect((await devices.listLive(a.id, at, 10, null)).map((r) => r.id)).toEqual([
        idle.id,
        active.id,
      ]);
      expect((await devices.listLive(a.id, at, 10, addSeconds(T0, 10))).map((r) => r.id)).toEqual([
        active.id,
      ]);
    });

    it("credentials: unique id, counter compare-and-set, delete scoped to the account", async () => {
      const store = await factory();
      const a = account();
      const b = account();
      await store.accounts.insert(a);
      await store.accounts.insert(b);
      const c = {
        id: uid("cred"),
        accountId: a.id,
        publicKey: new Uint8Array([1, 2, 3]),
        counter: 0,
        transports: ["internal"],
        deviceType: "multiDevice" as const,
        backedUp: true,
        createdAt: T0,
        lastUsedAt: null,
        activatedAt: T0,
      };
      expect(await store.credentials.insert(c)).toBe("inserted");
      expect(await store.credentials.insert({ ...c, accountId: b.id })).toBe("duplicate");
      expect(Array.from((await store.credentials.findById(c.id))?.publicKey ?? [])).toEqual([
        1, 2, 3,
      ]);
      const results = await Promise.all([
        store.credentials.updateCounter(c.id, 0, 5, T0),
        store.credentials.updateCounter(c.id, 0, 6, T0),
      ]);
      expect(results.filter(Boolean)).toHaveLength(1);
      expect(await store.credentials.updateCounter(c.id, 0, 7, T0)).toBe(false);
      expect(await store.credentials.updateCounter(c.id, 4_294_967_294, 4_294_967_295, T0)).toBe(
        false,
      );
      expect(await store.credentials.listByAccount(a.id)).toHaveLength(1);
      expect(await store.credentials.delete(c.id, b.id)).toBe(false);
      expect(await store.credentials.delete(c.id, a.id)).toBe(true);
      expect(await store.credentials.findById(c.id)).toBeNull();
    });

    it("credentials: a pending credential is invisible and unusable until activated", async () => {
      const store = await factory();
      const a = account();
      await store.accounts.insert(a);
      const pending = {
        id: uid("cred"),
        accountId: a.id,
        publicKey: new Uint8Array([4]),
        counter: 0,
        transports: [],
        deviceType: "singleDevice" as const,
        backedUp: false,
        createdAt: T0,
        lastUsedAt: null,
        activatedAt: null,
      };
      expect(await store.credentials.insert(pending)).toBe("inserted");
      expect(await store.credentials.insert(pending)).toBe("duplicate");
      expect(await store.credentials.findById(pending.id)).toBeNull();
      expect(await store.credentials.listByAccount(a.id)).toHaveLength(0);
      expect(await store.credentials.updateCounter(pending.id, 0, 1, T0)).toBe(false);
      expect(
        await store.credentials.activate(pending.id, "other-account", pending.publicKey, T0),
      ).toBe(false);
      expect(await store.credentials.activate(pending.id, a.id, new Uint8Array([5]), T0)).toBe(
        false,
      );
      expect(await store.credentials.delete(pending.id, a.id, new Uint8Array([5]))).toBe(false);
      expect(await store.credentials.activate(pending.id, a.id, pending.publicKey, T0)).toBe(true);
      expect((await store.credentials.findById(pending.id))?.activatedAt?.getTime()).toBe(
        T0.getTime(),
      );
      expect(await store.credentials.listByAccount(a.id)).toHaveLength(1);
      expect(await store.credentials.delete(pending.id, a.id, pending.publicKey)).toBe(true);
      expect(await store.credentials.activate(pending.id, a.id, pending.publicKey, T0)).toBe(false);
    });

    it("challenges: consumed once, also under concurrency", async () => {
      const store = await factory();
      const digest = uid("chal");
      await store.challenges.insert({
        id: uid("cid"),
        challengeDigest: digest,
        purpose: "approval",
        accountId: null,
        sessionId: null,
        enrollmentTokenDigest: null,
        payloadHash: "a".repeat(64),
        nonce: "n",
        createdAt: T0,
        expiresAt: addSeconds(T0, 60),
      });
      // Another purpose does not consume it.
      expect(await store.challenges.consumeByDigest(digest, "sign_in")).toBeNull();
      const results = await Promise.all(
        Array.from({ length: 5 }, () => store.challenges.consumeByDigest(digest, "approval")),
      );
      const found = results.filter((r) => r !== null);
      expect(found).toHaveLength(1);
      expect(found[0]?.payloadHash).toBe("a".repeat(64));
    });

    it("totp: a pending factor is invisible; one active factor per account, also under concurrency", async () => {
      const store = await factory();
      const a = account();
      await store.accounts.insert(a);
      const pending = [totpFactor(a.id), totpFactor(a.id), totpFactor(a.id)];
      for (const f of pending) await store.totp.insert(f);
      expect(await store.totp.findActive(a.id)).toBeNull();
      expect((await store.totp.findPending(pending[0]?.id ?? ""))?.id).toBe(pending[0]?.id);
      // A pending factor cannot record a step.
      expect(await store.totp.recordStep(pending[0]?.id ?? "", a.id, 5, T0)).toBe(false);
      expect(await store.totp.activate(pending[0]?.id ?? "", "other-account", 5, T0)).toBe(false);
      const results = await Promise.all(
        pending.map((f, i) => store.totp.activate(f.id, a.id, 10 + i, addSeconds(T0, i))),
      );
      expect(results.filter(Boolean)).toHaveLength(1);
      const active = await store.totp.findActive(a.id);
      const winner = pending[results.indexOf(true)];
      expect(active?.id).toBe(winner?.id);
      expect(active?.lastUsedStep).toBe(10 + results.indexOf(true));
      expect(await store.totp.findPending(active?.id ?? "")).toBeNull();
      expect(await store.totp.activate(active?.id ?? "", a.id, 99, T0)).toBe(false);
    });

    it("totp: a time step is recorded once and only upwards, also under concurrency", async () => {
      const store = await factory();
      const a = account();
      await store.accounts.insert(a);
      const f = totpFactor(a.id);
      await store.totp.insert(f);
      expect(await store.totp.activate(f.id, a.id, 100, T0)).toBe(true);
      expect(await store.totp.recordStep(f.id, a.id, 100, T0)).toBe(false);
      expect(await store.totp.recordStep(f.id, a.id, 99, T0)).toBe(false);
      const results = await Promise.all(
        Array.from({ length: 10 }, () => store.totp.recordStep(f.id, a.id, 101, T0)),
      );
      expect(results.filter(Boolean)).toHaveLength(1);
      expect(await store.totp.recordStep(f.id, "other-account", 102, T0)).toBe(false);
      expect(await store.totp.recordStep(f.id, a.id, 102, addSeconds(T0, 30))).toBe(true);
      const after = await store.totp.findActive(a.id);
      expect(after?.lastUsedStep).toBe(102);
      expect(after?.lastUsedAt?.getTime()).toBe(addSeconds(T0, 30).getTime());
    });

    it("totp: purgePending deletes only old pending factors, up to its limit", async () => {
      const store = await factory();
      const purge = await drainedTotpPurge(store);
      const a = account();
      await store.accounts.insert(a);
      const createdBefore = addSeconds(T0, 3600);
      const insert = async (createdAt: Date) => {
        const f = totpFactor(a.id, { createdAt });
        await store.totp.insert(f);
        return f;
      };
      const old = [
        await insert(addSeconds(createdBefore, -60)),
        await insert(addSeconds(createdBefore, -60)),
        await insert(addSeconds(createdBefore, -1)),
      ];
      const atCutoff = await insert(createdBefore);
      const recent = await insert(addSeconds(createdBefore, 600));
      const active = await insert(T0);
      expect(await store.totp.activate(active.id, a.id, 1, T0)).toBe(true);

      expect(await purge({ createdBefore, limit: 2 })).toBe(2);
      expect(await purge({ createdBefore, limit: 2 })).toBe(1);
      expect(await purge({ createdBefore, limit: 2 })).toBe(0);
      for (const f of old) expect(await store.totp.findPending(f.id)).toBeNull();
      expect((await store.totp.findPending(atCutoff.id))?.id).toBe(atCutoff.id);
      expect((await store.totp.findPending(recent.id))?.id).toBe(recent.id);
      expect((await store.totp.findActive(a.id))?.id).toBe(active.id);
    });

    it("totp: a purge and an activation of one old pending factor never both succeed", async () => {
      const store = await factory();
      const purge = await drainedTotpPurge(store);
      const a = account();
      await store.accounts.insert(a);
      const createdBefore = addSeconds(T0, 3600);
      const f = totpFactor(a.id, { createdAt: T0 });
      await store.totp.insert(f);
      const [purged, activated] = await Promise.all([
        purge({ createdBefore, limit: 1000 }),
        store.totp.activate(f.id, a.id, 1, T0),
      ]);
      expect(purged + (activated ? 1 : 0)).toBe(1);
      expect((await store.totp.findActive(a.id))?.id ?? null).toBe(activated ? f.id : null);
    });

    it("totp: delete is scoped to the account; the sealed secret changes by compare-and-set", async () => {
      const store = await factory();
      const a = account();
      await store.accounts.insert(a);
      const f = totpFactor(a.id);
      await store.totp.insert(f);
      await store.totp.activate(f.id, a.id, 1, T0);
      expect(await store.totp.replaceSealedSecret(f.id, "wrong", "next")).toBe(false);
      const swaps = await Promise.all([
        store.totp.replaceSealedSecret(f.id, f.sealedSecret, "next-1"),
        store.totp.replaceSealedSecret(f.id, f.sealedSecret, "next-2"),
      ]);
      expect(swaps.filter(Boolean)).toHaveLength(1);
      expect(await store.totp.delete(f.id, "other-account")).toBe(false);
      expect(await store.totp.delete(f.id, a.id)).toBe(true);
      expect(await store.totp.findActive(a.id)).toBeNull();
      const pendingOne = totpFactor(a.id);
      await store.totp.insert(pendingOne);
      const activeOne = totpFactor(a.id);
      await store.totp.insert(activeOne);
      await store.totp.activate(activeOne.id, a.id, 3, T0);
      const otherAccount = account();
      await store.accounts.insert(otherAccount);
      const foreign = totpFactor(otherAccount.id);
      await store.totp.insert(foreign);
      expect(await store.totp.deleteAllForAccount(a.id)).toBe(2);
      expect(await store.totp.activate(pendingOne.id, a.id, 4, T0)).toBe(false);
      expect(await store.totp.findPending(foreign.id)).not.toBeNull();
      // A new factor can be activated after the removal.
      const g = totpFactor(a.id);
      await store.totp.insert(g);
      expect(await store.totp.activate(g.id, a.id, 2, T0)).toBe(true);
    });

    it("sessions: store a TOTP step-up and auth method", async () => {
      const store = await factory();
      const a = account();
      await store.accounts.insert(a);
      const s = session(a.id, {
        authMethods: ["email_otp", "totp"],
        stepUp: { method: "totp", at: T0 },
      });
      await store.sessions.insert(s);
      const found = await store.sessions.findById(s.id);
      expect(found?.authMethods).toEqual(["email_otp", "totp"]);
      expect(found?.stepUp?.method).toBe("totp");
    });

    it("sessions: a method written by a later release is dropped on read, not an error", async () => {
      const store = await factory();
      const a = account();
      await store.accounts.insert(a);
      // As a later release would write it: a method this release does not know.
      const later = session(a.id, {
        authMethods: ["oidc", "later_method" as never],
        stepUp: null,
      });
      const only = session(a.id, { authMethods: ["later_method" as never], stepUp: null });
      await store.sessions.insert(later);
      await store.sessions.insert(only);
      expect((await store.sessions.findById(later.id))?.authMethods).toEqual(["oidc"]);
      expect((await store.sessions.findByTokenDigest(later.tokenDigest))?.authMethods).toEqual([
        "oidc",
      ]);
      expect((await store.sessions.findById(only.id))?.authMethods).toEqual([]);
    });

    it("challenges: a pending code approval is consumed once, only for its purpose", async () => {
      const store = await factory();
      const digest = uid("chal");
      await store.challenges.insert({
        id: uid("cid"),
        challengeDigest: digest,
        purpose: "approval_code",
        accountId: null,
        sessionId: null,
        enrollmentTokenDigest: null,
        payloadHash: "b".repeat(64),
        nonce: null,
        createdAt: T0,
        expiresAt: addSeconds(T0, 60),
      });
      expect(await store.challenges.consumeByDigest(digest, "approval")).toBeNull();
      const results = await Promise.all(
        Array.from({ length: 5 }, () => store.challenges.consumeByDigest(digest, "approval_code")),
      );
      expect(results.filter((r) => r !== null)).toHaveLength(1);
    });

    it("challenges: purge deletes expired ones up to its limit, never a live one", async () => {
      const store = await factory();
      const purge = await drainedChallengePurge(store);
      const before = addSeconds(T0, 3600);
      const insert = async (expiresAt: Date) => {
        const challengeDigest = uid("chal");
        await store.challenges.insert(challengeAt(challengeDigest, expiresAt));
        return challengeDigest;
      };
      const expired = [
        await insert(addSeconds(before, -60)),
        await insert(addSeconds(before, -60)),
        await insert(addSeconds(before, -1)),
      ];
      const atBefore = await insert(before);
      const live = await insert(addSeconds(before, 600));
      expect(await purge({ before, limit: 2 })).toBe(2);
      expect(await purge({ before, limit: 2 })).toBe(1);
      expect(await purge({ before, limit: 2 })).toBe(0);
      for (const digest of expired) {
        expect(await store.challenges.consumeByDigest(digest, "sign_in")).toBeNull();
      }
      expect(await store.challenges.consumeByDigest(atBefore, "sign_in")).not.toBeNull();
      expect(await store.challenges.consumeByDigest(live, "sign_in")).not.toBeNull();
    });

    it("challenges: a purge and a consume of one expired challenge remove it once", async () => {
      // A real race on PostgreSQL only; memory and D1 run the two calls one after the other.
      const store = await factory();
      const purge = await drainedChallengePurge(store);
      const before = addSeconds(T0, 3600);
      const digest = uid("chal");
      await store.challenges.insert(challengeAt(digest, addSeconds(before, -1)));
      const [purged, consumed] = await Promise.all([
        purge({ before, limit: 1000 }),
        store.challenges.consumeByDigest(digest, "sign_in"),
      ]);
      expect(purged + (consumed === null ? 0 : 1)).toBe(1);
      if (consumed !== null) expect(consumed.challengeDigest).toBe(digest);
      expect(await store.challenges.consumeByDigest(digest, "sign_in")).toBeNull();
    });

    it("enrollment: consumed once, not after expiry", async () => {
      const store = await factory();
      const a = account();
      await store.accounts.insert(a);
      const digest = uid("enr");
      await store.enrollment.issue({
        tokenDigest: digest,
        accountId: a.id,
        createdAt: T0,
        expiresAt: addSeconds(T0, 60),
        consumedAt: null,
        revokedAt: null,
      });
      expect(await store.enrollment.consume(digest, addSeconds(T0, 60))).toBeNull();
      const results = await Promise.all([
        store.enrollment.consume(digest, T0),
        store.enrollment.consume(digest, T0),
      ]);
      expect(results.filter((r) => r !== null)).toHaveLength(1);
      expect((await store.enrollment.findByDigest(digest))?.consumedAt).not.toBeNull();
    });

    it("enrollment: a new token revokes the earlier ones of the account; revocation is per account", async () => {
      const store = await factory();
      const a = account();
      const b = account();
      await store.accounts.insert(a);
      await store.accounts.insert(b);
      const token = (accountId: string, digest: string) => ({
        tokenDigest: digest,
        accountId,
        createdAt: T0,
        expiresAt: addSeconds(T0, 600),
        consumedAt: null,
        revokedAt: null,
      });
      const [first, used, second, other] = [uid("enr"), uid("enr"), uid("enr"), uid("enr")];
      await store.enrollment.issue(token(a.id, first));
      await store.enrollment.issue(token(a.id, used));
      expect(await store.enrollment.consume(first, T0)).toBeNull();
      expect((await store.enrollment.findByDigest(first))?.revokedAt).not.toBeNull();
      expect(await store.enrollment.consume(used, T0)).not.toBeNull();
      await store.enrollment.issue(token(b.id, other));
      await store.enrollment.issue(token(a.id, second));
      // Also a consumed token is marked, so a registration that is using it can see it.
      expect((await store.enrollment.findByDigest(used))?.revokedAt).not.toBeNull();
      expect(await store.enrollment.revokeAllForAccount(a.id, T0)).toBe(1);
      expect(await store.enrollment.revokeAllForAccount(a.id, T0)).toBe(0);
      expect(await store.enrollment.consume(second, T0)).toBeNull();
      expect(await store.enrollment.consume(other, T0)).not.toBeNull();
    });

    it("enrollment: concurrent issues leave at most one usable token", async () => {
      const store = await factory();
      const a = account();
      await store.accounts.insert(a);
      const digests = Array.from({ length: 5 }, () => uid("enr"));
      await Promise.all(
        digests.map((digest) =>
          store.enrollment.issue({
            tokenDigest: digest,
            accountId: a.id,
            createdAt: T0,
            expiresAt: addSeconds(T0, 600),
            consumedAt: null,
            revokedAt: null,
          }),
        ),
      );
      const usable = await Promise.all(digests.map((d) => store.enrollment.consume(d, T0)));
      expect(usable.filter((r) => r !== null)).toHaveLength(1);
    });

    it("verifications: a pending verification completes once", async () => {
      const store = await factory();
      const a = account();
      await store.accounts.insert(a);
      const id = uid("ver");
      await store.verifications.insert({
        id,
        accountId: a.id,
        vendorReference: null,
        status: "pending",
        assuranceLevel: null,
        evidenceReference: null,
        failureReason: null,
        createdAt: T0,
        expiresAt: addSeconds(T0, 60),
        completedAt: null,
      });
      const ref = uid("ref");
      await store.verifications.setVendorReference(id, ref);
      expect((await store.verifications.findByVendorReference(ref))?.id).toBe(id);
      const done = {
        status: "verified" as const,
        assuranceLevel: "low" as const,
        evidenceReference: "e",
        failureReason: null,
        completedAt: T0,
      };
      // A pending verification is claimed once, then finalized once.
      expect(await store.verifications.finalize(id, done)).toBe(false);
      const claims = await Promise.all([
        store.verifications.claim(id),
        store.verifications.claim(id),
      ]);
      expect(claims.filter(Boolean)).toHaveLength(1);
      expect((await store.verifications.findById(id))?.status).toBe("processing");
      expect(await store.verifications.complete(id, { ...done, status: "expired" })).toBe(false);
      expect(await store.verifications.finalize(id, { ...done, status: "conflict" })).toBe(true);
      expect(await store.verifications.finalize(id, done)).toBe(false);
      expect((await store.verifications.findById(id))?.status).toBe("conflict");

      const other = uid("ver");
      await store.verifications.insert({
        id: other,
        accountId: a.id,
        vendorReference: null,
        status: "pending",
        assuranceLevel: null,
        evidenceReference: null,
        failureReason: null,
        createdAt: T0,
        expiresAt: addSeconds(T0, 60),
        completedAt: null,
      });
      expect(await store.verifications.complete(other, { ...done, status: "expired" })).toBe(true);
      expect(await store.verifications.claim(other)).toBe(false);
    });

    it("oidc links: one account per subject, exclusive inserts, list and delete", async () => {
      const store = await factory();
      const links = store.oidcLinks;
      if (!links) throw new Error("store has no oidcLinks");
      const a = account();
      const b = account();
      await store.accounts.insert(a);
      await store.accounts.insert(b);
      const first = oidcLink(a.id, {
        provider: "microsoft",
        linkKey: JSON.stringify(["microsoft", uid("tid"), uid("oid")]),
        tenantId: "tid",
        source: "import",
      });
      expect(await links.insert(first, { exclusive: true })).toBe("inserted");
      expect(await links.findByKey(first.linkKey)).toEqual(first);
      expect(await links.findByKey(JSON.stringify(["google", uid("none")]))).toBeNull();

      // The same subject cannot link a second time, for this or another account.
      expect(
        await links.insert({ ...oidcLink(b.id), linkKey: first.linkKey }, { exclusive: false }),
      ).toBe("link_taken");
      expect(
        await links.insert({ ...oidcLink(a.id), linkKey: first.linkKey }, { exclusive: true }),
      ).toBe("link_taken");
      // Exclusive: an account with a link gets no second one; non-exclusive: it does.
      expect(await links.insert(oidcLink(a.id), { exclusive: true })).toBe("account_has_link");
      const second = oidcLink(a.id, { createdAt: addSeconds(T0, 1) });
      expect(await links.insert(second, { exclusive: false })).toBe("inserted");
      expect((await links.listByAccount(a.id)).map((l) => l.id)).toEqual([first.id, second.id]);
      expect(await links.listByAccount(b.id)).toEqual([]);

      expect(await links.delete(first.id, b.id)).toBe(false);
      expect(await links.delete(first.id, a.id)).toBe(true);
      expect(await links.delete(first.id, a.id)).toBe(false);
      expect(await links.findByKey(first.linkKey)).toBeNull();
      expect(
        await links.insert({ ...oidcLink(b.id), linkKey: first.linkKey }, { exclusive: true }),
      ).toBe("inserted");
    });

    it("oidc links: concurrent exclusive inserts leave one link per account and per subject", async () => {
      const store = await factory();
      const links = store.oidcLinks;
      if (!links) throw new Error("store has no oidcLinks");
      const a = account();
      await store.accounts.insert(a);
      const perAccount = await Promise.all(
        Array.from({ length: 8 }, () => links.insert(oidcLink(a.id), { exclusive: true })),
      );
      expect(perAccount.filter((r) => r === "inserted")).toHaveLength(1);
      expect(perAccount.filter((r) => r === "account_has_link")).toHaveLength(7);
      expect(await links.listByAccount(a.id)).toHaveLength(1);

      const others = Array.from({ length: 8 }, () => account());
      for (const other of others) await store.accounts.insert(other);
      const key = JSON.stringify(["oidc", "https://idp.example", uid("sub")]);
      const perSubject = await Promise.all(
        others.map((other) =>
          links.insert(oidcLink(other.id, { provider: "oidc", linkKey: key }), {
            exclusive: false,
          }),
        ),
      );
      expect(perSubject.filter((r) => r === "inserted")).toHaveLength(1);
      expect(perSubject.filter((r) => r === "link_taken")).toHaveLength(7);
    });

    it("api tokens: insert, unique digest, lookup with the account status, list, revoke, delete", async () => {
      const store = await factory();
      const tokens = store.apiTokens;
      if (!tokens) throw new Error("store has no apiTokens");
      const a = account();
      const b = account();
      await store.accounts.insert(a);
      await store.accounts.insert(b);
      const limit = { maxActive: 5, at: T0 };
      const first = apiToken(a.id, { scopes: ["z:last", "a:first"] });
      expect(await tokens.insert(first, limit)).toBe("inserted");
      expect(await tokens.insert({ ...apiToken(b.id), digest: first.digest }, limit)).toBe(
        "digest_taken",
      );
      const legacy = apiToken(a.id, {
        digestAlgorithm: "sha256",
        source: "import",
        createdAt: addSeconds(T0, 1),
        lastUsedAt: addSeconds(T0, 1),
      });
      expect(await tokens.insert(legacy, limit)).toBe("inserted");

      // Scopes keep their order; one read returns both digests with the account status.
      expect(await tokens.findByDigests([first.digest])).toEqual([
        { record: first, accountStatus: "active" },
      ]);
      const both = await tokens.findByDigests([first.digest, legacy.digest]);
      expect(both.map((l) => l.record.id).toSorted()).toEqual([first.id, legacy.id].toSorted());
      expect(both.find((l) => l.record.id === legacy.id)?.record).toEqual(legacy);
      expect(await tokens.findByDigests([uid("none")])).toEqual([]);
      expect(await tokens.findByDigests([])).toEqual([]);
      expect((await tokens.listByAccount(a.id)).map((t) => t.id)).toEqual([first.id, legacy.id]);
      expect(await tokens.listByAccount(b.id)).toEqual([]);

      await store.accounts.setStatus(a.id, "disabled");
      expect((await tokens.findByDigests([first.digest]))[0]?.accountStatus).toBe("disabled");

      // Revocation is scoped to the account and happens once; a revoked token is still found.
      expect(await tokens.revoke(first.id, b.id, T0, "revoked")).toBe(false);
      expect(await tokens.revoke(first.id, a.id, addSeconds(T0, 5), "revoked")).toBe(true);
      expect(await tokens.revoke(first.id, a.id, T0, "revoked")).toBe(false);
      const revoked = (await tokens.findByDigests([first.digest]))[0]?.record;
      expect(revoked?.revokedAt).toEqual(addSeconds(T0, 5));
      expect(revoked?.revokeReason).toBe("revoked");
      expect((await tokens.listByAccount(a.id)).map((t) => t.id)).toEqual([legacy.id]);

      const third = apiToken(a.id);
      await tokens.insert(third, limit);
      expect((await tokens.revokeAllForAccount(a.id, T0, "revoked_all")).toSorted()).toEqual(
        [legacy.id, third.id].toSorted(),
      );
      expect(await tokens.revokeAllForAccount(a.id, T0, "revoked_all")).toEqual([]);
      expect(await tokens.listByAccount(a.id)).toEqual([]);

      expect(await tokens.delete(third.id, b.id)).toBe(false);
      expect(await tokens.delete(third.id, a.id)).toBe(true);
      expect(await tokens.delete(third.id, a.id)).toBe(false);
      expect(await tokens.findByDigests([third.digest])).toEqual([]);
      // A deleted digest can be inserted again.
      expect(await tokens.insert({ ...apiToken(b.id), digest: third.digest }, limit)).toBe(
        "inserted",
      );
    });

    it("api tokens: the active limit holds under concurrency; revoked and expired do not count", async () => {
      const store = await factory();
      const tokens = store.apiTokens;
      if (!tokens) throw new Error("store has no apiTokens");
      const a = account();
      await store.accounts.insert(a);
      const limit = { maxActive: 3, at: T0 };
      const results = await Promise.all(
        Array.from({ length: 10 }, () => tokens.insert(apiToken(a.id), limit)),
      );
      expect(results.filter((r) => r === "inserted")).toHaveLength(3);
      expect(results.filter((r) => r === "limit_reached")).toHaveLength(7);
      expect(await tokens.listByAccount(a.id)).toHaveLength(3);

      const [oldest] = await tokens.listByAccount(a.id);
      if (!oldest) throw new Error("no token");
      await tokens.revoke(oldest.id, a.id, T0, "revoked");
      expect(await tokens.insert(apiToken(a.id), limit)).toBe("inserted");
      expect(await tokens.insert(apiToken(a.id), limit)).toBe("limit_reached");
      // At the expiry of a token, it no longer counts.
      const later = { maxActive: 3, at: addSeconds(T0, 30 * 86_400) };
      const parallel = await Promise.all(
        Array.from({ length: 6 }, () =>
          tokens.insert(apiToken(a.id, { expiresAt: addSeconds(T0, 60 * 86_400) }), later),
        ),
      );
      expect(parallel.filter((r) => r === "inserted")).toHaveLength(3);
    });

    it("api tokens: markUsed writes once per interval, also under concurrency, never after a revoke", async () => {
      const store = await factory();
      const tokens = store.apiTokens;
      if (!tokens) throw new Error("store has no apiTokens");
      const a = account();
      await store.accounts.insert(a);
      const t = apiToken(a.id);
      await tokens.insert(t, { maxActive: 5, at: T0 });
      const at = addSeconds(T0, 10);
      const writes = await Promise.all(
        Array.from({ length: 6 }, () => tokens.markUsed(t.id, at, addSeconds(at, -3600))),
      );
      expect(writes.filter(Boolean)).toHaveLength(1);
      const lastUsed = async () => (await tokens.findByDigests([t.digest]))[0]?.record.lastUsedAt;
      expect(await lastUsed()).toEqual(at);
      const soon = addSeconds(at, 3599);
      expect(await tokens.markUsed(t.id, soon, addSeconds(soon, -3600))).toBe(false);
      const due = addSeconds(at, 3600);
      expect(await tokens.markUsed(t.id, due, addSeconds(due, -3600))).toBe(true);
      expect(await lastUsed()).toEqual(due);
      await tokens.revoke(t.id, a.id, due, "revoked");
      const after = addSeconds(due, 7200);
      expect(await tokens.markUsed(t.id, after, addSeconds(after, -3600))).toBe(false);
      expect(await tokens.markUsed(uid("none"), after, after)).toBe(false);
    });

    it("agents: insert results, lookups with the account status, bounded list, revoke, delete", async () => {
      const store = await factory();
      const agents = store.agents;
      if (!agents) throw new Error("store has no agents");
      const a = account();
      const b = account();
      await store.accounts.insert(a);
      await store.accounts.insert(b);
      const limit = { maxActive: 5, at: T0 };
      const first = agentRecord(a.id, { scopes: ["z:last", "a:first"], ref: "grant-1" });
      expect(await agents.insert(first, limit)).toBe("inserted");
      expect(await agents.insert(agentRecord(b.id, { id: first.id }), limit)).toBe("id_taken");
      expect(await agents.insert(agentRecord(b.id, { digest: first.digest }), limit)).toBe(
        "digest_taken",
      );
      expect(await agents.insert(agentRecord(uid("none")), limit)).toBe("account_inactive");
      const legacy = agentRecord(a.id, {
        id: `agent:${uid("x")}`,
        digestAlgorithm: "sha256",
        source: "import",
        createdBySessionId: null,
        createdAt: addSeconds(T0, 1),
        lastUsedAt: addSeconds(T0, 1),
      });
      expect(await agents.insert(legacy, limit)).toBe("inserted");

      // Scopes keep their order; one read returns both digests with the account status.
      expect(await agents.findByDigests([first.digest])).toEqual([
        { record: first, accountStatus: "active" },
      ]);
      const both = await agents.findByDigests([first.digest, legacy.digest]);
      expect(both.map((l) => l.record.id).toSorted()).toEqual([first.id, legacy.id].toSorted());
      expect(both.find((l) => l.record.id === legacy.id)?.record).toEqual(legacy);
      expect(await agents.findByDigests([uid("none")])).toEqual([]);
      expect(await agents.findByDigests([])).toEqual([]);
      expect(await agents.findById(legacy.id)).toEqual(legacy);
      expect(await agents.findById(uid("none"))).toBeNull();
      const live = { at: T0, includeEnded: false, limit: 10 };
      expect((await agents.listByAccount(a.id, live)).map((g) => g.id)).toEqual([
        first.id,
        legacy.id,
      ]);
      expect((await agents.listByAccount(a.id, { ...live, limit: 1 })).map((g) => g.id)).toEqual([
        first.id,
      ]);
      expect(await agents.listByAccount(b.id, live)).toEqual([]);

      await store.accounts.setStatus(a.id, "disabled");
      expect((await agents.findByDigests([first.digest]))[0]?.accountStatus).toBe("disabled");
      expect(await agents.insert(agentRecord(a.id), limit)).toBe("account_inactive");
      await store.accounts.setStatus(a.id, "active");

      // Revocation is scoped to the account and happens once; a revoked agent is still found.
      expect(await agents.revoke(first.id, b.id, T0, "revoked_by_principal")).toBe(false);
      expect(await agents.revoke(first.id, a.id, addSeconds(T0, 5), "revoked_by_principal")).toBe(
        true,
      );
      expect(await agents.revoke(first.id, a.id, T0, "revoked_by_principal")).toBe(false);
      const revoked = await agents.findById(first.id);
      expect(revoked?.revokedAt).toEqual(addSeconds(T0, 5));
      expect(revoked?.revokeReason).toBe("revoked_by_principal");
      expect((await agents.listByAccount(a.id, live)).map((g) => g.id)).toEqual([legacy.id]);
      expect(
        (await agents.listByAccount(a.id, { ...live, includeEnded: true })).map((g) => g.id),
      ).toEqual([first.id, legacy.id]);
      // An agent past its expiry is not live, and lists only with includeEnded.
      const late = { ...live, at: addSeconds(T0, 31 * 86_400) };
      expect(await agents.listByAccount(a.id, late)).toEqual([]);

      const third = agentRecord(a.id, { createdAt: addSeconds(T0, 2) });
      await agents.insert(third, limit);
      expect((await agents.revokeAllForAccount(a.id, T0, "revoked_all")).toSorted()).toEqual(
        [legacy.id, third.id].toSorted(),
      );
      expect(await agents.revokeAllForAccount(a.id, T0, "revoked_all")).toEqual([]);
      expect(await agents.listByAccount(a.id, live)).toEqual([]);

      expect(await agents.delete(third.id, b.id)).toBe(false);
      expect(await agents.delete(third.id, a.id)).toBe(true);
      expect(await agents.delete(third.id, a.id)).toBe(false);
      expect(await agents.findByDigests([third.digest])).toEqual([]);
      // A deleted id and digest can be inserted again.
      expect(await agents.insert(agentRecord(b.id, { digest: third.digest }), limit)).toBe(
        "inserted",
      );
      expect(await agents.insert(agentRecord(b.id, { id: third.id }), limit)).toBe("inserted");
    });

    it("agents: the live limit holds under concurrency; revoked and expired do not count", async () => {
      const store = await factory();
      const agents = store.agents;
      if (!agents) throw new Error("store has no agents");
      const a = account();
      await store.accounts.insert(a);
      const limit = { maxActive: 20, at: T0 };
      const results = await Promise.all(
        Array.from({ length: 30 }, () => agents.insert(agentRecord(a.id), limit)),
      );
      expect(results.filter((r) => r === "inserted")).toHaveLength(20);
      expect(results.filter((r) => r === "limit_reached")).toHaveLength(10);
      const live = { at: T0, includeEnded: false, limit: 100 };
      expect(await agents.listByAccount(a.id, live)).toHaveLength(20);

      const [oldest] = await agents.listByAccount(a.id, live);
      if (!oldest) throw new Error("no agent");
      await agents.revoke(oldest.id, a.id, T0, "revoked_by_principal");
      expect(await agents.insert(agentRecord(a.id), limit)).toBe("inserted");
      expect(await agents.insert(agentRecord(a.id), limit)).toBe("limit_reached");
      // At the expiry of an agent, it no longer counts.
      const later = { maxActive: 20, at: addSeconds(T0, 30 * 86_400) };
      const parallel = await Promise.all(
        Array.from({ length: 25 }, () =>
          agents.insert(agentRecord(a.id, { expiresAt: addSeconds(T0, 60 * 86_400) }), later),
        ),
      );
      expect(parallel.filter((r) => r === "inserted")).toHaveLength(20);
    });

    it("agents: insert checks the creating session in the same step as the insert", async () => {
      const store = await factory();
      const agents = store.agents;
      if (!agents) throw new Error("store has no agents");
      const a = account();
      const b = account();
      await store.accounts.insert(a);
      await store.accounts.insert(b);
      const limit = { maxActive: 50, at: T0 };
      const live = session(a.id);
      await store.sessions.insert(live);
      const ok = agentRecord(a.id, { createdBySessionId: live.id });
      expect(await agents.insert(ok, limit)).toBe("inserted");
      expect(await agents.findById(ok.id)).toEqual(ok);

      // Revoked, missing, of another account, or past its absolute expiry: nothing is stored.
      const revoked = session(a.id);
      await store.sessions.insert(revoked);
      await store.sessions.revoke(revoked.id, T0, "test");
      const ofB = session(b.id);
      await store.sessions.insert(ofB);
      const ending = session(a.id, { absoluteExpiresAt: addSeconds(T0, 60) });
      await store.sessions.insert(ending);
      const refused = [
        { sessionId: revoked.id, at: T0 },
        { sessionId: uid("missing"), at: T0 },
        { sessionId: ofB.id, at: T0 },
        { sessionId: ending.id, at: addSeconds(T0, 60) },
      ];
      for (const { sessionId, at } of refused) {
        const agent = agentRecord(a.id, { createdBySessionId: sessionId });
        expect(await agents.insert(agent, { maxActive: 50, at })).toBe("session_ended");
        expect(await agents.findById(agent.id)).toBeNull();
      }
      expect(
        await agents.insert(agentRecord(a.id, { createdBySessionId: ending.id }), {
          maxActive: 50,
          at: addSeconds(T0, 59),
        }),
      ).toBe("inserted");

      // Sign-out everywhere during inserts: sessions first, then agents. Each insert either
      // answers session_ended or is stored before the session revoke and then revoked.
      const racing = session(a.id);
      await store.sessions.insert(racing);
      const inFlight = Array.from({ length: 10 }, () =>
        agents.insert(agentRecord(a.id, { createdBySessionId: racing.id }), limit),
      );
      const signOut = (async () => {
        await store.sessions.revokeAllForAccount(a.id, T0, "revoked_all");
        await agents.revokeAllForAccount(a.id, T0, "revoked_all");
      })();
      const [results] = await Promise.all([Promise.all(inFlight), signOut]);
      expect(results.every((r) => r === "inserted" || r === "session_ended")).toBe(true);
      expect(await agents.listByAccount(a.id, { at: T0, includeEnded: false, limit: 100 })).toEqual(
        [],
      );
      expect(await agents.insert(agentRecord(a.id, { createdBySessionId: racing.id }), limit)).toBe(
        "session_ended",
      );
    });

    it("agents: markUsed once per interval; replaceDigest is compare-and-set, live agents only", async () => {
      const store = await factory();
      const agents = store.agents;
      if (!agents) throw new Error("store has no agents");
      const a = account();
      const b = account();
      await store.accounts.insert(a);
      await store.accounts.insert(b);
      const g = agentRecord(a.id);
      await agents.insert(g, { maxActive: 5, at: T0 });
      const at = addSeconds(T0, 10);
      const writes = await Promise.all(
        Array.from({ length: 6 }, () => agents.markUsed(g.id, at, addSeconds(at, -3600))),
      );
      expect(writes.filter(Boolean)).toHaveLength(1);
      expect((await agents.findById(g.id))?.lastUsedAt).toEqual(at);
      const soon = addSeconds(at, 3599);
      expect(await agents.markUsed(g.id, soon, addSeconds(soon, -3600))).toBe(false);

      const nexts = Array.from({ length: 10 }, () => uid("next"));
      const swaps = await Promise.all(
        nexts.map((digest) =>
          agents.replaceDigest(g.id, a.id, g.digest, { digest, digestAlgorithm: "hmac-sha256" }),
        ),
      );
      expect(swaps.filter(Boolean)).toHaveLength(1);
      const winner = nexts[swaps.indexOf(true)];
      if (!winner) throw new Error("no winner");
      expect((await agents.findById(g.id))?.digest).toBe(winner);
      expect(await agents.findByDigests([g.digest])).toEqual([]);
      expect(
        await agents.replaceDigest(g.id, b.id, winner, {
          digest: uid("x"),
          digestAlgorithm: "hmac-sha256",
        }),
      ).toBe(false);
      // The algorithm moves with the digest (a rotation of an imported legacy digest).
      expect(
        await agents.replaceDigest(g.id, a.id, winner, {
          digest: g.digest,
          digestAlgorithm: "sha256",
        }),
      ).toBe(true);
      expect(await agents.findById(g.id)).toMatchObject({
        digest: g.digest,
        digestAlgorithm: "sha256",
      });
      await agents.revoke(g.id, a.id, at, "revoked_by_principal");
      expect(
        await agents.replaceDigest(g.id, a.id, g.digest, {
          digest: uid("x"),
          digestAlgorithm: "hmac-sha256",
        }),
      ).toBe(false);
      const after = addSeconds(at, 7200);
      expect(await agents.markUsed(g.id, after, addSeconds(after, -3600))).toBe(false);
      expect(await agents.markUsed(uid("none"), after, after)).toBe(false);
    });

    it("agents: purge deletes only ended agents, at most limit per call", async () => {
      const store = await factory();
      const agents = store.agents;
      if (!agents) throw new Error("store has no agents");
      // A database store is shared by the cases of this file: purge the rows of earlier cases
      // first, so the counts below see only this case's rows.
      while ((await agents.purge({ before: addSeconds(T0, 10_000 * 86_400), limit: 1000 })) > 0) {
        // Repeat until nothing is left.
      }
      const a = account();
      await store.accounts.insert(a);
      const limit = { maxActive: 10, at: T0 };
      const liveOne = agentRecord(a.id, { expiresAt: addSeconds(T0, 100 * 86_400) });
      const expired = [1, 2, 3].map((i) =>
        agentRecord(a.id, { expiresAt: addSeconds(T0, i * 86_400) }),
      );
      const revokedLate = agentRecord(a.id, { expiresAt: addSeconds(T0, 100 * 86_400) });
      const revokedEarly = agentRecord(a.id, { expiresAt: addSeconds(T0, 100 * 86_400) });
      for (const g of [liveOne, ...expired, revokedLate, revokedEarly]) {
        expect(await agents.insert(g, limit)).toBe("inserted");
      }
      await agents.revoke(revokedEarly.id, a.id, addSeconds(T0, 86_400), "revoked_by_principal");
      await agents.revoke(revokedLate.id, a.id, addSeconds(T0, 50 * 86_400), "revoked_all");
      const before = addSeconds(T0, 10 * 86_400);
      expect(await agents.purge({ before, limit: 2 })).toBe(2);
      expect(await agents.purge({ before, limit: 10 })).toBe(2);
      expect(await agents.purge({ before, limit: 10 })).toBe(0);
      const left = await agents.listByAccount(a.id, { at: T0, includeEnded: true, limit: 10 });
      expect(left.map((g) => g.id).toSorted()).toEqual([liveOne.id, revokedLate.id].toSorted());
    });

    it("oauth clients: unique id, lists keep order, last use once per interval, secret compare-and-set", async () => {
      const { oauth, client } = await oauthFixture();
      expect(await oauth.insertClient({ ...oauthClient(), id: client.id })).toBe("id_taken");
      expect(await oauth.findClient(client.id)).toEqual(client);
      expect(await oauth.findClient(uid("none"))).toBeNull();
      const pub = oauthClient({
        secretDigest: null,
        secretDigestAlgorithm: null,
        authMethod: "none",
        name: null,
        source: "import",
        redirectUris: ["https://z.example.com/cb", "https://a.example.com/cb"],
      });
      expect(await oauth.insertClient(pub)).toBe("inserted");
      expect(await oauth.findClient(pub.id)).toEqual(pub);

      const at = addSeconds(T0, 10);
      const writes = await Promise.all(
        Array.from({ length: 6 }, () =>
          oauth.markClientUsed(client.id, at, addSeconds(at, -86_400)),
        ),
      );
      expect(writes.filter(Boolean)).toHaveLength(1);
      expect((await oauth.findClient(client.id))?.lastUsedAt).toEqual(at);
      const soon = addSeconds(at, 3600);
      expect(await oauth.markClientUsed(client.id, soon, addSeconds(soon, -86_400))).toBe(false);
      expect(await oauth.markClientUsed(uid("none"), soon, soon)).toBe(false);

      const legacy = oauthClient({ secretDigestAlgorithm: "sha256", source: "import" });
      await oauth.insertClient(legacy);
      const keyed = uid("keyed");
      const upgrades = await Promise.all(
        Array.from({ length: 4 }, () =>
          oauth.upgradeClientSecret(legacy.id, legacy.secretDigest ?? "", keyed),
        ),
      );
      expect(upgrades.filter(Boolean)).toHaveLength(1);
      const upgraded = await oauth.findClient(legacy.id);
      expect(upgraded?.secretDigest).toBe(keyed);
      expect(upgraded?.secretDigestAlgorithm).toBe("hmac-sha256");
      expect(await oauth.upgradeClientSecret(legacy.id, legacy.secretDigest ?? "", uid("x"))).toBe(
        false,
      );
    });

    it("window counts: each key stops at its max and a refusal keeps earlier counts", async () => {
      const counts = (await factory()).windowCounts;
      const windowStart = T0;
      const narrow = { key: uid("narrow"), windowStart, max: 2 };
      const wide = { key: uid("wide"), windowStart, max: 3 };
      expect(await counts.reserve([narrow, wide])).toBe("reserved");
      expect(await counts.reserve([narrow, wide])).toBe("reserved");
      // The narrow key refuses first, so the wide key is not counted.
      expect(await counts.reserve([narrow, wide])).toEqual({ limitReached: narrow.key });
      const other = { key: uid("narrow"), windowStart, max: 2 };
      expect(await counts.reserve([other, wide])).toBe("reserved");
      // The wide key refuses; the earlier key keeps its count.
      expect(await counts.reserve([other, wide])).toEqual({ limitReached: wide.key });
      expect(await counts.reserve([other, wide])).toEqual({ limitReached: other.key });
    });

    it("window counts: concurrent reserves never pass max", async () => {
      const counts = (await factory()).windowCounts;
      const burst = { key: uid("burst"), windowStart: T0, max: 5 };
      const results = await Promise.all(Array.from({ length: 20 }, () => counts.reserve([burst])));
      expect(results.filter((r) => r === "reserved")).toHaveLength(5);
      expect(results.filter((r) => r !== "reserved")).toHaveLength(15);
    });

    it("window counts: a new window starts again at one", async () => {
      const counts = (await factory()).windowCounts;
      const key = uid("client");
      expect(await counts.reserve([{ key, windowStart: T0, max: 1 }])).toBe("reserved");
      expect(await counts.reserve([{ key, windowStart: T0, max: 1 }])).toEqual({
        limitReached: key,
      });
      const next = addSeconds(T0, 900);
      expect(await counts.reserve([{ key, windowStart: next, max: 2 }])).toBe("reserved");
      expect(await counts.reserve([{ key, windowStart: next, max: 2 }])).toBe("reserved");
      expect(await counts.reserve([{ key, windowStart: next, max: 2 }])).toEqual({
        limitReached: key,
      });
    });

    it("window counts: an older windowStart counts in the stored window", async () => {
      const counts = (await factory()).windowCounts;
      const key = uid("client");
      const current = addSeconds(T0, 900);
      expect(await counts.reserve([{ key, windowStart: current, max: 2 }])).toBe("reserved");
      // An instance with a slow clock still computes the previous window.
      expect(await counts.reserve([{ key, windowStart: T0, max: 2 }])).toBe("reserved");
      expect(await counts.reserve([{ key, windowStart: T0, max: 2 }])).toEqual({
        limitReached: key,
      });
      expect(await counts.reserve([{ key, windowStart: current, max: 2 }])).toEqual({
        limitReached: key,
      });
    });

    it("window counts: get reads without counting, reset deletes one key", async () => {
      const counts = (await factory()).windowCounts;
      const key = uid("budget");
      const neighbour = `${key}x`;
      expect(await counts.get(key)).toBeNull();
      for (const k of [key, key, neighbour]) {
        expect(await counts.reserve([{ key: k, windowStart: T0, max: 3 }])).toBe("reserved");
      }
      expect(await counts.get(key)).toEqual({ windowStart: T0, count: 2 });
      expect(await counts.get(key)).toEqual({ windowStart: T0, count: 2 });
      await counts.reset(key);
      await counts.reset(uid("never-stored"));
      expect(await counts.get(key)).toBeNull();
      expect(await counts.get(neighbour)).toEqual({ windowStart: T0, count: 1 });
      // A reset key starts again at one.
      expect(await counts.reserve([{ key, windowStart: T0, max: 1 }])).toBe("reserved");
      expect(await counts.get(key)).toEqual({ windowStart: T0, count: 1 });
    });

    it("window counts: at max - 1, of many concurrent reserves exactly one passes", async () => {
      const counts = (await factory()).windowCounts;
      const budget = { key: uid("budget"), windowStart: T0, max: 20 };
      for (let i = 0; i < budget.max - 1; i += 1) {
        expect(await counts.reserve([budget])).toBe("reserved");
      }
      const results = await Promise.all(Array.from({ length: 10 }, () => counts.reserve([budget])));
      expect(results.filter((r) => r === "reserved")).toHaveLength(1);
      expect(await counts.get(budget.key)).toEqual({ windowStart: T0, count: budget.max });
    });

    it("window counts: purge deletes old windows up to its limit, not a running one", async () => {
      const counts = (await factory()).windowCounts;
      const old = [uid("old"), uid("old"), uid("old")];
      for (const key of old) {
        expect(await counts.reserve([{ key, windowStart: T0, max: 1 }])).toBe("reserved");
      }
      const running = uid("running");
      const runningStart = addSeconds(T0, 7200);
      expect(await counts.reserve([{ key: running, windowStart: runningStart, max: 1 }])).toBe(
        "reserved",
      );
      const before = addSeconds(T0, 3600);
      expect(await counts.purge({ before, limit: 2 })).toBe(2);
      expect(await counts.purge({ before, limit: 1000 })).toBeGreaterThanOrEqual(1);
      expect(await counts.purge({ before, limit: 1000 })).toBe(0);
      // A deleted window starts again; the running window keeps its count.
      for (const key of old) {
        expect(await counts.reserve([{ key, windowStart: T0, max: 1 }])).toBe("reserved");
      }
      expect(await counts.reserve([{ key: running, windowStart: runningStart, max: 1 }])).toEqual({
        limitReached: running,
      });
    });

    describe("invitations", () => {
      it("one open invitation per address and ref, and a round trip", async () => {
        const invitations = invitationsOf(await factory());
        const first = invitation({ ref: "team-1", displayName: "Ada" });
        expect(await invitations.insert(first, T0)).toEqual({
          status: "inserted",
          replacedId: null,
        });
        expect(await invitations.findById(first.id)).toEqual(first);
        const same = invitation({
          email: first.email,
          addressDigest: first.addressDigest,
          ref: "team-1",
        });
        expect(await invitations.insert(same, T0)).toEqual({ status: "already_open" });
        expect(await invitations.findById(same.id)).toBeNull();
        const otherRef = { ...same, id: uid("inv"), ref: "team-2" };
        expect(await invitations.insert(otherRef, T0)).toMatchObject({ status: "inserted" });
        const noRef = { ...same, id: uid("inv"), ref: null };
        expect(await invitations.insert(noRef, T0)).toMatchObject({ status: "inserted" });
        expect(await invitations.insert({ ...noRef, id: uid("inv") }, T0)).toEqual({
          status: "already_open",
        });
        expect(await invitations.findById(uid("inv"))).toBeNull();
      });

      it("an insert replaces an expired unended invitation of the same slot", async () => {
        const invitations = invitationsOf(await factory());
        const expired = invitation({ expiresAt: addSeconds(T0, 60) });
        expect(await invitations.insert(expired, T0)).toMatchObject({ status: "inserted" });
        const later = addSeconds(T0, 120);
        const next = invitation({
          email: expired.email,
          addressDigest: expired.addressDigest,
          createdAt: later,
          expiresAt: addSeconds(later, 600),
          lastSentAt: later,
        });
        expect(await invitations.insert(next, later)).toEqual({
          status: "inserted",
          replacedId: expired.id,
        });
        expect(await invitations.findById(expired.id)).toMatchObject({
          endedAt: later,
          endReason: "replaced",
        });
        expect(await invitations.findById(next.id)).toMatchObject({ endedAt: null });
      });

      it("concurrent inserts for one slot store exactly one", async () => {
        const invitations = invitationsOf(await factory());
        const base = invitation();
        const results = await Promise.all(
          Array.from({ length: 5 }, () =>
            invitations.insert({ ...base, id: uid("inv"), tokenDigest: uid("itok") }, T0),
          ),
        );
        expect(results.filter((r) => r.status === "inserted")).toHaveLength(1);
        expect(await invitations.listOpenByAddress(base.addressDigest, T0)).toHaveLength(1);
      });

      it("listOpenByAddress returns only open ones of the address, oldest first", async () => {
        const store = await factory();
        const invitations = invitationsOf(store);
        const base = invitation();
        const at = (seconds: number) => addSeconds(T0, seconds);
        const older = { ...base, ref: "b", createdAt: at(-20) };
        const newer = { ...base, id: uid("inv"), ref: "a", createdAt: at(-10) };
        const ended = { ...base, id: uid("inv"), ref: "c" };
        const expired = { ...base, id: uid("inv"), ref: "d", expiresAt: at(1) };
        const accepted = { ...base, id: uid("inv"), ref: "e" };
        for (const one of [newer, older, ended, expired, accepted]) {
          expect(await invitations.insert(one, T0)).toMatchObject({ status: "inserted" });
        }
        expect(await invitations.insert(invitation(), T0)).toMatchObject({ status: "inserted" });
        expect(await invitations.end(ended.id, T0, "revoked")).toBe(true);
        const a = account();
        await store.accounts.insert(a);
        expect(await invitations.accept(accepted.id, accepted.tokenDigest, a.id, T0)).toBe(true);
        const open = await invitations.listOpenByAddress(base.addressDigest, at(1));
        expect(open.map((i) => i.id)).toEqual([older.id, newer.id]);
      });

      it("list filters by ref and address, keeps ended ones only on request", async () => {
        const store = await factory();
        const invitations = invitationsOf(store);
        const ref = uid("ref");
        const first = invitation({ ref, createdAt: addSeconds(T0, -30) });
        const second = invitation({ ref, createdAt: addSeconds(T0, -20) });
        const third = invitation({ ref, createdAt: addSeconds(T0, -10) });
        const elsewhere = invitation({ ref: uid("ref") });
        for (const one of [third, first, second, elsewhere]) {
          expect(await invitations.insert(one, T0)).toMatchObject({ status: "inserted" });
        }
        expect(await invitations.end(second.id, T0, "revoked")).toBe(true);
        const list = (options: Partial<Parameters<typeof invitations.list>[0]>) =>
          invitations
            .list({ ref, addressDigest: null, at: T0, includeEnded: false, limit: 10, ...options })
            .then((rows) => rows.map((i) => i.id));
        expect(await list({})).toEqual([first.id, third.id]);
        expect(await list({ includeEnded: true })).toEqual([first.id, second.id, third.id]);
        expect(await list({ includeEnded: true, limit: 2 })).toEqual([first.id, second.id]);
        expect(await list({ addressDigest: third.addressDigest })).toEqual([third.id]);
        expect(await list({ ref: null, addressDigest: elsewhere.addressDigest })).toEqual([
          elsewhere.id,
        ]);
        expect(await list({ at: third.expiresAt })).toEqual([]);
      });

      it("replaceToken is a compare-and-set, also for an expired invitation", async () => {
        const store = await factory();
        const invitations = invitationsOf(store);
        const expired = invitation({ expiresAt: addSeconds(T0, 1) });
        expect(await invitations.insert(expired, T0)).toMatchObject({ status: "inserted" });
        const later = addSeconds(T0, 60);
        const next = {
          tokenDigest: uid("itok"),
          expiresAt: addSeconds(later, 600),
          lastSentAt: later,
        };
        const results = await Promise.all(
          Array.from({ length: 5 }, (_, i) =>
            invitations.replaceToken(expired.id, expired.tokenDigest, {
              ...next,
              tokenDigest: `${next.tokenDigest}-${i}`,
            }),
          ),
        );
        expect(results.filter(Boolean)).toHaveLength(1);
        const stored = await invitations.findById(expired.id);
        expect(stored?.tokenDigest.startsWith(next.tokenDigest)).toBe(true);
        expect(stored).toMatchObject({ expiresAt: next.expiresAt, lastSentAt: later });
        expect(await invitations.replaceToken(expired.id, expired.tokenDigest, next)).toBe(false);
        const ended = invitation();
        expect(await invitations.insert(ended, T0)).toMatchObject({ status: "inserted" });
        expect(await invitations.end(ended.id, T0, "revoked")).toBe(true);
        expect(await invitations.replaceToken(ended.id, ended.tokenDigest, next)).toBe(false);
      });

      it("accept needs the open invitation, its digest and an active account", async () => {
        const store = await factory();
        const invitations = invitationsOf(store);
        const a = account();
        await store.accounts.insert(a);
        const open = invitation({ expiresAt: addSeconds(T0, 60) });
        expect(await invitations.insert(open, T0)).toMatchObject({ status: "inserted" });
        expect(await invitations.accept(open.id, uid("itok"), a.id, T0)).toBe(false);
        expect(await invitations.accept(open.id, open.tokenDigest, a.id, addSeconds(T0, 60))).toBe(
          false,
        );
        expect(await invitations.accept(open.id, open.tokenDigest, uid("acc"), T0)).toBe(false);
        expect(await invitations.findById(open.id)).toMatchObject({ acceptedAt: null });
        expect(await invitations.accept(open.id, open.tokenDigest, a.id, T0)).toBe(true);
        expect(await invitations.findById(open.id)).toMatchObject({
          acceptedAt: T0,
          acceptedAccountId: a.id,
        });
        expect(await invitations.accept(open.id, open.tokenDigest, a.id, T0)).toBe(false);
        expect(await invitations.end(open.id, T0, "revoked")).toBe(false);
      });

      it("accept refuses a disabled account and leaves the invitation open", async () => {
        const store = await factory();
        const invitations = invitationsOf(store);
        const a = account();
        await store.accounts.insert(a);
        await store.accounts.setStatus(a.id, "disabled");
        const open = invitation();
        expect(await invitations.insert(open, T0)).toMatchObject({ status: "inserted" });
        expect(await invitations.accept(open.id, open.tokenDigest, a.id, T0)).toBe(false);
        expect(await invitations.findById(open.id)).toMatchObject({
          acceptedAt: null,
          endedAt: null,
        });
      });

      it("of concurrent accepts of one invitation exactly one wins", async () => {
        const store = await factory();
        const invitations = invitationsOf(store);
        const accounts = [account(), account(), account(), account()];
        for (const a of accounts) await store.accounts.insert(a);
        const open = invitation();
        expect(await invitations.insert(open, T0)).toMatchObject({ status: "inserted" });
        const results = await Promise.all(
          accounts.map((a) => invitations.accept(open.id, open.tokenDigest, a.id, T0)),
        );
        expect(results.filter(Boolean)).toHaveLength(1);
        const winner = accounts[results.indexOf(true)];
        expect((await invitations.findById(open.id))?.acceptedAccountId).toBe(winner?.id);
      });

      it("an accepted or ended invitation is not ended again", async () => {
        const invitations = invitationsOf(await factory());
        const open = invitation();
        expect(await invitations.insert(open, T0)).toMatchObject({ status: "inserted" });
        const results = await Promise.all([
          invitations.end(open.id, T0, "revoked"),
          invitations.end(open.id, T0, "account_disabled"),
        ]);
        expect(results.filter(Boolean)).toHaveLength(1);
        const stored = await invitations.findById(open.id);
        expect(stored?.endedAt).toEqual(T0);
        expect(stored?.endReason).toBe(results[0] ? "revoked" : "account_disabled");
        expect(await invitations.end(uid("inv"), T0, "revoked")).toBe(false);
      });

      it("insertInvitedAccount with a required invitation accepts only that one", async () => {
        const store = await factory();
        const invitations = invitationsOf(store);
        const required = invitation({ ref: "one" });
        const sibling = invitation({
          email: required.email,
          addressDigest: required.addressDigest,
          ref: "two",
        });
        expect(await invitations.insert(required, T0)).toMatchObject({ status: "inserted" });
        expect(await invitations.insert(sibling, T0)).toMatchObject({ status: "inserted" });
        const a = account(required.email);
        const result = await invitations.insertInvitedAccount(a, T0, {
          id: required.id,
          tokenDigest: required.tokenDigest,
        });
        expect(result).toEqual({
          status: "inserted",
          invitation: { ...required, acceptedAt: T0, acceptedAccountId: a.id },
        });
        expect(await store.accounts.findByEmail(a.email)).toMatchObject({ id: a.id });
        expect(await invitations.findById(sibling.id)).toMatchObject({ acceptedAt: null });
      });

      it("insertInvitedAccount with a required invitation writes nothing on a miss", async () => {
        const store = await factory();
        const invitations = invitationsOf(store);
        const required = invitation({ expiresAt: addSeconds(T0, 60) });
        expect(await invitations.insert(required, T0)).toMatchObject({ status: "inserted" });
        const ref = { id: required.id, tokenDigest: required.tokenDigest };
        const miss = async (a: ReturnType<typeof account>, at: Date, r: typeof ref) => {
          expect(await invitations.insertInvitedAccount(a, at, r)).toEqual({
            status: "unavailable",
          });
          expect(await store.accounts.findById(a.id)).toBeNull();
        };
        await miss(account(required.email), T0, { ...ref, tokenDigest: uid("itok") });
        await miss(account(), T0, ref);
        await miss(account(required.email), addSeconds(T0, 60), ref);
        await miss(account(required.email), T0, { ...ref, id: uid("inv") });
        const holder = account(required.email);
        await store.accounts.insert(holder);
        const taken = account(required.email);
        expect(await invitations.insertInvitedAccount(taken, T0, ref)).toEqual({
          status: "email_taken",
        });
        expect(await store.accounts.findById(taken.id)).toBeNull();
        expect(await invitations.findById(required.id)).toMatchObject({ acceptedAt: null });
      });

      it("insertInvitedAccount without a required invitation needs an open one", async () => {
        const store = await factory();
        const invitations = invitationsOf(store);
        const stray = account();
        expect(await invitations.insertInvitedAccount(stray, T0, null)).toEqual({
          status: "not_invited",
        });
        expect(await store.accounts.findById(stray.id)).toBeNull();
        const open = invitation();
        expect(await invitations.insert(open, T0)).toMatchObject({ status: "inserted" });
        const late = account(open.email);
        expect(await invitations.insertInvitedAccount(late, open.expiresAt, null)).toEqual({
          status: "not_invited",
        });
        const first = account(open.email);
        expect(await invitations.insertInvitedAccount(first, T0, null)).toEqual({
          status: "inserted",
          invitation: null,
        });
        expect(await invitations.findById(open.id)).toMatchObject({ acceptedAt: null });
        const second = account(open.email);
        expect(await invitations.insertInvitedAccount(second, T0, null)).toEqual({
          status: "email_taken",
        });
      });

      it("concurrent insertInvitedAccount calls for one address create one account", async () => {
        const store = await factory();
        const invitations = invitationsOf(store);
        const open = invitation();
        expect(await invitations.insert(open, T0)).toMatchObject({ status: "inserted" });
        const results = await Promise.all(
          Array.from({ length: 5 }, (_, i) =>
            invitations.insertInvitedAccount(
              account(open.email),
              T0,
              i % 2 === 0 ? { id: open.id, tokenDigest: open.tokenDigest } : null,
            ),
          ),
        );
        expect(results.filter((r) => r.status === "inserted")).toHaveLength(1);
        const created = await store.accounts.findByEmail(open.email);
        const stored = await invitations.findById(open.id);
        expect(
          stored?.acceptedAccountId === null || stored?.acceptedAccountId === created?.id,
        ).toBe(true);
      });

      it(
        "insertInvitedAccount without a required invitation and a concurrent end never " +
          "creates the account after a committed end",
        async () => {
          const store = await factory();
          const invitations = invitationsOf(store);
          const ended = invitation();
          expect(await invitations.insert(ended, T0)).toMatchObject({ status: "inserted" });
          expect(await invitations.end(ended.id, T0, "revoked")).toBe(true);
          const afterEnd = account(ended.email);
          expect(await invitations.insertInvitedAccount(afterEnd, T0, null)).toEqual({
            status: "not_invited",
          });
          expect(await store.accounts.findById(afterEnd.id)).toBeNull();
          for (let round = 0; round < 8; round += 1) {
            const open = invitation();
            expect(await invitations.insert(open, T0)).toMatchObject({ status: "inserted" });
            const candidate = account(open.email);
            const [wasEnded, result] = await Promise.all([
              invitations.end(open.id, T0, "revoked"),
              invitations.insertInvitedAccount(candidate, T0, null),
            ]);
            expect(wasEnded).toBe(true);
            const created = await store.accounts.findById(candidate.id);
            expect(created !== null).toBe(result.status === "inserted");
            if (result.status !== "inserted") {
              expect(result).toEqual({ status: "not_invited" });
              const later = account(open.email);
              expect(await invitations.insertInvitedAccount(later, T0, null)).toEqual({
                status: "not_invited",
              });
            }
          }
        },
      );

      it("purge deletes accepted, ended and expired ones up to its limit", async () => {
        const store = await factory();
        const invitations = invitationsOf(store);
        const a = account();
        await store.accounts.insert(a);
        const accepted = invitation();
        const ended = invitation();
        const expired = invitation({ expiresAt: addSeconds(T0, 60) });
        const open = invitation({ expiresAt: addSeconds(T0, 86_400) });
        for (const one of [accepted, ended, expired, open]) {
          expect(await invitations.insert(one, T0)).toMatchObject({ status: "inserted" });
        }
        expect(await invitations.accept(accepted.id, accepted.tokenDigest, a.id, T0)).toBe(true);
        expect(await invitations.end(ended.id, T0, "revoked")).toBe(true);
        const before = addSeconds(T0, 3600);
        expect(await invitations.purge({ before, limit: 1 })).toBe(1);
        while ((await invitations.purge({ before, limit: 1000 })) > 0) {
          // Other tests of a shared database leave rows that the purge also deletes.
        }
        for (const gone of [accepted, ended, expired]) {
          expect(await invitations.findById(gone.id)).toBeNull();
        }
        expect(await invitations.findById(open.id)).toMatchObject({ id: open.id });
      });
    });

    it("oauth registration counts: each key stops at its max, in order, also under concurrency", async () => {
      const { oauth } = await oauthFixture();
      const day = new Date("2030-01-01T00:00:00.000Z");
      const address = uid("address");
      const deployment = uid("deployment");
      const keys = [
        { key: address, max: 2 },
        { key: deployment, max: 3 },
      ];
      expect(await oauth.reserveRegistration({ keys, windowStart: day })).toBe("reserved");
      expect(await oauth.reserveRegistration({ keys, windowStart: day })).toBe("reserved");
      // The address refuses first, so the deployment key is not counted.
      expect(await oauth.reserveRegistration({ keys, windowStart: day })).toEqual({
        limitReached: address,
      });
      const other = { key: uid("address"), max: 2 };
      expect(
        await oauth.reserveRegistration({ keys: [other, keys[1] ?? other], windowStart: day }),
      ).toBe("reserved");
      // The deployment refuses; the earlier key keeps its count (counts high, never low).
      expect(
        await oauth.reserveRegistration({ keys: [other, keys[1] ?? other], windowStart: day }),
      ).toEqual({ limitReached: deployment });
      expect(
        await oauth.reserveRegistration({ keys: [other, keys[1] ?? other], windowStart: day }),
      ).toEqual({ limitReached: other.key });
      // A new window starts at zero.
      const next = new Date("2030-01-02T00:00:00.000Z");
      expect(await oauth.reserveRegistration({ keys, windowStart: next })).toBe("reserved");

      const burst = { key: uid("burst"), max: 5 };
      const results = await Promise.all(
        Array.from({ length: 20 }, () =>
          oauth.reserveRegistration({ keys: [burst], windowStart: day }),
        ),
      );
      expect(results.filter((r) => r === "reserved")).toHaveLength(5);
      expect(results.filter((r) => r !== "reserved")).toHaveLength(15);
    });

    it("oauth codes: consumed once, also under concurrency; the grant of a code ends by it", async () => {
      const { oauth, accountId, client } = await oauthFixture();
      const code = oauthCode(client.id, accountId, { scopes: ["z:last", "a:first"] });
      await oauth.insertCode(code);
      const consumed = await Promise.all(
        Array.from({ length: 10 }, () => oauth.consumeCode(code.digest)),
      );
      expect(consumed.filter((c) => c !== null)).toEqual([code]);
      expect(await oauth.consumeCode(code.digest)).toBeNull();
      // The flag round-trips both ways, not only true.
      const implicit = oauthCode(client.id, accountId, { redirectUriExplicit: false });
      await oauth.insertCode(implicit);
      expect(await oauth.consumeCode(implicit.digest)).toEqual(implicit);

      const grant = oauthGrant(accountId, client.id, { codeDigest: code.digest });
      const token = oauthAccessToken(grant.id);
      expect(await oauth.insertGrant(grant, token, { maxOtherGrants: 10, at: T0 })).toEqual({
        status: "inserted",
        replaced: null,
      });
      const ended = await Promise.all(
        Array.from({ length: 4 }, () => oauth.endGrantByCode(code.digest, T0)),
      );
      expect(ended.filter((g) => g !== null)).toEqual([grant]);
      expect(await oauth.findGrant(grant.id)).toBeNull();
      expect(await oauth.findAccessToken(token.digest)).toBeNull();
    });

    it("oauth grants: insert with its first token, one per account and client, joined lookups", async () => {
      const { store, oauth, accountId, client } = await oauthFixture();
      const limit = { maxOtherGrants: 10, at: T0 };
      const first = oauthGrant(accountId, client.id, { scopes: ["z:last", "a:first"] });
      const firstToken = oauthAccessToken(first.id, { scopes: ["z:last"] });
      expect(await oauth.insertGrant(first, firstToken, limit)).toEqual({
        status: "inserted",
        replaced: null,
      });
      expect(await oauth.findGrant(first.id)).toEqual({ grant: first, accountStatus: "active" });
      expect(await oauth.findGrantByRefreshRef(first.refreshRefDigest ?? "")).toEqual({
        grant: first,
        accountStatus: "active",
      });
      expect(await oauth.findGrantByRefreshRef(uid("none"))).toBeNull();
      expect(await oauth.findAccessToken(firstToken.digest)).toEqual({
        token: firstToken,
        grant: first,
        accountStatus: "active",
      });
      expect(await oauth.findAccessToken(uid("none"))).toBeNull();

      // A second grant of the same client replaces the first, and the first's tokens go.
      const second = oauthGrant(accountId, client.id, { createdAt: addSeconds(T0, 5) });
      const secondToken = oauthAccessToken(second.id);
      expect(await oauth.insertGrant(second, secondToken, limit)).toEqual({
        status: "inserted",
        replaced: first,
      });
      expect(await oauth.findGrant(first.id)).toBeNull();
      expect(await oauth.findAccessToken(firstToken.digest)).toBeNull();
      expect((await oauth.listGrants(accountId, T0)).map((g) => g.id)).toEqual([second.id]);

      // A grant without a refresh token, and the account status in every joined read.
      const other = oauthClient();
      await oauth.insertClient(other);
      const bare = oauthGrant(accountId, other.id, {
        refreshRefDigest: null,
        refreshDigest: null,
        refreshDigestAlgorithm: null,
        refreshExpiresAt: null,
        createdAt: addSeconds(T0, 9),
      });
      await oauth.insertGrant(bare, oauthAccessToken(bare.id), limit);
      expect((await oauth.findGrant(bare.id))?.grant).toEqual(bare);
      await store.accounts.setStatus(accountId, "disabled");
      expect((await oauth.findGrant(second.id))?.accountStatus).toBe("disabled");
      expect((await oauth.findAccessToken(secondToken.digest))?.accountStatus).toBe("disabled");
      expect(
        (await oauth.findGrantByRefreshRef(second.refreshRefDigest ?? ""))?.accountStatus,
      ).toBe("disabled");
      // A disabled account gets no grant, and its grant of this client stays.
      expect(
        await oauth.insertGrant(
          oauthGrant(accountId, client.id),
          oauthAccessToken(uid("g")),
          limit,
        ),
      ).toEqual({ status: "account_inactive" });
      expect(
        await oauth.insertGrant(
          oauthGrant(uid("none"), client.id),
          oauthAccessToken(uid("g")),
          limit,
        ),
      ).toEqual({ status: "account_inactive" });
      expect(await oauth.findGrant(second.id)).not.toBeNull();
    });

    it("oauth grants: the cap counts live grants of other clients, also under concurrency", async () => {
      const { oauth, accountId } = await oauthFixture();
      const clients = Array.from({ length: 20 }, () => oauthClient());
      for (const c of clients) await oauth.insertClient(c);
      const limit = { maxOtherGrants: 10, at: T0 };
      const results = await Promise.all(
        clients.map((c) => {
          const grant = oauthGrant(accountId, c.id);
          return oauth.insertGrant(grant, oauthAccessToken(grant.id), limit);
        }),
      );
      expect(results.filter((r) => r.status === "inserted")).toHaveLength(10);
      expect(results.filter((r) => r.status === "limit_reached")).toHaveLength(10);
      const live = await oauth.listGrants(accountId, T0);
      expect(live).toHaveLength(10);

      // Replacing the grant of a client that holds one passes at the cap.
      const held = live[0];
      if (!held) throw new Error("no grant");
      const again = oauthGrant(accountId, held.clientId);
      expect((await oauth.insertGrant(again, oauthAccessToken(again.id), limit)).status).toBe(
        "inserted",
      );
      const outsider = clients.find((c) => !live.some((g) => g.clientId === c.id));
      if (!outsider) throw new Error("no outsider");
      const refused = oauthGrant(accountId, outsider.id, {
        expiresAt: addSeconds(T0, 120 * 86_400),
      });
      expect(await oauth.insertGrant(refused, oauthAccessToken(refused.id), limit)).toEqual({
        status: "limit_reached",
      });
      expect(await oauth.findGrant(refused.id)).toBeNull();
      // At their expiry, grants no longer count, and listGrants no longer returns them.
      const later = { maxOtherGrants: 10, at: addSeconds(T0, 90 * 86_400) };
      expect((await oauth.insertGrant(refused, oauthAccessToken(refused.id), later)).status).toBe(
        "inserted",
      );
      expect((await oauth.listGrants(accountId, later.at)).map((g) => g.id)).toEqual([refused.id]);
    });

    it("oauth grants: rotation is compare-and-set; only the winner's token exists; expired tokens are pruned", async () => {
      const { oauth, accountId, client } = await oauthFixture();
      const grant = oauthGrant(accountId, client.id);
      const firstToken = oauthAccessToken(grant.id, { expiresAt: addSeconds(T0, 60) });
      await oauth.insertGrant(grant, firstToken, { maxOtherGrants: 10, at: T0 });
      const at = addSeconds(T0, 120);
      const attempts = Array.from({ length: 10 }, () => {
        const refreshDigest = uid("refresh");
        return {
          update: {
            generation: 2,
            refreshRefDigest: grant.refreshRefDigest ?? "",
            refreshDigest,
            refreshDigestAlgorithm: "hmac-sha256" as const,
            previousRefreshDigest: grant.refreshDigest,
            refreshedAt: at,
            refreshExpiresAt: addSeconds(at, 30 * 86_400),
          },
          token: oauthAccessToken(grant.id, {
            generation: 2,
            createdAt: at,
            expiresAt: addSeconds(at, 3600),
          }),
        };
      });
      const won = await Promise.all(
        attempts.map((a) => oauth.rotateGrant(grant.id, 1, a.update, a.token, at)),
      );
      expect(won.filter(Boolean)).toHaveLength(1);
      const winner = attempts[won.indexOf(true)];
      if (!winner) throw new Error("no winner");
      const found = await oauth.findGrant(grant.id);
      expect(found?.grant).toEqual({ ...grant, ...winner.update });
      for (const a of attempts) {
        const lookup = await oauth.findAccessToken(a.token.digest);
        if (a === winner) expect(lookup?.token).toEqual(a.token);
        else expect(lookup).toBeNull();
      }
      // A late rotation of the old generation, with its own new digest, loses.
      const stale = { ...winner.update, refreshDigest: uid("refresh") };
      // The expired first token was pruned with the rotation.
      expect(await oauth.findAccessToken(firstToken.digest)).toBeNull();
      expect(await oauth.rotateGrant(grant.id, 1, stale, oauthAccessToken(grant.id), at)).toBe(
        false,
      );
      expect(await oauth.rotateGrant(uid("none"), 1, stale, oauthAccessToken(grant.id), at)).toBe(
        false,
      );
    });

    it("oauth grants: deletes are scoped to the client or the account; an account delete takes its codes", async () => {
      const { oauth, accountId, client } = await oauthFixture();
      const limit = { maxOtherGrants: 10, at: T0 };
      const grant = oauthGrant(accountId, client.id);
      const token = oauthAccessToken(grant.id);
      await oauth.insertGrant(grant, token, limit);
      const stranger = oauthClient();
      await oauth.insertClient(stranger);
      expect(await oauth.deleteGrant(grant.id, { clientId: stranger.id }, T0)).toBeNull();
      expect(await oauth.deleteGrant(grant.id, { accountId: uid("acc") }, T0)).toBeNull();
      expect(await oauth.deleteGrant(grant.id, { clientId: client.id }, T0)).toEqual(grant);
      expect(await oauth.deleteGrant(grant.id, { clientId: client.id }, T0)).toBeNull();
      expect(await oauth.findAccessToken(token.digest)).toBeNull();

      const again = oauthGrant(accountId, client.id);
      await oauth.insertGrant(again, oauthAccessToken(again.id), limit);
      expect(await oauth.deleteGrant(again.id, { accountId }, T0)).toEqual(again);

      const g1 = oauthGrant(accountId, client.id);
      const g2 = oauthGrant(accountId, stranger.id);
      const t1 = oauthAccessToken(g1.id);
      await oauth.insertGrant(g1, t1, limit);
      await oauth.insertGrant(g2, oauthAccessToken(g2.id), limit);
      const code = oauthCode(client.id, accountId);
      await oauth.insertCode(code);
      const ended = await oauth.deleteGrantsForAccount(accountId, T0);
      expect(ended.map((g) => g.id).toSorted()).toEqual([g1.id, g2.id].toSorted());
      expect(await oauth.deleteGrantsForAccount(accountId, T0)).toEqual([]);
      expect(await oauth.consumeCode(code.digest)).toBeNull();
      expect(await oauth.findAccessToken(t1.digest)).toBeNull();
    });

    it("oauth clients: a client delete takes and returns its grants, their tokens and its codes", async () => {
      const { store, oauth, accountId, client } = await oauthFixture();
      const limit = { maxOtherGrants: 10, at: T0 };
      const other = account();
      await store.accounts.insert(other);
      const stranger = oauthClient();
      await oauth.insertClient(stranger);
      const grant = oauthGrant(accountId, client.id);
      const token = oauthAccessToken(grant.id);
      await oauth.insertGrant(grant, token, limit);
      const second = oauthGrant(other.id, client.id);
      await oauth.insertGrant(second, oauthAccessToken(second.id), limit);
      const kept = oauthGrant(accountId, stranger.id);
      await oauth.insertGrant(kept, oauthAccessToken(kept.id), limit);
      const code = oauthCode(client.id, accountId);
      await oauth.insertCode(code);
      const ended = await oauth.deleteClient(client.id, T0);
      expect(ended?.toSorted(byId)).toEqual([grant, second].toSorted(byId));
      expect(await oauth.deleteClient(client.id, T0)).toBeNull();
      expect(await oauth.findClient(client.id)).toBeNull();
      expect(await oauth.findGrant(grant.id)).toBeNull();
      expect(await oauth.findAccessToken(token.digest)).toBeNull();
      expect(await oauth.consumeCode(code.digest)).toBeNull();
      expect((await oauth.findGrant(kept.id))?.grant).toEqual(kept);
      const empty = oauthClient();
      await oauth.insertClient(empty);
      expect(await oauth.deleteClient(empty.id, T0)).toEqual([]);
    });

    it("oauth grants: an import never replaces and names why it did not insert", async () => {
      const { store, oauth, accountId, client } = await oauthFixture();
      const limit = { maxOtherGrants: 1, at: T0 };
      const imported = oauthGrant(accountId, client.id, {
        source: "import",
        refreshRefDigest: null,
        refreshDigestAlgorithm: "sha256",
        codeDigest: null,
        generation: 7,
      });
      expect(await oauth.importGrant(imported, limit)).toBe("inserted");
      expect((await oauth.findGrant(imported.id))?.grant).toEqual(imported);
      expect(await oauth.importGrant(imported, limit)).toBe("id_taken");
      expect(
        await oauth.importGrant(
          oauthGrant(accountId, client.id, { refreshRefDigest: null, codeDigest: null }),
          limit,
        ),
      ).toBe("account_client_taken");
      const other = oauthClient();
      await oauth.insertClient(other);
      const third = oauthClient();
      await oauth.insertClient(third);
      expect(
        await oauth.importGrant(oauthGrant(accountId, other.id, { refreshRefDigest: null }), {
          maxOtherGrants: 2,
          at: T0,
        }),
      ).toBe("inserted");
      expect(
        await oauth.importGrant(oauthGrant(accountId, third.id, { refreshRefDigest: null }), {
          maxOtherGrants: 2,
          at: T0,
        }),
      ).toBe("limit_reached");
      await store.accounts.setStatus(accountId, "disabled");
      expect(
        await oauth.importGrant(oauthGrant(accountId, third.id, { refreshRefDigest: null }), limit),
      ).toBe("account_inactive");
    });

    it("oauth purge: expired rows go; a client with a live grant or code stays", async () => {
      const { oauth, accountId } = await oauthFixture();
      const day = 86_400;
      const at = addSeconds(T0, 200 * day);
      const limit = { maxOtherGrants: 10, at: T0 };
      // Unused: created long ago, never used, nothing live.
      const unused = oauthClient();
      // Idle: used long ago; its grant expired.
      const idle = oauthClient({ lastUsedAt: addSeconds(T0, day) });
      // Idle by date, but a live grant keeps it.
      const busy = oauthClient({ lastUsedAt: addSeconds(T0, day) });
      // Unused by date, but a live code keeps it.
      const pending = oauthClient();
      // Recent: kept.
      const recent = oauthClient({ createdAt: addSeconds(at, -day) });
      for (const c of [unused, idle, busy, pending, recent]) await oauth.insertClient(c);
      const expired = oauthGrant(accountId, idle.id, { expiresAt: addSeconds(T0, 90 * day) });
      const expiredToken = oauthAccessToken(expired.id);
      await oauth.insertGrant(expired, expiredToken, limit);
      const live = oauthGrant(accountId, busy.id, { expiresAt: addSeconds(at, day) });
      const liveToken = oauthAccessToken(live.id, { expiresAt: addSeconds(at, 3600) });
      const oldToken = oauthAccessToken(live.id);
      await oauth.insertGrant(live, liveToken, limit);
      await oauth.rotateGrant(
        live.id,
        1,
        {
          generation: 2,
          refreshRefDigest: live.refreshRefDigest ?? "",
          refreshDigest: uid("refresh"),
          refreshDigestAlgorithm: "hmac-sha256",
          previousRefreshDigest: live.refreshDigest,
          refreshedAt: T0,
          refreshExpiresAt: addSeconds(at, day),
        },
        oldToken,
        T0,
      );
      const liveCode = oauthCode(pending.id, accountId, { expiresAt: addSeconds(at, 300) });
      const oldCode = oauthCode(busy.id, accountId);
      await oauth.insertCode(liveCode);
      await oauth.insertCode(oldCode);
      await oauth.reserveRegistration({
        keys: [{ key: uid("old"), max: 5 }],
        windowStart: T0,
      });

      const result = await oauth.purge({
        at,
        unusedBefore: addSeconds(at, -30 * day),
        idleBefore: addSeconds(at, -180 * day),
        windowBefore: addSeconds(at, -day),
      });
      // A shared database holds rows of earlier cases too: look only at this case's rows.
      const mine = new Set([unused, idle, busy, pending, recent].map((c) => c.id));
      expect(result.clients.filter((c) => mine.has(c.id)).toSorted(byId)).toEqual(
        [
          { id: unused.id, reason: "unused" },
          { id: idle.id, reason: "idle" },
        ].toSorted(byId),
      );
      expect(result.grants.filter((g) => g.accountId === accountId)).toEqual([expired]);
      expect(result.codes).toBeGreaterThanOrEqual(1);
      expect(result.accessTokens).toBeGreaterThanOrEqual(1);
      expect(result.registrationWindows).toBeGreaterThanOrEqual(1);
      for (const kept of [busy, pending, recent]) {
        expect(await oauth.findClient(kept.id)).not.toBeNull();
      }
      expect(await oauth.findGrant(live.id)).not.toBeNull();
      expect(await oauth.findAccessToken(liveToken.digest)).not.toBeNull();
      expect(await oauth.findAccessToken(oldToken.digest)).toBeNull();
      expect(await oauth.consumeCode(oldCode.digest)).toBeNull();
      expect(await oauth.consumeCode(liveCode.digest)).toEqual(liveCode);
    });

    it("oauth import tombstones: every end of an imported row writes one; a rollback writes none", async () => {
      const { store, oauth, accountId } = await oauthFixture();
      const day = 86_400;
      const limit = { maxOtherGrants: 50, at: T0 };
      const ended = addSeconds(T0, 7);
      const importedClient = () => oauthClient({ source: "import" });
      const importedGrant = (clientId: string, overrides: Partial<OAuthGrantRecord> = {}) =>
        oauthGrant(accountId, clientId, {
          source: "import",
          refreshRefDigest: null,
          refreshDigestAlgorithm: "sha256",
          codeDigest: null,
          ...overrides,
        });
      /** A fresh imported client with an imported grant of the fixture's account. */
      async function pair(grantOverrides: Partial<OAuthGrantRecord> = {}) {
        const client = importedClient();
        expect(await oauth.insertClient(client)).toBe("inserted");
        const grant = importedGrant(client.id, grantOverrides);
        expect(await oauth.importGrant(grant, limit)).toBe("inserted");
        return { client, grant };
      }
      const tombstone = (kind: "grant" | "client", id: string) =>
        oauth.findImportTombstone(kind, id);

      // The control: a live imported grant has no tombstone.
      const byClient = await pair();
      expect(await tombstone("grant", byClient.grant.id)).toBeNull();
      // A grant end scoped to the client, then to the account.
      expect(
        await oauth.deleteGrant(byClient.grant.id, { clientId: byClient.client.id }, ended),
      ).not.toBeNull();
      expect(await tombstone("grant", byClient.grant.id)).toEqual(ended);
      expect(await oauth.importGrant(byClient.grant, limit)).toBe("revoked");
      expect(await oauth.findGrant(byClient.grant.id)).toBeNull();
      const byAccount = await pair();
      await oauth.deleteGrant(byAccount.grant.id, { accountId }, ended);
      expect(await tombstone("grant", byAccount.grant.id)).toEqual(ended);

      // A code reuse.
      const byCode = await pair({ codeDigest: uid("code") });
      await oauth.endGrantByCode(byCode.grant.codeDigest ?? "", ended);
      expect(await tombstone("grant", byCode.grant.id)).toEqual(ended);

      // A replacing insert of the same account and client.
      const replaced = await pair();
      const replacement = oauthGrant(accountId, replaced.client.id);
      const inserted = await oauth.insertGrant(replacement, oauthAccessToken(replacement.id), {
        maxOtherGrants: 50,
        at: ended,
      });
      expect(inserted).toMatchObject({ status: "inserted", replaced: { id: replaced.grant.id } });
      expect(await tombstone("grant", replaced.grant.id)).toEqual(ended);
      // A grant that identkit created gets none when it ends.
      await oauth.deleteGrant(replacement.id, { accountId }, ended);
      expect(await tombstone("grant", replacement.id)).toBeNull();

      // A client delete: the client and its imported grants.
      const deleted = await pair();
      expect(await oauth.deleteClient(deleted.client.id, ended)).toHaveLength(1);
      expect(await tombstone("client", deleted.client.id)).toEqual(ended);
      expect(await tombstone("grant", deleted.grant.id)).toEqual(ended);
      expect(await oauth.insertClient(deleted.client)).toBe("revoked");
      expect(await oauth.findClient(deleted.client.id)).toBeNull();
      const dynamic = oauthClient();
      await oauth.insertClient(dynamic);
      await oauth.deleteClient(dynamic.id, ended);
      expect(await tombstone("client", dynamic.id)).toBeNull();

      // A rollback writes none for its own row, so the import can run again.
      const rolled = await pair();
      expect(await oauth.rollBackImport("grant", rolled.grant.id, ended)).toEqual([]);
      expect(await oauth.findGrant(rolled.grant.id)).toBeNull();
      expect(await tombstone("grant", rolled.grant.id)).toBeNull();
      expect(await oauth.importGrant(rolled.grant, limit)).toBe("inserted");
      // A client rollback returns the grants it takes. These did happen: an imported one gets
      // its tombstone, and its import stays refused.
      const cascaded = await oauth.rollBackImport("client", rolled.client.id, ended);
      expect(cascaded?.map((g) => g.id)).toEqual([rolled.grant.id]);
      expect(await oauth.findClient(rolled.client.id)).toBeNull();
      expect(await oauth.findGrant(rolled.grant.id)).toBeNull();
      expect(await tombstone("client", rolled.client.id)).toBeNull();
      expect(await tombstone("grant", rolled.grant.id)).toEqual(ended);
      expect(await oauth.insertClient(rolled.client)).toBe("inserted");
      expect(await oauth.importGrant(rolled.grant, limit)).toBe("revoked");
      // Only an imported row: a rollback leaves a dynamic client and a created grant alone.
      const standing = oauthClient();
      await oauth.insertClient(standing);
      expect(await oauth.rollBackImport("client", standing.id, ended)).toBeNull();
      expect(await oauth.findClient(standing.id)).not.toBeNull();
      const created = oauthGrant(accountId, rolled.client.id);
      await oauth.insertGrant(created, oauthAccessToken(created.id), limit);
      expect(await oauth.rollBackImport("grant", created.id, ended)).toBeNull();
      expect(await oauth.findGrant(created.id)).not.toBeNull();
      // A created grant that a client rollback takes is returned, without a tombstone.
      const taken = await oauth.rollBackImport("client", rolled.client.id, ended);
      expect(taken?.map((g) => g.id)).toEqual([created.id]);
      expect(await tombstone("grant", created.id)).toBeNull();
      expect(await tombstone("client", rolled.client.id)).toBeNull();

      // Purge: an expired imported grant and an unused imported client.
      const expiring = await pair({ expiresAt: addSeconds(T0, day) });
      const unused = importedClient();
      await oauth.insertClient(unused);
      const at = addSeconds(T0, 200 * day);
      await oauth.purge({
        at,
        unusedBefore: addSeconds(at, -30 * day),
        idleBefore: addSeconds(at, -180 * day),
        windowBefore: addSeconds(at, -day),
      });
      expect(await tombstone("grant", expiring.grant.id)).toEqual(at);
      expect(await tombstone("client", unused.id)).toEqual(at);

      // An account disable.
      const other = account();
      await store.accounts.insert(other);
      const held = importedClient();
      await oauth.insertClient(held);
      const disabled = oauthGrant(other.id, held.id, {
        source: "import",
        refreshRefDigest: null,
        codeDigest: null,
        expiresAt: addSeconds(at, 90 * day),
      });
      expect(await oauth.importGrant(disabled, { maxOtherGrants: 5, at })).toBe("inserted");
      expect(await oauth.deleteGrantsForAccount(other.id, ended)).toHaveLength(1);
      expect(await tombstone("grant", disabled.id)).toEqual(ended);
      expect(await oauth.importGrant(disabled, { maxOtherGrants: 5, at })).toBe("revoked");
    });
  });
}
