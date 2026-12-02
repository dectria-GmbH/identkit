/**
 * `jwt.verify` with `checkSource` must refuse a token whenever the `validate` of its source
 * refuses the source. Each table row ends a live source one way. Both sides run on their own
 * fresh instance: a `validate` that revokes an ended session would otherwise hide a check that
 * the source check skips.
 */
import { randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import { createMemoryStore, createWebCryptoJwtSigner, type IdentkitStore } from "../src/index.js";
import { emailFirstPolicy, mfaPolicy, setup, STEP, testConfig } from "./helpers.js";
import { keyPair } from "./jwt-helpers.js";

const ed = keyPair("EdDSA");
const AUDIENCE = "api";
/** Interactive sessions: idle end after 900 s, absolute end after 1200 s. */
const SESSION_IDLE_SECONDS = 900;
const SESSION_ABSOLUTE_SECONDS = 1200;
/** Device sessions: idle end after 3600 s, fixed end after 7200 s. */
const DEVICE_IDLE_SECONDS = 3600;
const DEVICE_LIFETIME_SECONDS = 7200;

type Instance = ReturnType<typeof instance>;

function instance(
  options: {
    store?: IdentkitStore;
    hashKey?: Uint8Array;
    allowedScopes?: string[];
    secondFactor?: boolean;
  } = {},
) {
  const store = options.store ?? createMemoryStore();
  const hashKey = options.hashKey ?? randomBytes(32);
  const t = setup({
    store,
    hashKey,
    policy: options.secondFactor === true ? mfaPolicy : emailFirstPolicy,
    config: {
      ...testConfig,
      sessions: {
        ...testConfig.sessions,
        idleTimeoutSeconds: SESSION_IDLE_SECONDS,
        absoluteTimeoutSeconds: SESSION_ABSOLUTE_SECONDS,
      },
    },
    devices: {
      endSourceSession: false,
      idleTimeoutSeconds: DEVICE_IDLE_SECONDS,
      lifetimeSeconds: DEVICE_LIFETIME_SECONDS,
    },
    agents: { prefix: "agt_", allowedScopes: options.allowedScopes ?? ["jobs:read"] },
    jwt: {
      issuer: "https://id.example.com",
      signer: createWebCryptoJwtSigner({
        keys: { a: { alg: "EdDSA", privateKey: ed.pem } },
        activeKeyId: "a",
      }),
      // A lifetime of one day: a JWT issued from a source ends with the source.
      audiences: {
        [AUDIENCE]: {
          ttlSeconds: 86_400,
          maxTtlSeconds: 86_400,
          sources: ["session", "device", "agent", "subject"],
        },
      },
    },
  });
  return { ...t, store, hashKey };
}

/** A live source of one kind: its token and its account. */
interface Source {
  kind: "session" | "device" | "agent";
  token: string;
  accountId: string;
}

/** A way to end a live source. `before` runs before the JWT is issued, `end` after it. */
interface Ending {
  before?: (t: Instance, source: Source) => Promise<void>;
  /**
   * Ends the source. `jwtEnd` is the JWT's `exp`, which is the source's end. Returns another
   * instance over the same store if the end is a restart with other options.
   */
  end: (t: Instance, source: Source, jwtEnd: Date) => Promise<Instance | void>;
}

/** Moves the clock 1 s past the source's end, within the JWT's clock skew of 60 s. */
async function pastEnd(t: Instance, _: Source, jwtEnd: Date) {
  t.clock.set(new Date(jwtEnd.getTime() + 1000));
}

async function isLive(t: Instance, source: Source): Promise<boolean> {
  if (source.kind === "session") return (await t.ik.sessions.validate(source.token)) !== null;
  if (source.kind === "device") return (await t.ik.devices.validate(source.token)) !== null;
  return (await t.ik.agents.validate(source.token)).status === "valid";
}

let accounts = 0;
const nextEmail = () => `source-check-${(accounts += 1)}@example.org`;

async function liveSession(t: Instance): Promise<Source> {
  const user = await t.signIn(nextEmail());
  return { kind: "session", token: user.token, accountId: user.account.id };
}

async function liveDevice(t: Instance): Promise<Source> {
  const user = await t.signIn(nextEmail());
  const created = await t.ik.devices.create({ sessionToken: user.token, deviceId: "phone" });
  if (created.status !== "created") throw new Error(created.status);
  return { kind: "device", token: created.token, accountId: user.account.id };
}

async function liveAgent(t: Instance): Promise<Source> {
  const user = await t.signIn(nextEmail());
  const created = await t.ik.agents.create({
    sessionToken: user.token,
    name: "helper",
    scopes: ["jobs:read"],
    expiresInDays: 1,
  });
  if (created.status !== "created") throw new Error(created.status);
  return { kind: "agent", token: created.token, accountId: user.account.id };
}

async function issued(t: Instance, source: Source) {
  const result = await t.ik.jwt.issue({
    audience: AUDIENCE,
    source: { kind: source.kind, token: source.token },
  });
  if (result.status !== "issued") throw new Error(result.reason);
  return result;
}

const disableAccount: Ending = {
  // The store write alone, without the revocations of `accounts.disable`.
  end: async (t, source) => t.store.accounts.setStatus(source.accountId, "disabled"),
};
const expire: Ending = { end: pastEnd };

const endings: Record<Source["kind"], [string, Ending][]> = {
  session: [
    [
      "revoked",
      {
        end: async (t, source) => {
          await t.ik.sessions.revoke(source.token);
        },
      },
    ],
    ["at its idle end", expire],
    [
      "at its absolute end",
      {
        before: async (t, source) => {
          // Used after 600 s: the idle end moves to 1500 s, after the absolute end at 1200 s.
          t.clock.advanceSeconds(600);
          if (!(await t.ik.sessions.validate(source.token))) throw new Error("ended early");
        },
        end: pastEnd,
      },
    ],
    ["with its account disabled", disableAccount],
  ],
  device: [
    [
      "signed out",
      {
        end: async (t, source) => {
          await t.ik.devices.signOut(source.token);
        },
      },
    ],
    ["at its idle end", expire],
    [
      "at its fixed end",
      {
        before: async (t, source) => {
          // Used after 3000 s and 6000 s: the idle end moves past the fixed end at 7200 s.
          for (const seconds of [3000, 3000]) {
            t.clock.advanceSeconds(seconds);
            if (!(await t.ik.devices.validate(source.token))) throw new Error("ended early");
          }
        },
        end: pastEnd,
      },
    ],
    ["with its account disabled", disableAccount],
  ],
  agent: [
    [
      "revoked",
      {
        end: async (t, source) => {
          const [agent] = await t.ik.agents.list(source.accountId);
          if (!agent) throw new Error("no agent");
          await t.ik.agents.revoke({
            accountId: source.accountId,
            agentId: agent.id,
            by: "principal",
          });
        },
      },
    ],
    ["expired", expire],
    ["with its account disabled", disableAccount],
    [
      "with no scope the operator still allows",
      {
        end: async (t) =>
          instance({ store: t.store, hashKey: t.hashKey, allowedScopes: ["jobs:write"] }),
      },
    ],
  ],
};

const live: Record<Source["kind"], (t: Instance) => Promise<Source>> = {
  session: liveSession,
  device: liveDevice,
  agent: liveAgent,
};

const labels: Record<Source["kind"], string> = {
  session: "a session",
  device: "a device session",
  agent: "an agent",
};

const rows = Object.entries(endings).flatMap(([kind, list]) =>
  list.map(([name, ending]) => {
    const sourceKind = kind as Source["kind"];
    return [labels[sourceKind], name, sourceKind, ending] as const;
  }),
);

describe("jwt checkSource and validate refuse the same sources", () => {
  it.each(rows)("%s %s: validate refuses it", async (_, __, kind, ending) => {
    const t = instance();
    const source = await live[kind](t);
    await ending.before?.(t, source);
    const jwt = await issued(t, source);
    // At the same instant as the issue, so a use moves no idle end.
    expect(await isLive(t, source)).toBe(true);
    const after = (await ending.end(t, source, jwt.expiresAt)) ?? t;
    expect(await isLive(after, source)).toBe(false);
  });

  it.each(rows)("%s %s: checkSource refuses its JWT", async (_, __, kind, ending) => {
    const t = instance();
    const source = await live[kind](t);
    await ending.before?.(t, source);
    const { token: jwt, expiresAt } = await issued(t, source);
    expect((await t.ik.jwt.verify(jwt, { audience: AUDIENCE, checkSource: true })).status).toBe(
      "valid",
    );
    const after = (await ending.end(t, source, expiresAt)) ?? t;
    // The JWT itself is still valid: only the source check refuses it.
    expect((await after.ik.jwt.verify(jwt, { audience: AUDIENCE })).status).toBe("valid");
    expect(await after.ik.jwt.verify(jwt, { audience: AUDIENCE, checkSource: true })).toEqual({
      status: "refused",
      reason: "source_ended",
    });
  });

  it("a session that waits for its second factor: validate and checkSource refuse it", async () => {
    const t = instance({ secondFactor: true });
    const email = nextEmail();
    const first = await t.signIn(email);
    await t.enrolTotp(first.token);
    t.clock.advanceSeconds(STEP);
    const { flowId, code } = await t.codeFor(email);
    const pending = await t.ik.emailSignIn.verifyCode({ flowId, code });
    if (pending.status !== "second_factor_required") throw new Error(pending.status);
    const signedFor = async (sessionToken: string) => {
      const digest = await t.hasher.digest("session-token", sessionToken);
      const record = await t.store.sessions.findByTokenDigest(digest);
      if (!record) throw new Error("no session row");
      const signed = await t.ik.jwt.sign({
        audience: AUDIENCE,
        subject: { accountId: record.accountId, sessionId: record.id },
      });
      if (signed.status !== "issued") throw new Error(signed.reason);
      return signed.token;
    };
    // Live control: the same account's complete session passes both checks.
    expect(await t.ik.sessions.validate(first.token)).not.toBeNull();
    const complete = await signedFor(first.token);
    expect(
      (await t.ik.jwt.verify(complete, { audience: AUDIENCE, checkSource: true })).status,
    ).toBe("valid");
    expect(await t.ik.sessions.validate(pending.pendingToken)).toBeNull();
    const signed = await signedFor(pending.pendingToken);
    expect(await t.ik.jwt.verify(signed, { audience: AUDIENCE, checkSource: true })).toEqual({
      status: "refused",
      reason: "source_ended",
    });
  });
});
