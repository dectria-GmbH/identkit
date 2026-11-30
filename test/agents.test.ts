import { createHash, randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  createMemoryStore,
  InvalidArgumentError,
  NotConfiguredError,
  OperationRolledBackError,
  type AgentOptions,
  type AuditEvent,
  type IdentkitStore,
} from "../src/index.js";
import { addSeconds } from "../src/clock.js";
import { setup, type SetupOptions } from "./helpers.js";

const DAY = 86_400;
const TOKEN = /^agt_[A-Za-z0-9_-]{43}$/;
const baseAgents: AgentOptions = {
  prefix: "agt_",
  allowedScopes: ["jobs:read", "jobs:write", "reports:read"],
};
const sha256 = (value: string) => createHash("sha256").update(value).digest("hex");

/** identkit with agents over a memory store; `agents` options merge over the base options. */
function agentSetup(
  options: Omit<SetupOptions, "agents"> & { agents?: Partial<AgentOptions> } = {},
) {
  const { agents, ...rest } = options;
  return setup({ ...rest, agents: { ...baseAgents, ...agents } });
}

type T = ReturnType<typeof agentSetup>;

/** Signs in by e-mail: the session has a fresh e-mail step-up. */
async function principal(t: T, email = `p-${randomBytes(4).toString("hex")}@example.org`) {
  return t.signIn(email);
}

async function created(
  t: T,
  token: string,
  input: Partial<{
    name: string;
    scopes: string[];
    expiresInDays: number;
    ref: string;
    id: string;
  }> = {},
) {
  const result = await t.ik.agents.create({
    sessionToken: token,
    name: "sync helper",
    scopes: ["jobs:read"],
    expiresInDays: 30,
    ...input,
  });
  if (result.status !== "created") throw new Error(`agent not created: ${result.status}`);
  return result;
}

/** A complete session of the account without a step-up, written into the store directly. */
async function sessionWithoutStepUp(t: T, accountId: string): Promise<string> {
  const token = randomBytes(32).toString("base64url");
  const now = t.clock.now();
  await t.store.sessions.insert({
    id: randomBytes(16).toString("base64url"),
    accountId,
    tokenDigest: await t.hasher.digest("session-token", token),
    state: "complete",
    authMethods: ["email_otp"],
    createdAt: now,
    lastSeenAt: now,
    absoluteExpiresAt: addSeconds(now, 3600),
    stepUp: null,
    revokedAt: null,
    revokeReason: null,
  });
  return token;
}

describe("agents: configuration", () => {
  it("rule: without the agents option every call throws NotConfiguredError", async () => {
    const t = setup();
    const calls: (() => Promise<unknown>)[] = [
      () => t.ik.agents.create({ sessionToken: "x", name: "n", scopes: ["a"], expiresInDays: 1 }),
      () => t.ik.agents.validate("x"),
      () => t.ik.agents.list("a"),
      () => t.ik.agents.get("a"),
      () => t.ik.agents.revoke({ accountId: "a", agentId: "b", by: "principal" }),
      () => t.ik.agents.revokeAll("a"),
      () => t.ik.agents.rotateToken({ sessionToken: "x", agentId: "a" }),
      () =>
        t.ik.agents.import({
          id: "a",
          accountId: "a",
          name: "n",
          scopes: ["a"],
          expiresAt: new Date(),
          token: "x",
        }),
      () => t.ik.agents.purge(),
    ];
    for (const call of calls) {
      const error = await call().catch((e: unknown) => e);
      expect(error).toBeInstanceOf(NotConfiguredError);
      expect((error as Error).message).toBe("not configured: agents");
    }
  });

  it("rule: options are strict, the prefix is required, and a store without agents is refused", () => {
    expect(() => setup({ agents: { allowedScopes: ["a"] } as unknown as AgentOptions })).toThrow(
      InvalidArgumentError,
    );
    expect(() => agentSetup({ agents: { unknownOption: true } as Partial<AgentOptions> })).toThrow(
      /unrecognized/i,
    );
    expect(() => agentSetup({ agents: { maxExpiryDays: 366 } })).toThrow(InvalidArgumentError);
    expect(() => agentSetup({ agents: { allowedScopes: ["a", "a"] } })).toThrow(
      InvalidArgumentError,
    );
    expect(() => agentSetup({ agents: { stepUpMethods: [] } })).toThrow(InvalidArgumentError);
    const store: IdentkitStore = { ...createMemoryStore() };
    delete store.agents;
    expect(() => agentSetup({ store })).toThrow("not configured: store.agents");
  });

  it("rule: the prefix must not overlap the API token, OAuth or device session prefix", () => {
    expect(() => agentSetup({ apiTokens: { prefix: "agt_", allowedScopes: ["a"] } })).toThrow(
      InvalidArgumentError,
    );
    expect(() => agentSetup({ apiTokens: { prefix: "ag", allowedScopes: ["a"] } })).toThrow(
      InvalidArgumentError,
    );
    expect(() => agentSetup({ devices: { prefix: "agt_x" } })).toThrow(InvalidArgumentError);
    expect(() => agentSetup({ agents: { prefix: "ikds_" }, devices: {} })).toThrow(
      InvalidArgumentError,
    );
    expect(() => agentSetup({ apiTokens: { prefix: "pat_", allowedScopes: ["a"] } })).not.toThrow();
  });
});

describe("agents: create and validate", () => {
  it("creates an agent with a prefixed token; validate returns the principal and the agent apart", async () => {
    const t = agentSetup();
    const user = await principal(t);
    const result = await created(t, user.token, {
      scopes: ["jobs:write", "jobs:read"],
      ref: "grant-7",
      id: "agent:4b1c",
    });
    expect(result.token).toMatch(TOKEN);
    expect(result.agent).toMatchObject({
      id: "agent:4b1c",
      accountId: user.account.id,
      name: "sync helper",
      scopes: ["jobs:write", "jobs:read"],
      ref: "grant-7",
      createdBySessionId: user.session.id,
      source: "created",
      legacyDigest: false,
      revokedAt: null,
      lastUsedAt: null,
    });
    expect(result.agent.expiresAt).toEqual(addSeconds(t.clock.now(), 30 * DAY));
    expect(await t.ik.agents.validate(result.token)).toEqual({
      status: "valid",
      principal: { accountId: user.account.id },
      agent: { id: "agent:4b1c", name: "sync helper" },
      scopes: ["jobs:write", "jobs:read"],
      ref: "grant-7",
      expiresAt: result.agent.expiresAt,
    });
    expect(t.audit.ofType("agent.created")).toEqual([
      expect.objectContaining({
        accountId: user.account.id,
        agentId: "agent:4b1c",
        sessionId: user.session.id,
        scopes: ["jobs:write", "jobs:read"],
        method: "email_otp",
      }),
    ]);
    // A caller-chosen id that exists answers id_taken and stores nothing.
    expect(
      await t.ik.agents.create({
        sessionToken: user.token,
        name: "other",
        scopes: ["jobs:read"],
        expiresInDays: 1,
        id: "agent:4b1c",
      }),
    ).toEqual({ status: "id_taken" });
    expect(await t.ik.agents.list(user.account.id)).toHaveLength(1);
  });

  it("A1: create needs a fresh step-up by an allowed method", async () => {
    const t = agentSetup({ agents: { stepUpMethods: ["email_otp", "passkey"] } });
    const user = await principal(t);
    const input = { name: "n", scopes: ["jobs:read"], expiresInDays: 7 };
    // A live session without any step-up.
    const bare = await sessionWithoutStepUp(t, user.account.id);
    expect(await t.ik.sessions.validate(bare)).not.toBeNull();
    expect(await t.ik.agents.create({ sessionToken: bare, ...input })).toEqual({
      status: "step_up_required",
    });
    // A step-up older than stepUp.validitySeconds (300 s), session still live.
    t.clock.advanceSeconds(301);
    expect(await t.ik.agents.create({ sessionToken: user.token, ...input })).toEqual({
      status: "step_up_required",
    });
    // A fresh step-up by a method the agents option does not allow.
    const narrow = agentSetup({ agents: { stepUpMethods: ["passkey"] } });
    const other = await principal(narrow);
    expect(await narrow.ik.agents.create({ sessionToken: other.token, ...input })).toEqual({
      status: "step_up_required",
    });
    // No session at all.
    expect(await t.ik.agents.create({ sessionToken: "x".repeat(43), ...input })).toEqual({
      status: "no_session",
    });
    expect(await t.ik.agents.list(user.account.id)).toEqual([]);
    expect(await narrow.ik.agents.list(other.account.id)).toEqual([]);
    expect(t.audit.ofType("agent.created")).toEqual([]);
  });

  it("A1: requireStepUp false needs only a live session", async () => {
    const t = agentSetup({ agents: { requireStepUp: false } });
    const user = await principal(t);
    const bare = await sessionWithoutStepUp(t, user.account.id);
    const result = await created(t, bare);
    expect(t.audit.ofType("agent.created")[0]?.method).toBe("none");
    expect((await t.ik.agents.validate(result.token)).status).toBe("valid");
  });

  it("A2: an agent token is not an API token or a session, and the reverse", async () => {
    const t = agentSetup({ apiTokens: { prefix: "pat_", allowedScopes: ["jobs:read"] } });
    const user = await principal(t);
    const agent = await created(t, user.token);
    expect(await t.ik.apiTokens.verify(agent.token)).toEqual({
      status: "refused",
      reason: "malformed",
    });
    expect(await t.ik.sessions.validate(agent.token)).toBeNull();
    const api = await t.ik.apiTokens.create({
      accountId: user.account.id,
      name: "deploy",
      scopes: ["jobs:read"],
      expiresInDays: 7,
    });
    if (api.status !== "created") throw new Error("no api token");
    expect(await t.ik.agents.validate(api.token)).toEqual({
      status: "refused",
      reason: "malformed",
    });
    expect(await t.ik.agents.validate(user.token)).toEqual({
      status: "refused",
      reason: "malformed",
    });
    // A device session token cannot create an agent: it is no interactive session.
    const withDevices = agentSetup({ devices: {} });
    const owner = await principal(withDevices);
    const device = await withDevices.ik.devices.create({
      sessionToken: owner.token,
      deviceId: "phone",
    });
    if (device.status !== "created") throw new Error("no device session");
    expect(
      await withDevices.ik.agents.create({
        sessionToken: device.token,
        name: "n",
        scopes: ["jobs:read"],
        expiresInDays: 1,
      }),
    ).toEqual({ status: "no_session" });
  });

  it("A3: scopes outside allowedScopes throw; scopes removed later are dropped at validate", async () => {
    const hashKey = new Uint8Array(randomBytes(32));
    const store = createMemoryStore();
    const t = agentSetup({ store, hashKey });
    const user = await principal(t);
    await expect(
      t.ik.agents.create({
        sessionToken: user.token,
        name: "n",
        scopes: ["admin"],
        expiresInDays: 1,
      }),
    ).rejects.toThrow(InvalidArgumentError);
    await expect(
      t.ik.agents.create({
        sessionToken: user.token,
        name: "n",
        scopes: ["jobs:read", "jobs:read"],
        expiresInDays: 1,
      }),
    ).rejects.toThrow(InvalidArgumentError);
    const agent = await created(t, user.token, { scopes: ["jobs:read", "jobs:write"] });

    const narrower = agentSetup({
      store,
      hashKey,
      agents: { allowedScopes: ["jobs:write", "reports:read"] },
    });
    expect(await narrower.ik.agents.validate(agent.token)).toMatchObject({
      status: "valid",
      scopes: ["jobs:write"],
    });
    const none = agentSetup({ store, hashKey, agents: { allowedScopes: ["reports:read"] } });
    expect(await none.ik.agents.validate(agent.token)).toEqual({
      status: "refused",
      reason: "no_allowed_scope",
    });
  });

  it("A5: a revoked or expired agent is refused", async () => {
    const t = agentSetup();
    const user = await principal(t);
    const kept = await created(t, user.token, { expiresInDays: 1 });
    const gone = await created(t, user.token, { expiresInDays: 1 });
    expect(
      await t.ik.agents.revoke({
        accountId: user.account.id,
        agentId: gone.agent.id,
        by: "principal",
      }),
    ).toBe(true);
    expect(await t.ik.agents.validate(gone.token)).toEqual({
      status: "refused",
      reason: "revoked",
    });
    expect((await t.ik.agents.validate(kept.token)).status).toBe("valid");
    t.clock.advanceSeconds(DAY);
    expect(await t.ik.agents.validate(kept.token)).toEqual({
      status: "refused",
      reason: "expired",
    });
  });

  it("A7: an account cannot revoke another account's agent", async () => {
    const t = agentSetup();
    const a = await principal(t);
    const b = await principal(t);
    const agent = await created(t, a.token);
    expect(
      await t.ik.agents.revoke({
        accountId: b.account.id,
        agentId: agent.agent.id,
        by: "principal",
      }),
    ).toBe(false);
    expect((await t.ik.agents.validate(agent.token)).status).toBe("valid");
    expect(t.audit.ofType("agent.revoked")).toEqual([]);
    // Nor rotate its token.
    expect(
      await t.ik.agents.rotateToken({ sessionToken: b.token, agentId: agent.agent.id }),
    ).toEqual({ status: "not_found" });
  });

  it("A9: the stored digest is keyed; a legacy import needs acceptLegacyDigests", async () => {
    const t = agentSetup();
    const user = await principal(t);
    const agent = await created(t, user.token);
    const row = await t.store.agents?.findById(agent.agent.id);
    expect(row?.digestAlgorithm).toBe("hmac-sha256");
    expect(row?.digest).not.toBe(sha256(agent.token));
    expect(row?.digest).toBe(await t.hasher.digest("agent-token", agent.token));
    expect(row?.digest).not.toBe(await t.hasher.digest("api-token", agent.token));
    await expect(
      t.ik.agents.import({
        id: "agent:legacy",
        accountId: user.account.id,
        name: "n",
        scopes: ["jobs:read"],
        expiresAt: addSeconds(t.clock.now(), DAY),
        sha256Digest: sha256(`agt_${randomBytes(32).toString("base64url")}`),
      }),
    ).rejects.toThrow(new NotConfiguredError("agents.acceptLegacyDigests"));
  });

  it("A10: a stored row matches only by the digest of its own algorithm", async () => {
    const t = agentSetup({ agents: { acceptLegacyDigests: true } });
    const user = await principal(t);
    const token = `agt_${randomBytes(32).toString("base64url")}`;
    // A row that claims a keyed digest but holds the unkeyed one: the read finds it by the
    // legacy digest, the constant-time compare against the keyed digest refuses it.
    const store = t.store.agents;
    if (!store) throw new Error("no agents store");
    const now = t.clock.now();
    await store.insert(
      {
        id: "agent:mislabelled",
        accountId: user.account.id,
        name: "n",
        scopes: ["jobs:read"],
        ref: null,
        digest: sha256(token),
        digestAlgorithm: "hmac-sha256",
        source: "import",
        createdBySessionId: null,
        createdAt: now,
        expiresAt: addSeconds(now, DAY),
        lastUsedAt: null,
        revokedAt: null,
        revokeReason: null,
      },
      { maxActive: 20, at: now },
    );
    expect(await t.ik.agents.validate(token)).toEqual({ status: "refused", reason: "unknown" });
  });

  it("A11: hostile names throw", async () => {
    const t = agentSetup();
    const user = await principal(t);
    for (const name of ["evil‮txt.exe", "nul\u0000byte", "   ", "ㅤ⠀", "x".repeat(65)]) {
      await expect(
        t.ik.agents.create({
          sessionToken: user.token,
          name,
          scopes: ["jobs:read"],
          expiresInDays: 1,
        }),
      ).rejects.toThrow(InvalidArgumentError);
    }
    expect(await t.ik.agents.list(user.account.id)).toEqual([]);
  });

  it("A12: a refused agent.created rolls the agent back", async () => {
    const t = agentSetup();
    const user = await principal(t);
    const sinkDown = new Error("sink down");
    const emit = t.audit.emit.bind(t.audit);
    let token: string | null = null;
    t.audit.emit = (event) => {
      if (event.type === "agent.created") throw sinkDown;
      return emit(event);
    };
    const error = await t.ik.agents
      .create({
        sessionToken: user.token,
        name: "n",
        scopes: ["jobs:read"],
        expiresInDays: 1,
        id: "agent:x",
      })
      .then((r) => {
        token = r.status === "created" ? r.token : null;
        return null;
      })
      .catch((e: unknown) => e);
    expect(error).toBeInstanceOf(OperationRolledBackError);
    expect((error as OperationRolledBackError).cause).toBe(sinkDown);
    expect((error as OperationRolledBackError).hookFailed).toBe(false);
    expect(token).toBeNull();
    expect(await t.store.agents?.findById("agent:x")).toBeNull();
    expect(await t.ik.agents.list(user.account.id, { includeEnded: true })).toEqual([]);
  });

  it("A14: no token, digest, name or ref reaches an event or an error message", async () => {
    const t = agentSetup({ agents: { acceptLegacyDigests: true } });
    const user = await principal(t);
    const secretName = "name-7f3a9c";
    const secretRef = "ref-91be2d";
    const agent = await created(t, user.token, { name: secretName, ref: secretRef });
    await t.ik.agents.validate(agent.token);
    const rotated = await t.ik.agents.rotateToken({
      sessionToken: user.token,
      agentId: agent.agent.id,
    });
    if (rotated.status !== "rotated") throw new Error("not rotated");
    await t.ik.agents.validate(rotated.token);
    const legacyToken = `agt_${randomBytes(32).toString("base64url")}`;
    const plainToken = `agt_${randomBytes(32).toString("base64url")}`;
    await t.ik.agents.import({
      id: "agent:imported-legacy",
      accountId: user.account.id,
      name: secretName,
      ref: secretRef,
      scopes: ["jobs:read"],
      expiresAt: addSeconds(t.clock.now(), DAY),
      sha256Digest: sha256(legacyToken),
    });
    await t.ik.agents.import({
      id: "agent:imported-plain",
      accountId: user.account.id,
      name: secretName,
      ref: secretRef,
      scopes: ["jobs:read"],
      expiresAt: addSeconds(t.clock.now(), DAY),
      token: plainToken,
    });
    await t.ik.agents.validate(legacyToken);
    await t.ik.agents.revoke({
      accountId: user.account.id,
      agentId: agent.agent.id,
      by: "administrator",
    });
    await t.ik.agents.revokeAll(user.account.id);
    const errors: string[] = [];
    for (const bad of [agent.token, rotated.token, "agt_short"]) {
      errors.push(...[await t.ik.agents.validate(bad)].map((r) => JSON.stringify(r)));
    }
    await t.ik.agents
      .import({
        id: "agent:bad",
        accountId: user.account.id,
        name: secretName,
        scopes: ["jobs:read"],
        expiresAt: addSeconds(t.clock.now(), DAY),
        token: `pat_${plainToken.slice(4)}`,
      })
      .catch((e: unknown) => errors.push(String(e)));
    const digests = [
      ...(await Promise.all(
        [agent.token, rotated.token, plainToken].map((s) => t.hasher.digest("agent-token", s)),
      )),
      sha256(legacyToken),
      sha256(plainToken),
    ];
    const secrets = [
      agent.token,
      rotated.token,
      legacyToken,
      plainToken,
      secretName,
      secretRef,
      ...digests,
    ];
    const events: AuditEvent[] = t.audit.events.filter((e) => e.type.startsWith("agent."));
    expect(events.map((e) => e.type)).toEqual(
      expect.arrayContaining([
        "agent.created",
        "agent.used",
        "agent.token_rotated",
        "agent.imported",
        "agent.revoked",
      ]),
    );
    const text = JSON.stringify(t.audit.events) + errors.join("\n");
    for (const secret of secrets) expect(text).not.toContain(secret);
  });
});

describe("agents: lifecycle", () => {
  it("validate writes lastUsedAt and agent.used once per interval", async () => {
    const t = agentSetup({ agents: { lastUsedIntervalSeconds: 600 } });
    const user = await principal(t);
    const agent = await created(t, user.token);
    await t.ik.agents.validate(agent.token);
    await t.ik.agents.validate(agent.token);
    expect(t.audit.ofType("agent.used")).toHaveLength(1);
    expect((await t.ik.agents.get(agent.agent.id))?.lastUsedAt).toEqual(t.clock.now());
    t.clock.advanceSeconds(600);
    await t.ik.agents.validate(agent.token);
    expect(t.audit.ofType("agent.used")).toHaveLength(2);
    expect(t.audit.ofType("agent.used")[1]).toMatchObject({
      accountId: user.account.id,
      agentId: agent.agent.id,
    });
  });

  it("rule: agent.used and the lastUsedAt write are best effort", async () => {
    const auditErrors: unknown[] = [];
    const storeErrors: unknown[] = [];
    const memory = createMemoryStore();
    const inner = memory.agents;
    if (!inner) throw new Error("no agents store");
    const failing = { markUsed: false };
    const store: IdentkitStore = {
      ...memory,
      agents: {
        ...inner,
        markUsed: (...args) =>
          failing.markUsed ? Promise.reject(new Error("store down")) : inner.markUsed(...args),
      },
    };
    const t = agentSetup({
      store,
      agents: {
        onAuditError: (error) => {
          auditErrors.push(error);
          throw new Error("handler throws too");
        },
        onStoreError: (error, write) => {
          storeErrors.push([error, write]);
        },
      },
    });
    const user = await principal(t);
    const agent = await created(t, user.token);
    const emit = t.audit.emit.bind(t.audit);
    t.audit.emit = (event) => {
      if (event.type === "agent.used") throw new Error("sink down");
      return emit(event);
    };
    expect((await t.ik.agents.validate(agent.token)).status).toBe("valid");
    expect(auditErrors).toEqual([new Error("sink down")]);
    t.clock.advanceSeconds(3600);
    failing.markUsed = true;
    expect((await t.ik.agents.validate(agent.token)).status).toBe("valid");
    expect(storeErrors).toEqual([
      [new Error("store down"), { kind: "agent_last_used", agentId: agent.agent.id }],
    ]);
  });

  it("other events are strict: a refused agent.revoked fails the call after the write", async () => {
    const t = agentSetup();
    const user = await principal(t);
    const agent = await created(t, user.token);
    t.audit.emit = (event) => {
      if (event.type === "agent.revoked") throw new Error("sink down");
    };
    await expect(
      t.ik.agents.revoke({ accountId: user.account.id, agentId: agent.agent.id, by: "principal" }),
    ).rejects.toThrow("sink down");
    expect(await t.ik.agents.validate(agent.token)).toEqual({
      status: "refused",
      reason: "revoked",
    });
  });

  it("limits: expiresInDays from 1 to maxExpiryDays; maxActivePerAccount live agents", async () => {
    const t = agentSetup({ agents: { maxExpiryDays: 10, maxActivePerAccount: 2 } });
    const user = await principal(t);
    for (const days of [0, 11, 1.5, "7"]) {
      await expect(
        t.ik.agents.create({
          sessionToken: user.token,
          name: "n",
          scopes: ["jobs:read"],
          expiresInDays: days as number,
        }),
      ).rejects.toThrow(InvalidArgumentError);
    }
    const first = await created(t, user.token, { expiresInDays: 10 });
    await created(t, user.token, { expiresInDays: 1 });
    expect(
      await t.ik.agents.create({
        sessionToken: user.token,
        name: "n",
        scopes: ["jobs:read"],
        expiresInDays: 1,
      }),
    ).toEqual({ status: "limit_reached" });
    await t.ik.agents.revoke({
      accountId: user.account.id,
      agentId: first.agent.id,
      by: "principal",
    });
    await created(t, user.token, { expiresInDays: 10 });
  });

  it("admit can refuse create and rotate; it must return a boolean", async () => {
    const seen: unknown[] = [];
    const answer: { value: unknown } = { value: true };
    const t = agentSetup({
      agents: {
        admit: (request) => {
          seen.push(request);
          return answer.value as boolean;
        },
      },
    });
    const user = await principal(t);
    const agent = await created(t, user.token, { ref: "grant-1", id: "agent:a" });
    expect(seen[0]).toMatchObject({
      operation: "create",
      agentId: "agent:a",
      scopes: ["jobs:read"],
      ref: "grant-1",
      account: { id: user.account.id, status: "active" },
    });
    answer.value = false;
    expect(
      await t.ik.agents.create({
        sessionToken: user.token,
        name: "n",
        scopes: ["jobs:read"],
        expiresInDays: 1,
      }),
    ).toEqual({ status: "refused_by_policy" });
    expect(
      await t.ik.agents.rotateToken({ sessionToken: user.token, agentId: agent.agent.id }),
    ).toEqual({
      status: "refused_by_policy",
    });
    expect(seen[2]).toMatchObject({ operation: "rotate", agentId: "agent:a" });
    answer.value = "yes";
    await expect(
      t.ik.agents.create({
        sessionToken: user.token,
        name: "n",
        scopes: ["jobs:read"],
        expiresInDays: 1,
      }),
    ).rejects.toThrow(TypeError);
    expect(await t.ik.agents.list(user.account.id)).toHaveLength(1);
  });

  it("list is bounded and oldest first; includeEnded shows revoked and expired agents", async () => {
    const t = agentSetup();
    const user = await principal(t);
    const ids: string[] = [];
    for (let i = 0; i < 3; i += 1) {
      ids.push((await created(t, user.token, { expiresInDays: 1 + i })).agent.id);
      t.clock.advanceSeconds(1);
    }
    expect((await t.ik.agents.list(user.account.id)).map((a) => a.id)).toEqual(ids);
    expect((await t.ik.agents.list(user.account.id, { limit: 2 })).map((a) => a.id)).toEqual(
      ids.slice(0, 2),
    );
    await t.ik.agents.revoke({
      accountId: user.account.id,
      agentId: ids[1] ?? "",
      by: "administrator",
    });
    t.clock.advanceSeconds(DAY);
    expect((await t.ik.agents.list(user.account.id)).map((a) => a.id)).toEqual([ids[2]]);
    const all = await t.ik.agents.list(user.account.id, { includeEnded: true });
    expect(all.map((a) => [a.id, a.revokeReason])).toEqual([
      [ids[0], null],
      [ids[1], "revoked_by_administrator"],
      [ids[2], null],
    ]);
    await expect(t.ik.agents.list(user.account.id, { limit: 0 })).rejects.toThrow(
      InvalidArgumentError,
    );
    await expect(t.ik.agents.list(user.account.id, { limit: 1001 })).rejects.toThrow(
      InvalidArgumentError,
    );
    expect(await t.ik.agents.get("agent:none")).toBeNull();
  });

  it("revokeAll ends every agent; sessions.revokeAll does not (Q3)", async () => {
    const t = agentSetup();
    const user = await principal(t);
    const a = await created(t, user.token);
    const b = await created(t, user.token);
    await t.ik.sessions.revokeAll(user.account.id);
    expect((await t.ik.agents.validate(a.token)).status).toBe("valid");
    t.clock.advanceSeconds(30);
    const again = await principal(t, user.account.email);
    expect(await t.ik.agents.revokeAll(again.account.id, { by: "principal" })).toBe(2);
    expect(await t.ik.agents.revokeAll(again.account.id)).toBe(0);
    for (const token of [a.token, b.token]) {
      expect(await t.ik.agents.validate(token)).toEqual({ status: "refused", reason: "revoked" });
    }
    expect(t.audit.ofType("agent.revoked").map((e) => [e.reason, e.method])).toEqual([
      ["revoked_all", "principal"],
      ["revoked_all", "principal"],
    ]);
    await expect(
      t.ik.agents.revokeAll(user.account.id, { by: "someone" as "principal" }),
    ).rejects.toThrow(InvalidArgumentError);
  });

  it("an agent outlives the session that created it", async () => {
    const t = agentSetup();
    const user = await principal(t);
    const agent = await created(t, user.token);
    await t.ik.sessions.revoke(user.token);
    expect((await t.ik.agents.validate(agent.token)).status).toBe("valid");
  });

  it("rotateToken: new token, same id; the old token stops; needs a fresh step-up", async () => {
    const t = agentSetup();
    const user = await principal(t);
    const agent = await created(t, user.token, { id: "agent:r" });
    const rotated = await t.ik.agents.rotateToken({ sessionToken: user.token, agentId: "agent:r" });
    if (rotated.status !== "rotated") throw new Error(`not rotated: ${rotated.status}`);
    expect(rotated.token).toMatch(TOKEN);
    expect(rotated.agent.id).toBe("agent:r");
    expect(await t.ik.agents.validate(agent.token)).toEqual({
      status: "refused",
      reason: "unknown",
    });
    expect(await t.ik.agents.validate(rotated.token)).toMatchObject({
      status: "valid",
      agent: { id: "agent:r" },
    });
    expect(t.audit.ofType("agent.token_rotated")).toEqual([
      expect.objectContaining({
        accountId: user.account.id,
        agentId: "agent:r",
        sessionId: user.session.id,
      }),
    ]);
    t.clock.advanceSeconds(301);
    expect(await t.ik.agents.rotateToken({ sessionToken: user.token, agentId: "agent:r" })).toEqual(
      {
        status: "step_up_required",
      },
    );
  });

  it("rotateToken: a refused event writes the old token back", async () => {
    const t = agentSetup();
    const user = await principal(t);
    const agent = await created(t, user.token);
    const emit = t.audit.emit.bind(t.audit);
    t.audit.emit = (event) => {
      if (event.type === "agent.token_rotated") throw new Error("sink down");
      return emit(event);
    };
    const error = await t.ik.agents
      .rotateToken({ sessionToken: user.token, agentId: agent.agent.id })
      .catch((e: unknown) => e);
    expect(error).toBeInstanceOf(OperationRolledBackError);
    expect((await t.ik.agents.validate(agent.token)).status).toBe("valid");
  });

  it("rotateToken: a refused event after a concurrent rotation throws the sink's error, not a rollback", async () => {
    const t = agentSetup();
    const user = await principal(t);
    const agent = await created(t, user.token);
    const emit = t.audit.emit.bind(t.audit);
    let release!: () => void;
    const gate = new Promise<void>((resolve) => (release = resolve));
    let enter!: () => void;
    const entered = new Promise<void>((resolve) => (enter = resolve));
    let first = true;
    const sinkDown = new Error("sink down");
    t.audit.emit = async (event) => {
      if (event.type === "agent.token_rotated" && first) {
        first = false;
        enter();
        await gate;
        throw sinkDown;
      }
      return emit(event);
    };
    const pending = t.ik.agents.rotateToken({ sessionToken: user.token, agentId: agent.agent.id });
    await entered;
    const winner = await t.ik.agents.rotateToken({
      sessionToken: user.token,
      agentId: agent.agent.id,
    });
    if (winner.status !== "rotated") throw new Error(`not rotated: ${winner.status}`);
    release();
    const error = await pending.catch((e: unknown) => e);
    // Nothing was rolled back: the old token stays dead, the winner's token works.
    expect(error).not.toBeInstanceOf(OperationRolledBackError);
    expect(error).toBe(sinkDown);
    expect(await t.ik.agents.validate(agent.token)).toEqual({
      status: "refused",
      reason: "unknown",
    });
    expect((await t.ik.agents.validate(winner.token)).status).toBe("valid");
  });

  it("rotateToken answers account_disabled for an account disabled after the session check", async () => {
    const inner = createMemoryStore();
    const innerAgents = inner.agents;
    if (!innerAgents) throw new Error("store has no agents");
    let disableOnRead: string | null = null;
    const store: IdentkitStore = {
      ...inner,
      agents: {
        ...innerAgents,
        // Runs between the session check and the account read of rotateToken.
        async findById(id) {
          if (disableOnRead !== null) await inner.accounts.setStatus(disableOnRead, "disabled");
          return innerAgents.findById(id);
        },
      },
    };
    const t = agentSetup({ store });
    const user = await principal(t);
    const agent = await created(t, user.token);
    disableOnRead = user.account.id;
    expect(
      await t.ik.agents.rotateToken({ sessionToken: user.token, agentId: agent.agent.id }),
    ).toEqual({ status: "account_disabled" });
  });

  it("rotateToken: a revoked or expired agent is ended; an unknown id is not_found", async () => {
    const t = agentSetup();
    const user = await principal(t);
    const revoked = await created(t, user.token);
    const short = await created(t, user.token, { expiresInDays: 1 });
    await t.ik.agents.revoke({
      accountId: user.account.id,
      agentId: revoked.agent.id,
      by: "principal",
    });
    expect(
      await t.ik.agents.rotateToken({ sessionToken: user.token, agentId: revoked.agent.id }),
    ).toEqual({ status: "ended" });
    expect(
      await t.ik.agents.rotateToken({ sessionToken: user.token, agentId: "agent:none" }),
    ).toEqual({
      status: "not_found",
    });
    t.clock.advanceSeconds(DAY);
    const fresh = await principal(t, user.account.email);
    expect(
      await t.ik.agents.rotateToken({ sessionToken: fresh.token, agentId: short.agent.id }),
    ).toEqual({ status: "ended" });
  });
});

describe("agents: import and purge", () => {
  it("import keeps the id and the existing prefix; validate accepts the imported token", async () => {
    const t = agentSetup();
    const user = await principal(t);
    const token = `agt_${randomBytes(32).toString("base64url")}`;
    const createdAt = addSeconds(t.clock.now(), -DAY);
    const input = {
      id: "agent:0b8d0c1e-6f0b-4d7c-9c55-3a8f6a0d2e11",
      accountId: user.account.id,
      name: "imported helper",
      scopes: ["jobs:read"],
      ref: "grant-42",
      createdAt,
      lastUsedAt: createdAt,
      expiresAt: addSeconds(t.clock.now(), 10 * DAY),
      token,
    };
    const imported = await t.ik.agents.import(input);
    expect(imported).toMatchObject({
      status: "imported",
      agent: {
        id: input.id,
        source: "import",
        legacyDigest: false,
        createdBySessionId: null,
        ref: "grant-42",
        createdAt,
      },
    });
    expect(await t.ik.agents.validate(token)).toMatchObject({
      status: "valid",
      agent: { id: input.id },
      ref: "grant-42",
    });
    expect(await t.ik.agents.import(input)).toMatchObject({ status: "already_imported" });
    expect(t.audit.ofType("agent.imported")).toEqual([
      expect.objectContaining({ agentId: input.id, method: "hmac-sha256", scopes: ["jobs:read"] }),
    ]);
    // The same token under another id, the id with another token, another account.
    expect(await t.ik.agents.import({ ...input, id: "agent:other" })).toEqual({
      status: "digest_taken",
    });
    expect(
      await t.ik.agents.import({ ...input, token: `agt_${randomBytes(32).toString("base64url")}` }),
    ).toEqual({ status: "id_taken" });
    const other = await principal(t);
    expect(await t.ik.agents.import({ ...input, accountId: other.account.id })).toEqual({
      status: "digest_taken",
    });
    // A token of another format, an expired agent, a too long lifetime.
    await expect(
      t.ik.agents.import({ ...input, id: "agent:p", token: `pat_${token.slice(4)}` }),
    ).rejects.toThrow(InvalidArgumentError);
    expect(
      await t.ik.agents.import({
        ...input,
        id: "agent:e",
        token: `agt_${randomBytes(32).toString("base64url")}`,
        expiresAt: t.clock.now(),
      }),
    ).toEqual({ status: "expired" });
    await expect(
      t.ik.agents.import({
        ...input,
        id: "agent:l",
        expiresAt: addSeconds(t.clock.now(), 31 * DAY),
      }),
    ).rejects.toThrow(InvalidArgumentError);
    await expect(
      t.ik.agents.import({ ...input, id: "agent:f", createdAt: addSeconds(t.clock.now(), 1) }),
    ).rejects.toThrow(InvalidArgumentError);
    expect(await t.ik.agents.import({ ...input, accountId: "none" })).toEqual({
      status: "no_account",
    });
  });

  it("import of a legacy SHA-256 digest works with acceptLegacyDigests and rotates to a keyed digest", async () => {
    const t = agentSetup({ agents: { acceptLegacyDigests: true } });
    const user = await principal(t);
    const token = `agt_${randomBytes(32).toString("base64url")}`;
    const imported = await t.ik.agents.import({
      id: "agent:legacy",
      accountId: user.account.id,
      name: "n",
      scopes: ["jobs:read"],
      expiresAt: addSeconds(t.clock.now(), DAY),
      sha256Digest: sha256(token).toUpperCase(),
    });
    expect(imported).toMatchObject({ status: "imported", agent: { legacyDigest: true } });
    expect(t.audit.ofType("agent.imported")[0]?.method).toBe("sha256");
    expect((await t.ik.agents.validate(token)).status).toBe("valid");
    // The plaintext import of the same token finds the legacy row.
    expect(
      await t.ik.agents.import({
        id: "agent:legacy",
        accountId: user.account.id,
        name: "n",
        scopes: ["jobs:read"],
        expiresAt: addSeconds(t.clock.now(), DAY),
        token,
      }),
    ).toMatchObject({ status: "already_imported" });
    const rotated = await t.ik.agents.rotateToken({
      sessionToken: user.token,
      agentId: "agent:legacy",
    });
    if (rotated.status !== "rotated") throw new Error("not rotated");
    expect(rotated.agent.legacyDigest).toBe(false);
    expect(await t.ik.agents.validate(token)).toEqual({ status: "refused", reason: "unknown" });
    // Turned off, a lone legacy row no longer validates.
    const off = agentSetup({ agents: { acceptLegacyDigests: true } });
    const owner = await principal(off);
    const legacyToken = `agt_${randomBytes(32).toString("base64url")}`;
    await off.ik.agents.import({
      id: "agent:l2",
      accountId: owner.account.id,
      name: "n",
      scopes: ["jobs:read"],
      expiresAt: addSeconds(off.clock.now(), DAY),
      sha256Digest: sha256(legacyToken),
    });
    const strict = agentSetup({ store: off.store, agents: { acceptLegacyDigests: false } });
    expect(await strict.ik.agents.validate(legacyToken)).toEqual({
      status: "refused",
      reason: "unknown",
    });
  });

  it("A13: an import never brings a revoked agent back", async () => {
    const t = agentSetup();
    const user = await principal(t);
    const input = {
      id: "agent:x",
      accountId: user.account.id,
      name: "n",
      scopes: ["jobs:read"],
      expiresAt: addSeconds(t.clock.now(), DAY),
      token: `agt_${randomBytes(32).toString("base64url")}`,
    };
    expect((await t.ik.agents.import(input)).status).toBe("imported");
    await t.ik.agents.revoke({
      accountId: user.account.id,
      agentId: "agent:x",
      by: "administrator",
    });
    expect(await t.ik.agents.import(input)).toEqual({ status: "revoked" });
    expect(await t.ik.agents.validate(input.token)).toEqual({
      status: "refused",
      reason: "revoked",
    });
  });

  it("a refused agent.imported rolls the import back", async () => {
    const t = agentSetup();
    const user = await principal(t);
    t.audit.emit = (event) => {
      if (event.type === "agent.imported") throw new Error("sink down");
    };
    const token = `agt_${randomBytes(32).toString("base64url")}`;
    await expect(
      t.ik.agents.import({
        id: "agent:x",
        accountId: user.account.id,
        name: "n",
        scopes: ["jobs:read"],
        expiresAt: addSeconds(t.clock.now(), DAY),
        token,
      }),
    ).rejects.toThrow(OperationRolledBackError);
    expect(await t.ik.agents.get("agent:x")).toBeNull();
    expect(await t.ik.agents.validate(token)).toEqual({ status: "refused", reason: "unknown" });
  });

  it("purge deletes agents that ended retentionDays ago, bounded per call", async () => {
    const t = agentSetup({ agents: { retentionDays: 1 } });
    const user = await principal(t);
    const short = await created(t, user.token, { expiresInDays: 1 });
    const revoked = await created(t, user.token);
    const live = await created(t, user.token);
    await t.ik.agents.revoke({
      accountId: user.account.id,
      agentId: revoked.agent.id,
      by: "principal",
    });
    expect(await t.ik.agents.purge()).toEqual({ deleted: 0 });
    t.clock.advanceSeconds(2 * DAY);
    expect(await t.ik.agents.purge({ limit: 1 })).toEqual({ deleted: 1 });
    expect(await t.ik.agents.purge()).toEqual({ deleted: 1 });
    const left = await t.ik.agents.list(user.account.id, { includeEnded: true });
    expect(left.map((a) => a.id)).toEqual([live.agent.id]);
    expect(await t.ik.agents.get(short.agent.id)).toBeNull();
    await expect(t.ik.agents.purge({ limit: 0 })).rejects.toThrow(InvalidArgumentError);
  });
});
