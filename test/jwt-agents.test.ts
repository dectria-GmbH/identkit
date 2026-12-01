import { createHash, randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  createMemoryStore,
  createWebCryptoJwtSigner,
  type AgentOptions,
  type IdentkitStore,
} from "../src/index.js";
import { addSeconds } from "../src/clock.js";
import { setup } from "./helpers.js";
import { keyPair } from "./jwt-helpers.js";

const ed = keyPair("EdDSA");

const payloadOf = (token: string) =>
  JSON.parse(Buffer.from(token.split(".")[1] ?? "", "base64url").toString()) as Record<
    string,
    unknown
  >;

/**
 * identkit with agents and jwt. Pass the store and hash key of an earlier instance to restart
 * it with other agent options; `agents` options merge over the base options.
 */
function jwtSetup(
  options: { store?: IdentkitStore; hashKey?: Uint8Array; agents?: Partial<AgentOptions> } = {},
) {
  const store = options.store ?? createMemoryStore();
  const hashKey = options.hashKey ?? randomBytes(32);
  const t = setup({
    store,
    hashKey,
    agents: { prefix: "agt_", allowedScopes: ["jobs:read", "jobs:write"], ...options.agents },
    jwt: {
      issuer: "https://id.example.com",
      signer: createWebCryptoJwtSigner({
        keys: { a: { alg: "EdDSA", privateKey: ed.pem } },
        activeKeyId: "a",
      }),
      audiences: {
        sync: { sources: ["session", "agent"] },
        browser: { sources: ["session"] },
        service: { sources: ["subject"] },
      },
    },
  });
  return { ...t, store, hashKey };
}

async function agentJwt(expiresInDays = 7) {
  const t = jwtSetup();
  const user = await t.signIn(`jwt-agent-${Math.random().toString(36).slice(2)}@example.org`);
  const created = await t.ik.agents.create({
    sessionToken: user.token,
    name: "helper",
    scopes: ["jobs:read"],
    expiresInDays,
    ref: "grant-3",
    id: "agent:j1",
  });
  if (created.status !== "created") throw new Error(created.status);
  return { t, user, token: created.token, agent: created.agent };
}

describe("jwt from agents", () => {
  it("mints sub (the principal) and act.sub (the agent), no sid; method agent", async () => {
    const { t, user, token, agent } = await agentJwt();
    const seen: unknown[] = [];
    const issued = await t.ik.jwt.issue({
      audience: "sync",
      source: { kind: "agent", token },
      claims: (source) => {
        seen.push(source);
        return { scope: source.agent?.scopes.join(" ") ?? "" };
      },
    });
    if (issued.status !== "issued") throw new Error(issued.reason);
    const payload = payloadOf(issued.token);
    expect(payload).toMatchObject({
      sub: user.account.id,
      act: { sub: "agent:j1" },
      aud: "sync",
      scope: "jobs:read",
    });
    expect(payload).not.toHaveProperty("sid");
    expect(seen).toEqual([
      {
        kind: "agent",
        accountId: user.account.id,
        sessionId: null,
        device: null,
        agent: { id: "agent:j1", scopes: ["jobs:read"], ref: "grant-3" },
        expiresAt: agent.expiresAt,
      },
    ]);
    expect(t.audit.ofType("jwt.issued").at(-1)).toMatchObject({
      method: "agent",
      agentId: "agent:j1",
      accountId: user.account.id,
    });
    expect(t.audit.ofType("jwt.issued").at(-1)).not.toHaveProperty("sessionId");
    // A use of the agent token, as at agents.validate.
    expect(t.audit.ofType("agent.used")).toHaveLength(1);
    expect(await t.ik.jwt.issue({ audience: "browser", source: { kind: "agent", token } })).toEqual(
      { status: "refused", reason: "source_not_allowed" },
    );
  });

  it("J3 and J4 for agents: never past the agent's end; a revoked agent or disabled account mints nothing", async () => {
    const { t, user, token, agent } = await agentJwt(1);
    t.clock.advanceSeconds(86_400 - 60);
    const issued = await t.ik.jwt.issue({
      audience: "sync",
      source: { kind: "agent", token },
      ttlSeconds: 300,
    });
    if (issued.status !== "issued") throw new Error(issued.reason);
    expect(issued.expiresAt).toEqual(agent.expiresAt);

    const second = await agentJwt();
    await second.t.ik.agents.revoke({
      accountId: second.user.account.id,
      agentId: second.agent.id,
      by: "principal",
    });
    expect(
      await second.t.ik.jwt.issue({
        audience: "sync",
        source: { kind: "agent", token: second.token },
      }),
    ).toEqual({ status: "refused", reason: "no_source" });

    const third = await agentJwt();
    await third.t.ik.accounts.disable(third.user.account.id);
    expect(
      await third.t.ik.jwt.issue({
        audience: "sync",
        source: { kind: "agent", token: third.token },
      }),
    ).toEqual({ status: "refused", reason: "no_source" });
    expect(
      await t.ik.jwt.issue({ audience: "sync", source: { kind: "agent", token: "agt_short" } }),
    ).toEqual({ status: "refused", reason: "no_source" });
    expect(user.account.id).toBeTruthy();
  });

  it("verify with checkSource reads the agent: revoked or of another account is source_ended", async () => {
    const { t, user, token, agent } = await agentJwt();
    const issued = await t.ik.jwt.issue({ audience: "sync", source: { kind: "agent", token } });
    if (issued.status !== "issued") throw new Error(issued.reason);
    expect(
      (await t.ik.jwt.verify(issued.token, { audience: "sync", checkSource: true })).status,
    ).toBe("valid");
    // A token from sign that names this agent for another account.
    const other = await t.signIn("jwt-agent-other@example.org");
    const signed = await t.ik.jwt.sign({
      audience: "service",
      subject: { accountId: other.account.id, agentId: agent.id },
    });
    if (signed.status !== "issued") throw new Error(signed.reason);
    expect(await t.ik.jwt.verify(signed.token, { audience: "service", checkSource: true })).toEqual(
      {
        status: "refused",
        reason: "source_ended",
      },
    );
    // An agent id of the consumer's own system.
    const own = await t.ik.jwt.sign({
      audience: "service",
      subject: { accountId: user.account.id, agentId: "agent-of-my-own" },
    });
    if (own.status !== "issued") throw new Error(own.reason);
    expect(await t.ik.jwt.verify(own.token, { audience: "service", checkSource: true })).toEqual({
      status: "refused",
      reason: "source_ended",
    });
    await t.ik.agents.revoke({ accountId: user.account.id, agentId: agent.id, by: "principal" });
    expect(await t.ik.jwt.verify(issued.token, { audience: "sync", checkSource: true })).toEqual({
      status: "refused",
      reason: "source_ended",
    });
    // Without checkSource the token stays valid until it expires (the exposure window).
    expect((await t.ik.jwt.verify(issued.token, { audience: "sync" })).status).toBe("valid");
  });

  it("checkSource refuses an agent jwt once the operator no longer allows any of the agent's scopes", async () => {
    const { t, token } = await agentJwt();
    const issued = await t.ik.jwt.issue({ audience: "sync", source: { kind: "agent", token } });
    if (issued.status !== "issued") throw new Error(issued.reason);

    const restarted = jwtSetup({
      store: t.store,
      hashKey: t.hashKey,
      agents: { allowedScopes: ["jobs:write"] },
    });
    expect(await restarted.ik.agents.validate(token)).toEqual({
      status: "refused",
      reason: "no_allowed_scope",
    });
    expect(
      await restarted.ik.jwt.verify(issued.token, { audience: "sync", checkSource: true }),
    ).toEqual({ status: "refused", reason: "source_ended" });
    // An agent that keeps one allowed scope still passes.
    const kept = jwtSetup({
      store: t.store,
      hashKey: t.hashKey,
      agents: { allowedScopes: ["jobs:read", "reports:read"] },
    });
    expect(
      (await kept.ik.jwt.verify(issued.token, { audience: "sync", checkSource: true })).status,
    ).toBe("valid");
  });

  it("checkSource refuses an agent jwt of a legacy digest once legacy digests are turned off", async () => {
    const legacy = jwtSetup({ agents: { acceptLegacyDigests: true } });
    const user = await legacy.signIn("jwt-agent-legacy@example.org");
    const token = `agt_${randomBytes(32).toString("base64url")}`;
    await legacy.ik.agents.import({
      id: "agent:legacy",
      accountId: user.account.id,
      name: "n",
      scopes: ["jobs:read"],
      expiresAt: addSeconds(legacy.clock.now(), 86_400),
      sha256Digest: createHash("sha256").update(token).digest("hex"),
    });
    const issued = await legacy.ik.jwt.issue({
      audience: "sync",
      source: { kind: "agent", token },
    });
    if (issued.status !== "issued") throw new Error(issued.reason);
    expect(
      (await legacy.ik.jwt.verify(issued.token, { audience: "sync", checkSource: true })).status,
    ).toBe("valid");

    const strict = jwtSetup({ store: legacy.store, hashKey: legacy.hashKey });
    expect(await strict.ik.agents.validate(token)).toEqual({
      status: "refused",
      reason: "unknown",
    });
    expect(
      await strict.ik.jwt.verify(issued.token, { audience: "sync", checkSource: true }),
    ).toEqual({ status: "refused", reason: "source_ended" });
  });

  it("after rotateToken, checkSource refuses tokens of the old agent token, not of the new one", async () => {
    const { t, user, token, agent } = await agentJwt();
    const before = await t.ik.jwt.issue({ audience: "sync", source: { kind: "agent", token } });
    if (before.status !== "issued") throw new Error(before.reason);
    expect(payloadOf(before.token)["agent_token_binding"]).toMatch(/^[0-9a-f]{32}$/);
    const rotated = await t.ik.agents.rotateToken({ sessionToken: user.token, agentId: agent.id });
    if (rotated.status !== "rotated") throw new Error(rotated.status);
    // Minted in the same second as the rotation: the binding has no clock granularity.
    const after = await t.ik.jwt.issue({
      audience: "sync",
      source: { kind: "agent", token: rotated.token },
    });
    if (after.status !== "issued") throw new Error(after.reason);
    expect(payloadOf(after.token)["agent_token_binding"]).not.toBe(
      payloadOf(before.token)["agent_token_binding"],
    );
    expect(await t.ik.jwt.verify(before.token, { audience: "sync", checkSource: true })).toEqual({
      status: "refused",
      reason: "source_ended",
    });
    expect(
      (await t.ik.jwt.verify(after.token, { audience: "sync", checkSource: true })).status,
    ).toBe("valid");
    // Without checkSource a rotation ends nothing before exp.
    expect((await t.ik.jwt.verify(before.token, { audience: "sync" })).status).toBe("valid");
  });

  it("a token from sign that names a live agent of the same principal refuses under checkSource", async () => {
    const { t, user, token, agent } = await agentJwt();
    const signed = await t.ik.jwt.sign({
      audience: "service",
      subject: { accountId: user.account.id, agentId: agent.id },
    });
    if (signed.status !== "issued") throw new Error(signed.reason);
    expect(payloadOf(signed.token)).not.toHaveProperty("agent_token_binding");
    expect(await t.ik.jwt.verify(signed.token, { audience: "service", checkSource: true })).toEqual(
      { status: "refused", reason: "source_ended" },
    );
    // The binding is a reserved claim: no custom claim can set it.
    await expect(
      t.ik.jwt.sign({
        audience: "service",
        subject: { accountId: user.account.id, agentId: agent.id },
        claims: { agent_token_binding: "0".repeat(32) },
      }),
    ).rejects.toThrow(/reserved claim "agent_token_binding"/);
    await expect(
      t.ik.jwt.issue({
        audience: "sync",
        source: { kind: "agent", token },
        claims: { agent_token_binding: "0".repeat(32) },
      }),
    ).rejects.toThrow(/reserved claim "agent_token_binding"/);
  });
});
