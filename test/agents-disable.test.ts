import { describe, expect, it } from "vitest";
import {
  AllSessionsRevokedHookError,
  createMemoryStore,
  type AgentOptions,
  type IdentkitStore,
} from "../src/index.js";
import { emailFirstPolicy, hookedTotpStore, setup } from "./helpers.js";
import { baseOAuthOptions } from "./oauth-helpers.js";
import { createOAuthTestClient } from "../src/testing/index.js";

const agentOptions: AgentOptions = { prefix: "agt_", allowedScopes: ["jobs:read"] };

async function caught(promise: Promise<unknown>): Promise<unknown> {
  try {
    await promise;
  } catch (error) {
    return error;
  }
  throw new Error("expected the call to throw");
}

type T = ReturnType<typeof setup>;

async function agentFor(t: T, token: string) {
  const result = await t.ik.agents.create({
    sessionToken: token,
    name: "helper",
    scopes: ["jobs:read"],
    expiresInDays: 7,
  });
  if (result.status !== "created") throw new Error(`agent not created: ${result.status}`);
  return result;
}

/** A memory store whose agent revocation (and, if set, grant end) throws while its flag is on. */
function brokenAgentStore() {
  const memory = createMemoryStore();
  const agents = memory.agents;
  const oauth = memory.oauth;
  if (!agents || !oauth) throw new Error("memory store has agents and oauth");
  const broken = { agents: true, grants: false };
  const store: IdentkitStore = {
    ...memory,
    agents: {
      ...agents,
      revokeAllForAccount: (...args) =>
        broken.agents
          ? Promise.reject(new Error("no such table: identkit_agents"))
          : agents.revokeAllForAccount(...args),
    },
    oauth: {
      ...oauth,
      deleteGrantsForAccount: (...args) =>
        broken.grants
          ? Promise.reject(new Error("no such table: identkit_oauth_grants"))
          : oauth.deleteGrantsForAccount(...args),
    },
  };
  return { store, broken };
}

describe("A4: accounts.disable revokes agents", () => {
  it("disable revokes every agent of the account and records it; a re-enable brings none back", async () => {
    const t = setup({ agents: agentOptions });
    const user = await t.signIn("disable-agents@example.org");
    const first = await agentFor(t, user.token);
    const second = await agentFor(t, user.token);
    await t.ik.accounts.disable(user.account.id);
    expect(await t.ik.agents.validate(first.token)).toEqual({
      status: "refused",
      reason: "revoked",
    });
    const rows = await t.ik.agents.list(user.account.id, { includeEnded: true });
    expect(rows.map((r) => r.revokeReason)).toEqual(["account_disabled", "account_disabled"]);
    expect(
      t.audit
        .ofType("agent.revoked")
        .map((e) => `${e.agentId} ${e.reason}`)
        .toSorted(),
    ).toEqual(
      [`${first.agent.id} account_disabled`, `${second.agent.id} account_disabled`].toSorted(),
    );
    // A store-level re-enable does not bring the agents back.
    await t.store.accounts.setStatus(user.account.id, "active");
    expect(await t.ik.agents.validate(second.token)).toEqual({
      status: "refused",
      reason: "revoked",
    });
  });

  it("validate refuses an agent of a disabled account by the joined status alone", async () => {
    const t = setup({ agents: agentOptions });
    const user = await t.signIn("status-only@example.org");
    const agent = await agentFor(t, user.token);
    // The status changes without the revocation, as a disable from outside identkit would.
    await t.store.accounts.setStatus(user.account.id, "disabled");
    expect(await t.ik.agents.validate(agent.token)).toEqual({
      status: "refused",
      reason: "account_disabled",
    });
  });

  it("disable revokes agents also when the agents option is not set", async () => {
    const store = createMemoryStore();
    const hashKey = new Uint8Array(32).fill(7);
    const withAgents = setup({ store, hashKey, agents: agentOptions });
    const user = await withAgents.signIn("earlier-config@example.org");
    const agent = await agentFor(withAgents, user.token);
    const without = setup({ store, hashKey });
    await without.ik.accounts.disable(user.account.id);
    expect(without.audit.ofType("agent.revoked")).toEqual([
      expect.objectContaining({ agentId: agent.agent.id, reason: "account_disabled" }),
    ]);
    await store.accounts.setStatus(user.account.id, "active");
    expect(await withAgents.ik.agents.validate(agent.token)).toEqual({
      status: "refused",
      reason: "revoked",
    });
  });

  it("a failing agent store still revokes the sessions; its error goes up; a retry revokes the agents", async () => {
    const { store, broken } = brokenAgentStore();
    const t = setup({ store, agents: agentOptions });
    const user = await t.signIn("broken-agents@example.org");
    const agent = await agentFor(t, user.token);
    await expect(t.ik.accounts.disable(user.account.id)).rejects.toThrow(
      "no such table: identkit_agents",
    );
    expect(await t.ik.sessions.validate(user.token)).toBeNull();
    expect(t.audit.ofType("account.disabled")).toHaveLength(1);
    // The row stands, but the joined account status refuses it.
    expect(await t.ik.agents.validate(agent.token)).toEqual({
      status: "refused",
      reason: "account_disabled",
    });
    broken.agents = false;
    await t.ik.accounts.disable(user.account.id);
    expect(t.audit.ofType("agent.revoked").map((e) => e.reason)).toEqual(["account_disabled"]);
    await store.accounts.setStatus(user.account.id, "active");
    expect(await t.ik.agents.validate(agent.token)).toEqual({
      status: "refused",
      reason: "revoked",
    });
  });

  it("rule: hook error wins - it carries the agent store error, and the message names the retry", async () => {
    const hookDown = new Error("hook down");
    const { store } = brokenAgentStore();
    const t = setup({
      store,
      agents: agentOptions,
      onAllSessionsRevoked: () => {
        throw hookDown;
      },
    });
    const user = await t.signIn("hook-agents@example.org");
    await agentFor(t, user.token);
    const error = await caught(t.ik.accounts.disable(user.account.id));
    expect(error).toBeInstanceOf(AllSessionsRevokedHookError);
    const hookError = error as AllSessionsRevokedHookError;
    expect(hookError.cause).toBe(hookDown);
    expect(hookError.tokenRevocationError).toBeUndefined();
    expect(hookError.grantRevocationError).toBeUndefined();
    expect(hookError.agentRevocationError).toEqual(new Error("no such table: identkit_agents"));
    expect(hookError.message).toBe(
      "onAllSessionsRevoked failed after the revocation, and the revocation of the agents " +
        "failed (no such table: identkit_agents); call accounts.disable again",
    );
  });

  it("rule: grant store error before agent store error - without hook and sink errors the grant error goes up", async () => {
    const { store, broken } = brokenAgentStore();
    broken.grants = true;
    const t = setup({ store, agents: agentOptions, oauth: baseOAuthOptions });
    const user = await t.signIn("grant-then-agent@example.org");
    const client = await createOAuthTestClient(t.ik.oauth);
    await client.connect(user.account.id);
    await agentFor(t, user.token);
    await expect(t.ik.accounts.disable(user.account.id)).rejects.toThrow(
      "no such table: identkit_oauth_grants",
    );
    broken.grants = false;
    await expect(t.ik.accounts.disable(user.account.id)).rejects.toThrow(
      "no such table: identkit_agents",
    );
    broken.agents = false;
    await t.ik.accounts.disable(user.account.id);
    expect(t.audit.ofType("agent.revoked")).toHaveLength(1);
  });

  it("a TOTP enrolment cleanup that disables the account revokes its agents", async () => {
    const { inner, store, hooks } = hookedTotpStore();
    const t = setup({ store, agents: agentOptions });
    const user = await t.signIn("totp-cleanup@example.org");
    const agent = await agentFor(t, user.token);
    const start = await t.ik.totp.startEnrolment(user.token);
    if (start.status !== "ok") throw new Error("denied");
    hooks.beforeActivate = async () => {
      await inner.sessions.revoke(user.session.id, t.clock.now(), "test");
    };
    hooks.failTotpDelete = 3;
    await expect(
      t.ik.totp.confirmEnrolment(user.token, {
        factorId: start.factorId,
        code: t.totpCode(start.secret),
      }),
    ).rejects.toThrow("store unavailable");
    expect((await inner.accounts.findById(user.account.id))?.status).toBe("disabled");
    expect(t.audit.ofType("agent.revoked")).toEqual([
      expect.objectContaining({ agentId: agent.agent.id, reason: "account_disabled" }),
    ]);
    await inner.accounts.setStatus(user.account.id, "active");
    expect(await t.ik.agents.validate(agent.token)).toEqual({
      status: "refused",
      reason: "revoked",
    });
  });

  it("a passkey registration cleanup that disables the account revokes its agents", async () => {
    const inner = createMemoryStore();
    let deleteFailures = 0;
    let afterActivate: (() => Promise<void>) | null = null;
    const store: IdentkitStore = {
      ...inner,
      credentials: {
        ...inner.credentials,
        activate: async (...args) => {
          const result = await inner.credentials.activate(...args);
          const hook = afterActivate;
          afterActivate = null;
          if (hook) await hook();
          return result;
        },
        delete: async (...args) => {
          if (deleteFailures > 0) {
            deleteFailures -= 1;
            throw new Error("connection reset");
          }
          return inner.credentials.delete(...args);
        },
      },
    };
    const t = setup({
      store,
      policy: { ...emailFirstPolicy, createAccountOnFirstSignIn: true },
      agents: agentOptions,
    });
    const user = await t.signIn("passkey-cleanup@example.org");
    const agent = await agentFor(t, user.token);
    const { token } = await t.ik.passkeys.issueEnrollmentToken(user.account.id);
    const start = await t.ik.passkeys.startRegistration({ enrollmentToken: token });
    if (start.status !== "ok") throw new Error("denied");
    afterActivate = async () => {
      await t.ik.passkeys.revokeEnrollmentTokens(user.account.id);
      deleteFailures = 2;
    };
    await expect(
      t.ik.passkeys.finishRegistration(
        { enrollmentToken: token },
        t.authenticator.register(start.options),
      ),
    ).rejects.toThrow("connection reset");
    expect((await t.ik.accounts.get(user.account.id))?.status).toBe("disabled");
    expect(t.audit.ofType("agent.revoked")).toEqual([
      expect.objectContaining({ agentId: agent.agent.id, reason: "account_disabled" }),
    ]);
    await inner.accounts.setStatus(user.account.id, "active");
    expect(await t.ik.agents.validate(agent.token)).toEqual({
      status: "refused",
      reason: "revoked",
    });
  });
});
