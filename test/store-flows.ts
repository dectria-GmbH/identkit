import { createHash, randomBytes } from "node:crypto";
import { expect, it } from "vitest";
import type { IdentkitStore } from "../src/storage/types.js";
import { mfaPolicy, otherCode, setup, STEP, testConfig } from "./helpers.js";
import { googleClaims, guid, msClaims, oidcSetup, TENANT } from "./oidc-helpers.js";
import { oauthSetup, RESOURCE } from "./oauth-helpers.js";
import { createOAuthTestClient } from "../src/testing/index.js";
import { runDeviceReuseCases } from "./device-reuse-cases.js";

const sha = (value: string) => createHash("sha256").update(value).digest("hex");

/**
 * A store whose agent digest writes wait at a barrier during a round, so every call of the round
 * reads the agent before any call writes. A call that ends before its write fails the round.
 */
function agentWriteRound(inner: IdentkitStore) {
  const agents = inner.agents;
  if (!agents) throw new Error("the store has agents");
  let round: { size: number; arrived: number; gate: PromiseWithResolvers<void> } | null = null;
  const store: IdentkitStore = {
    ...inner,
    agents: {
      ...agents,
      replaceDigest: async (...args) => {
        const open = round;
        if (open) {
          open.arrived += 1;
          if (open.arrived === open.size) {
            round = null;
            open.gate.resolve();
          }
          await open.gate.promise;
        }
        return agents.replaceDigest(...args);
      },
    },
  };
  async function run<T>(size: number, call: () => Promise<T>): Promise<T[]> {
    const gate = Promise.withResolvers<void>();
    gate.promise.catch(() => undefined);
    round = { size, arrived: 0, gate };
    const settled = async (pending: Promise<T>) => {
      try {
        return await pending;
      } finally {
        if (round?.gate === gate) {
          round = null;
          gate.reject(new Error("a call ended before its digest write"));
        }
      }
    };
    return Promise.all(Array.from({ length: size }, () => settled(call())));
  }
  return { store, run };
}

/**
 * End-to-end flows against a database store: the services on top of the store, with parallel
 * calls where a single-use or limit rule must hold. Call it inside the describe block whose
 * setup creates the store.
 */
export function runStoreFlows(name: string, store: () => IdentkitStore) {
  it(`flows: e-mail sign-in, attempt limit and single use against ${name}`, async () => {
    const t = setup({ store: store() });
    const first = await t.codeFor("flows-person@example.org");
    const guesses = await Promise.all(
      Array.from({ length: 10 }, () =>
        t.ik.emailSignIn.verifyCode({ flowId: first.flowId, code: otherCode(first.code) }),
      ),
    );
    expect(guesses.every((g) => g.status === "failed")).toBe(true);
    expect((await store().otp.findById(first.flowId))?.attempts).toBe(
      testConfig.emailOtp.maxAttemptsPerCode,
    );

    t.clock.advanceSeconds(testConfig.emailOtp.resendCooldownSeconds);
    const second = await t.codeFor("flows-person@example.org");
    const uses = await Promise.all(
      Array.from({ length: 5 }, () => t.ik.emailSignIn.verifyCode(second)),
    );
    expect(uses.filter((u) => u.status === "signed_in")).toHaveLength(1);
  });

  it(`flows: passkey registration, sign-in, step-up and approval against ${name}`, async () => {
    const t = setup({ store: store() });
    const user = await t.userWithPasskey("flows-passkey@example.org");
    const { options } = await t.ik.passkeys.startSignIn();
    const assertion = t.authenticator.assert(options);
    expect((await t.ik.passkeys.finishSignIn(assertion)).status).toBe("signed_in");
    expect((await t.ik.passkeys.finishSignIn(assertion)).status).toBe("failed");

    const stepUp = await t.ik.stepUp.startPasskey(user.token);
    if (stepUp.status !== "ok") throw new Error("denied");
    const granted = await t.ik.stepUp.finishPasskey(
      user.token,
      t.authenticator.assert(stepUp.options),
    );
    if (granted.status !== "granted") throw new Error("not granted");
    expect((await t.ik.sessions.requireStepUp(granted.token, { methods: ["passkey"] })).ok).toBe(
      true,
    );

    const payloadHash = "b".repeat(64);
    const approval = await t.ik.approvals.start({ sessionToken: granted.token, payloadHash });
    if (approval.status !== "ok" || approval.level !== "signature") throw new Error("denied");
    const response = t.authenticator.assert(approval.options);
    expect(
      (await t.ik.approvals.verify({ sessionToken: granted.token, payloadHash, response })).status,
    ).toBe("approved");
    expect(
      (await t.ik.approvals.verify({ sessionToken: granted.token, payloadHash, response })).status,
    ).toBe("failed");
  });

  it(`flows: TOTP enrolment, second factor, replay and code approval against ${name}`, async () => {
    const t = setup({
      store: store(),
      policy: { ...mfaPolicy, approvalEvidenceLevels: ["signature", "code-confirmation"] },
    });
    const user = await t.signIn("flows-totp@example.org");
    const { secret } = await t.enrolTotp(user.token);
    const row = await store().totp.findActive(user.account.id);
    expect(row?.sealedSecret).not.toContain(secret);

    // Parallel step-ups with one code on five sessions: exactly one wins.
    t.clock.advanceSeconds(STEP);
    const tokens = [user.token];
    for (let i = 0; i < 4; i += 1) {
      const { flowId, code } = await t.codeFor("flows-totp@example.org");
      const pending = await t.ik.emailSignIn.verifyCode({ flowId, code });
      if (pending.status !== "second_factor_required") throw new Error(pending.status);
      t.clock.advanceSeconds(STEP);
      const done = await t.ik.totp.verifySecondFactor(pending.pendingToken, {
        code: t.totpCode(secret),
      });
      if (done.status !== "signed_in") throw new Error(done.status);
      tokens.push(done.token);
    }
    t.clock.advanceSeconds(STEP);
    const code = t.totpCode(secret);
    const results = await Promise.all(
      tokens.map((token) => t.ik.stepUp.verifyTotp(token, { code })),
    );
    expect(results.filter((r) => r.status === "granted")).toHaveLength(1);

    // A code approval consumes its step: the same code cannot approve twice.
    t.clock.advanceSeconds(STEP);
    const live = results.find((r) => r.status === "granted");
    if (live?.status !== "granted") throw new Error("no step-up");
    const payloadHash = "d".repeat(64);
    const approvalCode = t.totpCode(secret);
    const approvals = await Promise.all(
      [0, 1].map(async () => {
        const start = await t.ik.approvals.start({
          sessionToken: live.token,
          payloadHash,
          levels: ["code-confirmation"],
        });
        if (start.status !== "ok" || start.level !== "code-confirmation") {
          throw new Error("denied");
        }
        return t.ik.approvals.verify({
          sessionToken: live.token,
          payloadHash,
          approvalId: start.approvalId,
          code: approvalCode,
        });
      }),
    );
    expect(approvals.filter((a) => a.status === "approved")).toHaveLength(1);
  });

  it(`flows: session idle timeout against ${name}`, async () => {
    const t = setup({ store: store() });
    const { token } = await t.signIn("flows-session@example.org");
    t.clock.advanceSeconds(testConfig.sessions.idleTimeoutSeconds - 1);
    expect(await t.ik.sessions.validate(token)).not.toBeNull();
    t.clock.advanceSeconds(testConfig.sessions.idleTimeoutSeconds);
    expect(await t.ik.sessions.validate(token)).toBeNull();
  });

  it(`flows: OIDC binding, import, one link per account and concurrent first sign-ins against ${name}`, async () => {
    const t = await oidcSetup({ store: store() });
    const tag = guid().slice(-8);
    const claims = msClaims(`flows-oidc-${tag}@contoso.example`);
    const first = await t.signInWith("microsoft", claims);
    if (first.status !== "signed_in") throw new Error(first.status);
    expect(first.session.authMethods).toEqual(["oidc"]);
    expect((await t.ik.sessions.validate(first.token))?.authMethods).toEqual(["oidc"]);
    const again = await t.signInWith("microsoft", claims);
    if (again.status !== "signed_in") throw new Error(again.status);
    expect(again.account.id).toBe(first.account.id);
    expect(await t.signInWith("google", googleClaims(`flows-oidc-${tag}@contoso.example`))).toEqual(
      { status: "refused", reason: "account_has_link" },
    );

    const legacy = await t.ik.accounts.create({ email: `flows-legacy-${tag}@example.org` });
    if (legacy.status !== "created") throw new Error("no account");
    const objectId = guid();
    const imports = await Promise.all(
      [0, 1, 2].map(() =>
        t.ik.oidc.importLink({
          accountId: legacy.account.id,
          provider: "microsoft",
          tenantId: TENANT,
          objectId,
        }),
      ),
    );
    expect(imports.filter((r) => r.status === "imported")).toHaveLength(1);
    expect(imports.filter((r) => r.status === "already_linked")).toHaveLength(2);
    const migrated = await t.signInWith(
      "microsoft",
      msClaims("anything@contoso.example", { oid: objectId, xms_edov: false }),
    );
    if (migrated.status !== "signed_in") throw new Error(migrated.status);
    expect(migrated.account.id).toBe(legacy.account.id);

    const raced = googleClaims(`flows-race-${tag}@example.org`);
    const results = await Promise.all([0, 1, 2].map(() => t.signInWith("google", raced)));
    const accounts = new Set(
      results.map((r) => (r.status === "signed_in" ? r.account.id : r.status)),
    );
    expect(accounts.size).toBe(1);
    expect(await t.ik.oidc.listLinks(String([...accounts][0]))).toHaveLength(1);
  });

  it(`flows: API tokens, cap under parallel creates, verify, lastUsedAt, revoke and disable against ${name}`, async () => {
    const t = setup({
      store: store(),
      apiTokens: {
        prefix: "pat_",
        allowedScopes: ["read", "write"],
        maxActiveTokensPerAccount: 3,
        acceptLegacyDigests: true,
      },
    });
    const tag = randomBytes(6).toString("hex");
    const created = await t.ik.accounts.create({ email: `flows-tokens-${tag}@example.org` });
    if (created.status !== "created") throw new Error(created.status);
    const accountId = created.account.id;
    const results = await Promise.all(
      Array.from({ length: 8 }, () =>
        t.ik.apiTokens.create({
          accountId,
          name: "ci",
          scopes: ["write", "read"],
          expiresInDays: 7,
        }),
      ),
    );
    const tokens = results.flatMap((r) => (r.status === "created" ? [r] : []));
    expect(tokens).toHaveLength(3);
    expect(results.filter((r) => r.status === "limit_reached")).toHaveLength(5);
    const [first, second] = tokens;
    if (!first || !second) throw new Error("no tokens");

    const verified = await Promise.all([0, 1, 2, 3].map(() => t.ik.apiTokens.verify(first.token)));
    expect(verified.every((v) => v.status === "valid")).toBe(true);
    expect(verified[0]).toEqual({
      status: "valid",
      accountId,
      tokenId: first.apiToken.id,
      scopes: ["write", "read"],
      expiresAt: first.apiToken.expiresAt,
    });
    expect(t.audit.ofType("api_token.used")).toHaveLength(1);
    t.clock.advanceSeconds(3600);
    await t.ik.apiTokens.verify(first.token);
    expect(t.audit.ofType("api_token.used")).toHaveLength(2);
    const listed = await t.ik.apiTokens.list(accountId);
    expect(listed).toHaveLength(3);
    expect(listed.find((v) => v.id === first.apiToken.id)?.lastUsedAt).toEqual(t.clock.now());

    expect(await t.ik.apiTokens.revoke({ accountId, tokenId: first.apiToken.id })).toBe(true);
    expect(await t.ik.apiTokens.verify(first.token)).toEqual({
      status: "refused",
      reason: "revoked",
    });

    // A legacy SHA-256 digest imports, verifies, and counts against the cap.
    const legacyToken = `pat_${randomBytes(32).toString("base64url")}`;
    const imported = await t.ik.apiTokens.import({
      accountId,
      name: "legacy",
      scopes: ["read"],
      expiresAt: new Date(t.clock.now().getTime() + 86_400_000),
      sha256Digest: createHash("sha256").update(legacyToken).digest("hex"),
    });
    expect(imported.status).toBe("imported");
    expect((await t.ik.apiTokens.verify(legacyToken)).status).toBe("valid");
    expect(
      (await t.ik.apiTokens.create({ accountId, name: "x", scopes: ["read"], expiresInDays: 7 }))
        .status,
    ).toBe("limit_reached");

    t.clock.advanceSeconds(7 * 86_400);
    expect(await t.ik.apiTokens.verify(second.token)).toEqual({
      status: "refused",
      reason: "expired",
    });
    await t.ik.accounts.disable(accountId);
    expect(await t.ik.apiTokens.verify(legacyToken)).toEqual({
      status: "refused",
      reason: "revoked",
    });
    expect(await t.ik.apiTokens.list(accountId)).toEqual([]);
  });

  it(`flows: API tokens, one token in two forms on two accounts never verifies against ${name}`, async () => {
    const t = setup({
      store: store(),
      apiTokens: { prefix: "pat_", allowedScopes: ["read", "write"], acceptLegacyDigests: true },
    });
    const tag = randomBytes(6).toString("hex");
    const ids: string[] = [];
    for (const who of ["a", "b"]) {
      const created = await t.ik.accounts.create({
        email: `flows-twice-${who}-${tag}@example.org`,
      });
      if (created.status !== "created") throw new Error(created.status);
      ids.push(created.account.id);
    }
    const [a, b] = ids;
    if (!a || !b) throw new Error("no accounts");
    const base = {
      name: "twice",
      scopes: ["read"],
      expiresAt: new Date(t.clock.now().getTime() + 86_400_000),
    };

    // Legacy first: the plaintext import finds the legacy row.
    const first = `pat_${randomBytes(32).toString("base64url")}`;
    expect(
      (
        await t.ik.apiTokens.import({
          ...base,
          accountId: a,
          sha256Digest: createHash("sha256").update(first).digest("hex"),
        })
      ).status,
    ).toBe("imported");
    expect(await t.ik.apiTokens.import({ ...base, accountId: b, token: first })).toEqual({
      status: "digest_taken",
    });
    expect(await t.ik.apiTokens.verify(first)).toMatchObject({ status: "valid", accountId: a });

    // Keyed first: both rows stand, and verify refuses whatever order the store returns.
    const second = `pat_${randomBytes(32).toString("base64url")}`;
    expect((await t.ik.apiTokens.import({ ...base, accountId: b, token: second })).status).toBe(
      "imported",
    );
    expect(
      (
        await t.ik.apiTokens.import({
          ...base,
          accountId: a,
          sha256Digest: createHash("sha256").update(second).digest("hex"),
        })
      ).status,
    ).toBe("imported");
    const results = await Promise.all(
      Array.from({ length: 5 }, () => t.ik.apiTokens.verify(second)),
    );
    for (const result of results) {
      expect(result).toEqual({ status: "refused", reason: "ambiguous" });
    }
  });

  it(`flows: device sessions, one live session per device and the cap under parallel creates against ${name}`, async () => {
    const t = setup({ store: store(), devices: { endSourceSession: false, maxPerAccount: 10 } });
    const user = await t.signIn("flows-devices@example.org");
    const same = await Promise.all(
      Array.from({ length: 20 }, () =>
        t.ik.devices.create({ sessionToken: user.token, deviceId: "flows-phone" }),
      ),
    );
    expect(same.every((r) => r.status === "created")).toBe(true);
    expect(await t.ik.devices.list(user.account.id)).toHaveLength(1);
    const valid = await Promise.all(
      same.map((r) =>
        r.status === "created" ? t.ik.devices.validate(r.token) : Promise.resolve(null),
      ),
    );
    expect(valid.filter((v) => v !== null)).toHaveLength(1);

    const other = await t.signIn("flows-devices-2@example.org");
    const many = await Promise.all(
      Array.from({ length: 20 }, (_, i) =>
        t.ik.devices.create({ sessionToken: other.token, deviceId: `flows-device-${i}` }),
      ),
    );
    expect(many.filter((r) => r.status === "created")).toHaveLength(10);
    expect(many.filter((r) => r.status === "limit_reached")).toHaveLength(10);
    expect(await t.ik.devices.list(other.account.id)).toHaveLength(10);
  });

  it(`flows: device refresh, a retired token after a lost-response refresh ends the session against ${name}`, async () => {
    const t = setup({
      store: store(),
      devices: { endSourceSession: false, refresh: { enabled: true } },
    });
    const user = await t.signIn("flows-devices-refresh@example.org");
    const result = await t.ik.devices.create({ sessionToken: user.token, deviceId: "flows-m1" });
    if (result.status !== "created") throw new Error(result.status);
    const refresh = async (token: string) => {
      const r = await t.ik.devices.refresh({ token });
      if (r.status !== "refreshed") throw new Error(r.reason);
      return r.token;
    };
    const t1 = result.token;
    expect(await t.ik.devices.validate(t1)).not.toBeNull();
    const device = await refresh(t1);
    const attacker = await refresh(t1);
    expect(await t.ik.devices.validate(attacker)).not.toBeNull();
    // The device's token was retired by the lost-response refresh: it ends the session.
    expect(await t.ik.devices.validate(device)).toBeNull();
    expect(await t.ik.devices.validate(attacker)).toBeNull();
    expect((await store().sessions.findById(result.session.id))?.revokeReason).toBe(
      "refresh_reuse",
    );
  });

  runDeviceReuseCases(name, store);

  it(`flows: agents, cap under parallel creates, parallel rotations, import and purge against ${name}`, async () => {
    const writes = agentWriteRound(store());
    const t = setup({
      store: writes.store,
      agents: {
        prefix: "agt_",
        allowedScopes: ["jobs:read", "jobs:write"],
        maxActivePerAccount: 20,
        acceptLegacyDigests: true,
        retentionDays: 1,
      },
    });
    const user = await t.signIn(`flows-agents-${randomBytes(4).toString("hex")}@example.org`);
    // The cap holds under parallel creates.
    const results = await Promise.all(
      Array.from({ length: 30 }, () =>
        t.ik.agents.create({
          sessionToken: user.token,
          name: "helper",
          scopes: ["jobs:read"],
          expiresInDays: 1,
        }),
      ),
    );
    const createdAgents = results.flatMap((r) => (r.status === "created" ? [r] : []));
    expect(createdAgents).toHaveLength(20);
    expect(results.filter((r) => r.status === "limit_reached")).toHaveLength(10);
    const [first] = createdAgents;
    if (!first) throw new Error("no agent");
    expect(await t.ik.agents.validate(first.token)).toMatchObject({
      status: "valid",
      principal: { accountId: user.account.id },
      agent: { id: first.agent.id },
      scopes: ["jobs:read"],
    });
    expect(t.audit.ofType("agent.used")).toHaveLength(1);

    // Rotations that all read the agent before any writes: one wins, and only its token validates.
    const rotate = () =>
      t.ik.agents.rotateToken({ sessionToken: user.token, agentId: first.agent.id });
    const rotations = await writes.run(10, rotate);
    const tokens = rotations.flatMap((r) => (r.status === "rotated" ? [r.token] : []));
    expect(tokens).toHaveLength(1);
    expect(rotations.filter((r) => r.status === "conflict")).toHaveLength(9);
    const [winner] = tokens;
    if (winner === undefined) throw new Error("no winner");
    expect((await t.ik.agents.validate(winner)).status).toBe("valid");
    expect((await t.ik.agents.validate(first.token)).status).toBe("refused");
    // A later rotation reads the winner's digest and wins too: only the last token validates.
    const later = await rotate();
    if (later.status !== "rotated") throw new Error(later.status);
    expect((await t.ik.agents.validate(later.token)).status).toBe("valid");
    expect((await t.ik.agents.validate(winner)).status).toBe("refused");

    // Revoke all, then an import of a legacy digest with a kept id, and purge.
    expect(await t.ik.agents.revokeAll(user.account.id)).toBe(20);
    const legacy = `agt_${randomBytes(32).toString("base64url")}`;
    const id = `agent:${randomBytes(8).toString("hex")}`;
    const input = {
      id,
      accountId: user.account.id,
      name: "imported",
      scopes: ["jobs:write"],
      ref: "grant-1",
      expiresAt: new Date(t.clock.now().getTime() + 86_400_000),
      sha256Digest: sha(legacy),
    };
    expect((await t.ik.agents.import(input)).status).toBe("imported");
    expect(await t.ik.agents.import(input)).toMatchObject({ status: "already_imported" });
    expect(await t.ik.agents.validate(legacy)).toMatchObject({
      status: "valid",
      agent: { id },
      ref: "grant-1",
    });
    t.clock.advanceSeconds(3 * 86_400);
    // The 20 revoked agents and the expired import ended more than a day ago. The database may
    // hold ended rows of other tests too, so purge until a batch is short.
    let deleted = 0;
    for (let batch = 10; batch === 10;) {
      batch = (await t.ik.agents.purge({ limit: 10 })).deleted;
      deleted += batch;
    }
    expect(deleted).toBeGreaterThanOrEqual(21);
    expect(await t.ik.agents.list(user.account.id, { includeEnded: true })).toEqual([]);
  });

  it(`flows: agents, a create in flight across sign-out everywhere stores no agent against ${name}`, async () => {
    let release!: () => void;
    const gate = new Promise<void>((resolve) => (release = resolve));
    let enter!: () => void;
    const entered = new Promise<void>((resolve) => (enter = resolve));
    const t = setup({
      store: store(),
      agents: {
        prefix: "agt_",
        allowedScopes: ["jobs:read"],
        admit: async () => {
          enter();
          await gate;
          return true;
        },
      },
    });
    const user = await t.signIn(`flows-agent-out-${randomBytes(4).toString("hex")}@example.org`);
    const pending = t.ik.agents.create({
      sessionToken: user.token,
      name: "helper",
      scopes: ["jobs:read"],
      expiresInDays: 1,
    });
    await entered;
    await t.ik.sessions.revokeAll(user.account.id);
    expect(await t.ik.agents.revokeAll(user.account.id)).toBe(0);
    release();
    expect(await pending).toEqual({ status: "no_session" });
    expect(await t.ik.agents.list(user.account.id, { includeEnded: true })).toEqual([]);
  });

  it(`flows: oauth exchange, single-use code, rotation, cap, revoke and disable against ${name}`, async () => {
    const t = oauthSetup({ store: store(), oauth: { maxGrantsPerAccount: 3 } });
    const client = await createOAuthTestClient(t.ik.oauth, { authMethod: "client_secret_basic" });
    const accountId = await t.account();

    // One code, ten parallel exchanges: exactly one wins.
    const { code, verifier } = await client.authorize(accountId);
    const exchanges = await Promise.all(
      Array.from({ length: 10 }, () => client.exchange(code, verifier)),
    );
    const won = exchanges.filter((r) => r.httpStatus === 200);
    expect(won).toHaveLength(1);
    // A loser that came after the winner's grant ends it as a code replay; then none stands.
    const grants = await t.ik.oauth.listGrants(accountId);
    expect(grants.length).toBeLessThanOrEqual(1);

    // A fresh connection: validate, rotate, ten parallel refreshes with one token.
    const connected = await client.connect(accountId);
    expect(await t.ik.oauth.validateAccessToken(connected.accessToken)).toMatchObject({
      status: "valid",
      accountId,
      clientId: client.clientId,
    });
    const rotated = await client.refresh(connected.refreshToken ?? "");
    expect(rotated.httpStatus).toBe(200);
    const refreshToken = String(rotated.body?.["refresh_token"]);
    const parallel = await Promise.all(
      Array.from({ length: 10 }, () => client.refresh(refreshToken)),
    );
    expect(parallel.filter((r) => r.httpStatus === 200)).toHaveLength(1);
    expect(await t.ik.oauth.listGrants(accountId)).toHaveLength(1);

    // Cap: eight more clients exchange in parallel; with the one above, three grants at most.
    const others = await Promise.all(
      Array.from({ length: 8 }, () => createOAuthTestClient(t.ik.oauth)),
    );
    const codes = await Promise.all(others.map((c) => c.authorize(accountId)));
    const capped = await Promise.all(
      others.map((c, i) => c.exchange(codes[i]?.code ?? "", codes[i]?.verifier ?? "")),
    );
    expect(capped.filter((r) => r.httpStatus === 200)).toHaveLength(2);
    expect(await t.ik.oauth.listGrants(accountId)).toHaveLength(3);

    // Revocation by the client ends its grant; disable ends the rest.
    const [winner] = parallel.filter((r) => r.httpStatus === 200);
    expect((await client.revoke(String(winner?.body?.["refresh_token"]))).httpStatus).toBe(200);
    expect(await t.ik.oauth.listGrants(accountId)).toHaveLength(2);
    await t.ik.accounts.disable(accountId);
    expect(await t.ik.oauth.listGrants(accountId)).toEqual([]);
    expect(
      t.audit.ofType("oauth.grant_ended").filter((e) => e.reason === "account_disabled"),
    ).toHaveLength(2);
  });

  it(`flows: oauth import, legacy tokens, secret upgrade and purge against ${name}`, async () => {
    const tag = randomBytes(6).toString("hex");
    const legacyRefresh = `legacy-refresh-${tag}`;
    const legacyAccess = `legacy-access-${tag}`;
    const grantId = `legacy-grant-${tag}`;
    const t = oauthSetup({
      store: store(),
      oauth: {
        acceptLegacyClientSecrets: true,
        clientRetention: { unusedDays: 1, idleDays: 1 },
        legacy: {
          verifyAccessToken: async (token) =>
            token === legacyAccess
              ? { grantId, audience: RESOURCE, expiresAt: new Date(Date.UTC(2100, 0)) }
              : null,
          verifyRefreshToken: async (token) =>
            token === legacyRefresh
              ? { grantId, generation: 2, expiresAt: new Date(Date.UTC(2100, 0)) }
              : null,
        },
      },
    });
    const clientId = `legacy-client-${tag}`;
    expect(
      (
        await t.ik.oauth.importClient({
          id: clientId,
          redirectUris: ["http://127.0.0.1/callback"],
          grantTypes: ["authorization_code", "refresh_token"],
          authMethod: "client_secret_post",
          secretSha256: sha("old secret"),
        })
      ).status,
    ).toBe("imported");
    const accountId = await t.account();
    const now = t.clock.now().getTime();
    expect(
      await t.ik.oauth.importGrant({
        id: grantId,
        accountId,
        clientId,
        scopes: ["mcp:read"],
        resource: RESOURCE,
        createdAt: new Date(now - 1000),
        expiresAt: new Date(now + 10 * 86_400_000),
        generation: 2,
        refreshExpiresAt: new Date(now + 5 * 86_400_000),
        refreshSha256: sha(legacyRefresh),
      }),
    ).toEqual({ status: "imported" });
    expect((await t.ik.oauth.validateAccessToken(legacyAccess)).status).toBe("valid");

    const form = (refreshToken: string) =>
      new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: refreshToken,
        client_id: clientId,
        client_secret: "old secret",
      });
    // Two parallel refreshes with the legacy token: one rotates, the other is in the grace.
    const results = await Promise.all(
      [1, 2].map(() => t.ik.oauth.token({ form: form(legacyRefresh), authorization: null })),
    );
    expect(results.map((r) => r.httpStatus).toSorted((a, b) => a - b)).toEqual([200, 400]);
    expect((await store().oauth?.findClient(clientId))?.secretDigestAlgorithm).toBe("hmac-sha256");
    const fresh = results.find((r) => r.httpStatus === 200);
    const next = await t.ik.oauth.token({
      form: form(String(fresh?.body?.["refresh_token"])),
      authorization: null,
    });
    expect(next.httpStatus).toBe(200);
    expect(await t.ik.oauth.listGrants(accountId)).toHaveLength(1);

    // Purge: the grant ends after its end, then its idle client goes.
    t.clock.advanceSeconds(12 * 86_400);
    await t.ik.oauth.purge();
    expect(await t.ik.oauth.listGrants(accountId)).toEqual([]);
    expect(await t.ik.oauth.getClient(clientId)).toBeNull();
  });
}
