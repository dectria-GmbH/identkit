import { describe, expect, it, vi } from "vitest";
import { createOAuthTestClient } from "../src/testing/index.js";
import { baseOAuthOptions } from "./oauth-helpers.js";
import { setup } from "./helpers.js";

/** identkit with OAuth, a legacy verifier pair, device sessions, agents and API tokens. */
async function withLegacyVerifiers() {
  const verifyAccessToken = vi.fn(async () => null);
  const verifyRefreshToken = vi.fn(async () => null);
  const t = setup({
    oauth: { ...baseOAuthOptions, legacy: { verifyAccessToken, verifyRefreshToken } },
    apiTokens: { prefix: "ikpat_", allowedScopes: ["read"] },
    devices: { endSourceSession: false },
    agents: { prefix: "agt_", allowedScopes: ["jobs:read"], requireStepUp: false },
  });
  const user = await t.signIn("legacy-credentials@example.org");
  const device = await t.ik.devices.create({ sessionToken: user.token, deviceId: "phone" });
  if (device.status !== "created") throw new Error(device.status);
  const agent = await t.ik.agents.create({
    sessionToken: user.token,
    name: "helper",
    scopes: ["jobs:read"],
    expiresInDays: 1,
  });
  if (agent.status !== "created") throw new Error(agent.status);
  const apiToken = await t.ik.apiTokens.create({
    accountId: user.account.id,
    name: "ci",
    scopes: ["read"],
    expiresInDays: 7,
  });
  if (apiToken.status !== "created") throw new Error(apiToken.status);
  const client = await createOAuthTestClient(t.ik.oauth);
  return {
    t,
    client,
    verifyAccessToken,
    verifyRefreshToken,
    credentials: {
      "device session token": device.token,
      "agent token": agent.token,
      "interactive session token": user.token,
      "API token": apiToken.token,
    },
  };
}

describe("oauth legacy verifiers and other identkit credentials", () => {
  it("validateAccessToken never passes an identkit credential to a verifier", async () => {
    const { t, credentials, verifyAccessToken } = await withLegacyVerifiers();
    for (const token of Object.values(credentials)) {
      expect(await t.ik.oauth.validateAccessToken(token)).toEqual({
        status: "refused",
        reason: "malformed",
      });
    }
    expect(verifyAccessToken).not.toHaveBeenCalled();
  });

  it("revoke never passes an identkit credential to a verifier", async () => {
    const { client, credentials, verifyAccessToken, verifyRefreshToken } =
      await withLegacyVerifiers();
    for (const token of Object.values(credentials)) {
      expect((await client.revoke(token)).httpStatus).toBe(200);
    }
    expect(verifyAccessToken).not.toHaveBeenCalled();
    expect(verifyRefreshToken).not.toHaveBeenCalled();
  });

  it("still passes a token of an earlier system to the verifiers", async () => {
    const { t, client, verifyAccessToken, verifyRefreshToken } = await withLegacyVerifiers();
    await t.ik.oauth.validateAccessToken("legacy-access-token");
    await client.revoke("legacy-refresh-token");
    expect(verifyAccessToken).toHaveBeenCalledWith("legacy-access-token");
    expect(verifyRefreshToken).toHaveBeenCalledWith("legacy-refresh-token");
  });
});
