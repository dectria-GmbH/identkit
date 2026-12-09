import { randomBytes } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { createOAuthTestClient } from "../src/testing/index.js";
import { baseOAuthOptions } from "./oauth-helpers.js";
import { setup, type SetupOptions } from "./helpers.js";

interface LegacyOptions {
  acceptSessionShapedTokens?: boolean;
}

/** identkit with OAuth and a legacy verifier pair; the other options merge into the setup. */
function legacySetup(legacy: LegacyOptions = {}, rest: Omit<SetupOptions, "oauth"> = {}) {
  const verifyAccessToken = vi.fn(async (_token: string) => null);
  const verifyRefreshToken = vi.fn(async (_token: string) => null);
  const t = setup({
    ...rest,
    oauth: { ...baseOAuthOptions, legacy: { verifyAccessToken, verifyRefreshToken, ...legacy } },
  });
  return { t, verifyAccessToken, verifyRefreshToken };
}

/** One credential of each kind of identkit, with devices, agents and API tokens configured. */
async function withCredentials() {
  const base = legacySetup(
    {},
    {
      apiTokens: { prefix: "ikpat_", allowedScopes: ["read"] },
      devices: { endSourceSession: false },
      agents: { prefix: "agt_", allowedScopes: ["jobs:read"], requireStepUp: false },
    },
  );
  const { t } = base;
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
  const tokens = {
    "device session token": device.token,
    "agent token": agent.token,
    "interactive session token": user.token,
    "API token": apiToken.token,
  };
  return { ...base, client, tokens };
}

const kinds = [
  "device session token",
  "agent token",
  "interactive session token",
  "API token",
] as const;

const token43 = () => randomBytes(32).toString("base64url");

describe("oauth legacy verifiers and other identkit credentials", () => {
  it.each(kinds)("validateAccessToken keeps a %s from the verifier", async (kind) => {
    const { t, tokens, verifyAccessToken } = await withCredentials();
    expect(await t.ik.oauth.validateAccessToken(tokens[kind])).toEqual({
      status: "refused",
      reason: "malformed",
    });
    expect(verifyAccessToken).not.toHaveBeenCalled();
  });

  it.each(kinds)("revoke keeps a %s from the verifiers", async (kind) => {
    const { client, tokens, verifyAccessToken, verifyRefreshToken } = await withCredentials();
    expect((await client.revoke(tokens[kind])).httpStatus).toBe(200);
    expect(verifyAccessToken).not.toHaveBeenCalled();
    expect(verifyRefreshToken).not.toHaveBeenCalled();
  });

  it.each(kinds)("the refresh_token grant keeps a %s from the verifier", async (kind) => {
    const { client, tokens, verifyRefreshToken } = await withCredentials();
    expect((await client.refresh(tokens[kind])).body?.["error"]).toBe("invalid_grant");
    expect(verifyRefreshToken).not.toHaveBeenCalled();
  });
});

describe("oauth legacy verifiers: what reaches them", () => {
  /** Presents the token at all three call sites and counts the verifier calls. */
  async function present(token: string, legacy: LegacyOptions = {}) {
    const { t, verifyAccessToken, verifyRefreshToken } = legacySetup(legacy);
    const client = await createOAuthTestClient(t.ik.oauth);
    await t.ik.oauth.validateAccessToken(token);
    await client.revoke(token);
    await client.refresh(token);
    return {
      access: verifyAccessToken.mock.calls.length,
      refresh: verifyRefreshToken.mock.calls.length,
    };
  }

  // validateAccessToken calls the access verifier; revoke calls the refresh verifier, then the
  // access verifier; the refresh grant calls the refresh verifier.
  const reached = { access: 2, refresh: 2 };
  const kept = { access: 0, refresh: 0 };

  it("passes a token of an earlier system at every call site", async () => {
    expect(await present("legacy-token")).toEqual(reached);
  });

  it.each([
    ["42 characters", token43().slice(0, 42)],
    ["44 characters", `${token43()}a`],
    ["43 characters with =", `${token43().slice(0, 42)}=`],
    ["43 characters with .", `${token43().slice(0, 42)}.`],
  ])("passes a token of %s", async (_name, token) => {
    expect(await present(token)).toEqual(reached);
  });

  it("passes a token with the default device prefix when devices are not configured", async () => {
    expect(await present(`ikds_${token43()}`)).toEqual(reached);
  });

  it("keeps a token of 43 base64url characters by default", async () => {
    expect(await present(token43())).toEqual(kept);
  });

  it("passes a token of 43 base64url characters with acceptSessionShapedTokens", async () => {
    expect(await present(token43(), { acceptSessionShapedTokens: true })).toEqual(reached);
  });

  it("refuses an acceptSessionShapedTokens that is not a boolean", () => {
    expect(() => legacySetup({ acceptSessionShapedTokens: "yes" as never })).toThrow();
  });
});
