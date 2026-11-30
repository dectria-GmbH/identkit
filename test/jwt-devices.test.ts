import { describe, expect, it } from "vitest";
import { createWebCryptoJwtSigner, type DeviceOptions } from "../src/index.js";
import { setup } from "./helpers.js";
import { keyPair } from "./jwt-helpers.js";

const ed = keyPair("EdDSA");

const payloadOf = (token: string) =>
  JSON.parse(Buffer.from(token.split(".")[1] ?? "", "base64url").toString()) as Record<
    string,
    unknown
  >;

async function deviceJwt(devices: DeviceOptions = {}) {
  const t = setup({
    devices: { endSourceSession: false, ...devices },
    jwt: {
      issuer: "https://id.example.com",
      signer: createWebCryptoJwtSigner({
        keys: { a: { alg: "EdDSA", privateKey: ed.pem } },
        activeKeyId: "a",
      }),
      audiences: { sync: {}, browser: { sources: ["session"] } },
    },
  });
  const user = await t.signIn("jwt-device@example.org");
  const created = await t.ik.devices.create({
    sessionToken: user.token,
    deviceId: "phone-7",
    platform: "android",
  });
  if (created.status !== "created") throw new Error(created.status);
  return { t, user, token: created.token, session: created.session };
}

describe("jwt from device sessions", () => {
  it("mints with sub, sid and the device in the claims function; method device", async () => {
    const { t, user, token, session } = await deviceJwt();
    const seen: unknown[] = [];
    const issued = await t.ik.jwt.issue({
      audience: "sync",
      source: { kind: "device", token },
      claims: (source) => {
        seen.push(source);
        return { device: source.device?.id ?? null };
      },
    });
    if (issued.status !== "issued") throw new Error(issued.reason);
    expect(payloadOf(issued.token)).toMatchObject({
      sub: user.account.id,
      sid: session.id,
      aud: "sync",
      device: "phone-7",
    });
    expect(seen).toEqual([
      {
        kind: "device",
        accountId: user.account.id,
        sessionId: session.id,
        device: { id: "phone-7", platform: "android" },
        agent: null,
        expiresAt: session.expiresAt,
      },
    ]);
    expect(t.audit.ofType("jwt.issued").at(-1)).toMatchObject({
      method: "device",
      sessionId: session.id,
    });
    expect(
      await t.ik.jwt.issue({ audience: "browser", source: { kind: "device", token } }),
    ).toEqual({ status: "refused", reason: "source_not_allowed" });
  });

  it("J3 for devices: the token never outlives the device session", async () => {
    const { t, token, session } = await deviceJwt({ lifetimeSeconds: 3600 });
    t.clock.advanceSeconds(3540);
    const issued = await t.ik.jwt.issue({
      audience: "sync",
      source: { kind: "device", token },
      ttlSeconds: 300,
    });
    if (issued.status !== "issued") throw new Error(issued.reason);
    expect(issued.expiresAt).toEqual(session.expiresAt);
    expect(payloadOf(issued.token)["exp"]).toBe(session.expiresAt.getTime() / 1000);
  });

  it("J4 for devices: a revoked device session or a disabled account mints nothing", async () => {
    const { t, user, token, session } = await deviceJwt();
    await t.ik.devices.revoke({
      accountId: user.account.id,
      sessionId: session.id,
      by: "principal",
    });
    expect(await t.ik.jwt.issue({ audience: "sync", source: { kind: "device", token } })).toEqual({
      status: "refused",
      reason: "no_source",
    });
    const other = await deviceJwt();
    await other.t.ik.accounts.disable(other.user.account.id);
    expect(
      await other.t.ik.jwt.issue({
        audience: "sync",
        source: { kind: "device", token: other.token },
      }),
    ).toEqual({ status: "refused", reason: "no_source" });
    // A session token is not a device token.
    expect(
      await t.ik.jwt.issue({ audience: "sync", source: { kind: "device", token: user.token } }),
    ).toEqual({ status: "refused", reason: "no_source" });
  });

  it("verify with checkSource reads the device session named by sid", async () => {
    const { t, user, token, session } = await deviceJwt();
    const issued = await t.ik.jwt.issue({ audience: "sync", source: { kind: "device", token } });
    if (issued.status !== "issued") throw new Error(issued.reason);
    expect(
      (await t.ik.jwt.verify(issued.token, { audience: "sync", checkSource: true })).status,
    ).toBe("valid");
    await t.ik.devices.revoke({
      accountId: user.account.id,
      sessionId: session.id,
      by: "administrator",
    });
    expect(await t.ik.jwt.verify(issued.token, { audience: "sync", checkSource: true })).toEqual({
      status: "refused",
      reason: "source_ended",
    });
    expect((await t.ik.jwt.verify(issued.token, { audience: "sync" })).status).toBe("valid");
  });
});
