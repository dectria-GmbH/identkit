import { createHmac, createPrivateKey, randomBytes, sign as nodeSign } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import {
  createHmacHasher,
  createIdentkit,
  createMemoryStore,
  createWebCryptoJwtSigner,
  InvalidArgumentError,
  NotConfiguredError,
  type AuditEvent,
  type JwtOptions,
  type JwtClaims,
  type JwtSigner,
  type JwtSourceView,
  type PublicJwk,
} from "../src/index.js";
import {
  createFakeClock,
  createRecordingMailSender,
  createTestSealer,
} from "../src/testing/index.js";
import { emailFirstPolicy, mfaPolicy, setup, STEP, testConfig, CLIENT } from "./helpers.js";
import { keyPair, nodeVerifies } from "./jwt-helpers.js";

const ISSUER = "https://id.example.com";

const b64 = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");
const parts = (token: string) => {
  const [h = "", p = "", s = ""] = token.split(".");
  return {
    header: JSON.parse(Buffer.from(h, "base64url").toString()) as Record<string, unknown>,
    payload: JSON.parse(Buffer.from(p, "base64url").toString()) as Record<string, unknown>,
    signingInput: `${h}.${p}`,
    signature: Buffer.from(s, "base64url"),
  };
};

const ed = keyPair("EdDSA");
const ec = keyPair("ES256");

function signerA() {
  return createWebCryptoJwtSigner({
    keys: { a: { alg: "EdDSA", privateKey: ed.pem } },
    activeKeyId: "a",
  });
}

function baseJwt(signer: JwtSigner = signerA()): JwtOptions {
  return {
    issuer: ISSUER,
    signer,
    audiences: {
      sync: {},
      other: {},
      service: { sources: ["subject", "session"] },
      agents: { sources: ["agent", "device"] },
    },
  };
}

/** identkit with JWT issuance over a memory store, and an audit sink that can refuse. */
function jwtSetup(jwt: JwtOptions | null = baseJwt()) {
  const store = createMemoryStore();
  const clock = createFakeClock();
  const mail = createRecordingMailSender();
  const events: AuditEvent[] = [];
  const sink = { refuse: false };
  const hashKey = new Uint8Array(randomBytes(32));
  const build = (options: JwtOptions | null) =>
    createIdentkit({
      config: testConfig,
      policy: emailFirstPolicy,
      isPrivilegedAccount: () => false,
      store,
      hasher: createHmacHasher(new Uint8Array(hashKey)),
      sealer: createTestSealer(),
      mail,
      audit: {
        emit: (event) => {
          if (sink.refuse) throw new Error("audit sink down");
          events.push(event);
        },
      },
      clock,
      ...(options ? { jwt: options } : {}),
    });
  const ik = build(jwt);
  async function signIn(email = `p-${Math.random().toString(36).slice(2)}@example.org`) {
    const requested = await ik.emailSignIn.requestCode({ email, clientKey: CLIENT });
    if (requested.status !== "sent") throw new Error(requested.status);
    const result = await ik.emailSignIn.verifyCode({
      flowId: requested.flowId,
      code: mail.last()?.code ?? "",
    });
    if (result.status !== "signed_in") throw new Error(result.status);
    return result;
  }
  async function issued(token: string, audience = "sync", extra: object = {}) {
    const result = await ik.jwt.issue({ audience, source: { kind: "session", token }, ...extra });
    if (result.status !== "issued") throw new Error(result.reason);
    return result;
  }
  return { ik, store, clock, events, sink, build, signIn, issued };
}

describe("jwt: configuration", () => {
  it("throws NotConfiguredError on every call without the option", async () => {
    const t = jwtSetup(null);
    await expect(
      t.ik.jwt.issue({ audience: "sync", source: { kind: "session", token: "x" } }),
    ).rejects.toThrow(NotConfiguredError);
    await expect(t.ik.jwt.sign({ audience: "sync", subject: { accountId: "a" } })).rejects.toThrow(
      /not configured: jwt$/,
    );
    await expect(t.ik.jwt.verify("x", { audience: "sync" })).rejects.toThrow(NotConfiguredError);
    await expect(t.ik.jwt.jwks()).rejects.toThrow(NotConfiguredError);
  });

  it("refuses invalid options at createIdentkit", () => {
    const signer = signerA();
    const audiences17 = Object.fromEntries(Array.from({ length: 17 }, (_, i) => [`a${i}`, {}]));
    const bad: unknown[] = [
      { issuer: ISSUER, signer, audiences: { sync: { ttlSeconds: 4000 } } },
      { issuer: ISSUER, signer, audiences: { sync: { ttlSeconds: 20 } } },
      { issuer: ISSUER, signer, audiences: { sync: { maxTtlSeconds: 86_401 } } },
      { issuer: ISSUER, signer, audiences: { sync: { ttlSeconds: 120, maxTtlSeconds: 60 } } },
      { issuer: ISSUER, signer, audiences: { sync: { sources: [] } } },
      { issuer: ISSUER, signer, audiences: { sync: { sources: ["session", "session"] } } },
      { issuer: ISSUER, signer, audiences: { sync: { sources: ["password"] } } },
      { issuer: ISSUER, signer, audiences: { sync: { typ: "has space" } } },
      { issuer: ISSUER, signer, audiences: { sync: { unknown: 1 } } },
      { issuer: ISSUER, signer, audiences: {} },
      { issuer: ISSUER, signer, audiences: audiences17 },
      { issuer: ISSUER, signer, audiences: { "has space": {} } },
      { issuer: "has space", signer, audiences: { sync: {} } },
      { issuer: "", signer, audiences: { sync: {} } },
      { issuer: ISSUER, signer: {}, audiences: { sync: {} } },
      { issuer: ISSUER, audiences: { sync: {} } },
      { issuer: ISSUER, signer, audiences: { sync: {} }, clockSkewSeconds: 301 },
      { issuer: ISSUER, signer, audiences: { sync: {} }, jwksMaxAgeSeconds: 86_401 },
      { issuer: ISSUER, signer, audiences: { sync: {} }, maxClaimsBytes: 255 },
      { issuer: ISSUER, signer, audiences: { sync: {} }, maxClaimsBytes: 16_385 },
      { issuer: ISSUER, signer, audiences: { sync: {} }, auditIssued: "off" },
      { issuer: ISSUER, signer, audiences: { sync: {} }, onAuditError: "x" },
      { issuer: ISSUER, signer, audiences: { sync: {} }, extra: true },
    ];
    for (const options of bad) {
      expect(() => jwtSetup(options as JwtOptions), JSON.stringify(options)).toThrow(
        InvalidArgumentError,
      );
    }
  });

  it.each([
    ["has space", "jwt: audiences.has space audience must be 1 to 256 visible ASCII characters"],
    ["", "jwt: audiences. audience must be 1 to 256 visible ASCII characters"],
  ])("names the audience %j in the refusal", (name, message) => {
    expect(() => jwtSetup({ ...baseJwt(), audiences: { [name]: {} } })).toThrow(message);
  });

  it("refuses an audience named __proto__ that JSON.parse creates", () => {
    const audiences = JSON.parse('{"__proto__":{},"sync":{}}') as JwtOptions["audiences"];
    expect(() => jwtSetup({ ...baseJwt(), audiences })).toThrow(
      "jwt: audiences.__proto__ audience must not be __proto__",
    );
  });

  it("refuses an audience keyed by a symbol with InvalidArgumentError", () => {
    const audiences = { sync: {}, [Symbol("sync")]: {} };
    expect(() => jwtSetup({ ...baseJwt(), audiences })).toThrow(InvalidArgumentError);
  });

  it("serves the JWKS with only public members and cache headers", async () => {
    const t = jwtSetup({ ...baseJwt(), jwksMaxAgeSeconds: 120 });
    const { body, headers } = await t.ik.jwt.jwks();
    expect(headers).toEqual({
      "content-type": "application/jwk-set+json",
      "cache-control": "public, max-age=120",
    });
    expect(body.keys).toEqual([
      { kty: "OKP", crv: "Ed25519", x: ed.publicJwk.x, kid: "a", alg: "EdDSA", use: "sig" },
    ]);
  });

  it("drops private members that a custom signer returns", async () => {
    const inner = signerA();
    const leaky: JwtSigner = {
      activeKey: () => inner.activeKey(),
      sign: (kid, data) => inner.sign(kid, data),
      publicKeys: async () =>
        (await inner.publicKeys()).map(
          (k) => ({ ...k, d: ed.jwk.d, p: "x", q: "x", dp: "x", dq: "x", qi: "x" }) as PublicJwk,
        ),
    };
    const t = jwtSetup(baseJwt(leaky));
    const text = JSON.stringify(await t.ik.jwt.jwks());
    for (const member of ["d", "p", "q", "dp", "dq", "qi"])
      expect(text).not.toContain(`"${member}":`);
  });
});

describe("jwt: issue", () => {
  it("issues a token for a session with the standard claims and a strict audit event", async () => {
    const t = jwtSetup();
    const user = await t.signIn();
    const result = await t.issued(user.token, "sync", {
      claims: { scope: "jobs:read", window_days: 14 },
    });
    const { header, payload } = parts(result.token);
    expect(header).toEqual({ alg: "EdDSA", typ: "JWT", kid: "a" });
    const now = Math.floor(t.clock.now().getTime() / 1000);
    expect(payload).toEqual({
      scope: "jobs:read",
      window_days: 14,
      iss: ISSUER,
      sub: user.account.id,
      aud: "sync",
      iat: now,
      exp: now + 300,
      jti: result.jwtId,
      sid: user.session.id,
    });
    expect(result.expiresAt.getTime()).toBe((now + 300) * 1000);
    const issuedEvents = t.events.filter((e) => e.type === "jwt.issued");
    expect(issuedEvents).toEqual([
      {
        type: "jwt.issued",
        at: t.clock.now(),
        accountId: user.account.id,
        sessionId: user.session.id,
        audience: "sync",
        keyId: "a",
        jwtId: result.jwtId,
        method: "session",
      },
    ]);
    const eventText = JSON.stringify(issuedEvents);
    expect(eventText).not.toContain(result.token.split(".")[2]);
    expect(eventText).not.toContain("jobs:read");
    const verified = await t.ik.jwt.verify(result.token, { audience: "sync" });
    expect(verified).toEqual({ status: "valid", claims: payload, keyId: "a" });
  });

  it("builds claims from the validated source", async () => {
    const t = jwtSetup();
    const user = await t.signIn();
    const seen: unknown[] = [];
    const result = await t.issued(user.token, "sync", {
      claims: (source: { sessionId: string | null }) => {
        seen.push(source);
        return { session_copy: source.sessionId };
      },
    });
    expect(seen).toEqual([
      {
        kind: "session",
        accountId: user.account.id,
        sessionId: user.session.id,
        device: null,
        agent: null,
        expiresAt: user.session.expiresAt,
      },
    ]);
    expect(parts(result.token).payload["session_copy"]).toBe(user.session.id);
    await expect(
      t.ik.jwt.issue({
        audience: "sync",
        source: { kind: "session", token: user.token },
        claims: () => ({ sub: "x" }),
      }),
    ).rejects.toThrow(InvalidArgumentError);
  });

  it("does not extend the session's idle timeout", async () => {
    const t = jwtSetup();
    const user = await t.signIn();
    t.clock.advanceSeconds(600);
    await t.issued(user.token);
    t.clock.advanceSeconds(301);
    expect(await t.ik.sessions.validate(user.token)).toBeNull();
  });

  it("signs with ES256", async () => {
    const signer = createWebCryptoJwtSigner({
      keys: { e: { alg: "ES256", privateKey: ec.jwk } },
      activeKeyId: "e",
    });
    const t = jwtSetup(baseJwt(signer));
    const user = await t.signIn();
    const result = await t.issued(user.token);
    expect(parts(result.token).header).toEqual({ alg: "ES256", typ: "JWT", kid: "e" });
    expect((await t.ik.jwt.verify(result.token, { audience: "sync" })).status).toBe("valid");
  });

  it("uses the audience's typ", async () => {
    const t = jwtSetup({ ...baseJwt(), audiences: { sync: { typ: "at+jwt" } } });
    const user = await t.signIn();
    expect(parts((await t.issued(user.token)).token).header["typ"]).toBe("at+jwt");
  });

  it("refuses a token that is not shaped like a session token", async () => {
    const t = jwtSetup();
    expect(
      await t.ik.jwt.issue({ audience: "sync", source: { kind: "session", token: "nope" } }),
    ).toEqual({
      status: "refused",
      reason: "no_source",
    });
    await expect(
      t.ik.jwt.issue({ audience: "sync", source: { kind: "password", token: "x" } as never }),
    ).rejects.toThrow(InvalidArgumentError);
    await expect(t.ik.jwt.issue(null as never)).rejects.toThrow(InvalidArgumentError);
  });
});

describe("jwt: algorithms and encoding", () => {
  it("refuses alg none, HS256 with the public key, and a header alg that is not the key's", async () => {
    const t = jwtSetup();
    const user = await t.signIn();
    const genuine = parts((await t.issued(user.token)).token);
    const payload = b64(genuine.payload);
    const none = `${b64({ alg: "none", typ: "JWT", kid: "a" })}.${payload}.`;
    expect(await t.ik.jwt.verify(none, { audience: "sync" })).toEqual({
      status: "refused",
      reason: "malformed",
    });
    const noneSigned = `${b64({ alg: "none", typ: "JWT", kid: "a" })}.${payload}.AAAA`;
    expect(await t.ik.jwt.verify(noneSigned, { audience: "sync" })).toEqual({
      status: "refused",
      reason: "bad_signature",
    });
    // HS256 with the published key as the HMAC secret: the classic confusion attack.
    const jwks = await t.ik.jwt.jwks();
    const hsInput = `${b64({ alg: "HS256", typ: "JWT", kid: "a" })}.${payload}`;
    for (const secret of [
      JSON.stringify(jwks.body.keys[0]),
      Buffer.from(ed.publicJwk.x as string, "base64url"),
    ]) {
      const mac = createHmac("sha256", secret).update(hsInput).digest("base64url");
      expect(await t.ik.jwt.verify(`${hsInput}.${mac}`, { audience: "sync" })).toEqual({
        status: "refused",
        reason: "bad_signature",
      });
    }
    // ES256 in the header over an Ed25519 key, with a valid Ed25519 signature: refused, because
    // the header must name the key's algorithm.
    const esInput = `${b64({ alg: "ES256", typ: "JWT", kid: "a" })}.${payload}`;
    const edSignature = nodeSign(null, Buffer.from(esInput), createPrivateKey(ed.pem)).toString(
      "base64url",
    );
    expect(await t.ik.jwt.verify(`${esInput}.${edSignature}`, { audience: "sync" })).toEqual({
      status: "refused",
      reason: "bad_signature",
    });
    // The same input with the right header verifies: the signature itself is valid.
    const edInput = `${b64({ alg: "EdDSA", typ: "JWT", kid: "a" })}.${payload}`;
    const edOk = nodeSign(null, Buffer.from(edInput), createPrivateKey(ed.pem)).toString(
      "base64url",
    );
    expect((await t.ik.jwt.verify(`${edInput}.${edOk}`, { audience: "sync" })).status).toBe(
      "valid",
    );
  });

  it("verify refuses another encoding of the same token bytes", async () => {
    const t = jwtSetup();
    const user = await t.signIn();
    const { token } = await t.issued(user.token);
    expect((await t.ik.jwt.verify(token, { audience: "sync" })).status).toBe("valid");
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const segments = token.split(".");
    let changedSegments = 0;
    for (const [index, segment] of segments.entries()) {
      // With 2 or 3 characters in the last group, the lowest bit of the last one is unused.
      if (segment.length % 4 === 0) continue;
      const last = alphabet.indexOf(segment.charAt(segment.length - 1));
      const other = `${segment.slice(0, -1)}${alphabet.charAt(last ^ 1)}`;
      expect(Buffer.from(other, "base64url").equals(Buffer.from(segment, "base64url"))).toBe(true);
      const changed = segments.map((part, i) => (i === index ? other : part)).join(".");
      expect(await t.ik.jwt.verify(changed, { audience: "sync" }), `segment ${index}`).toEqual({
        status: "refused",
        reason: "malformed",
      });
      changedSegments += 1;
    }
    // The 64-byte signature is 86 characters, so at least that segment was changed.
    expect(changedSegments).toBeGreaterThanOrEqual(1);
    for (const variant of [`${token}==`, `${token.slice(0, -1)}+`, `${token.slice(0, -1)}/`]) {
      expect(await t.ik.jwt.verify(variant, { audience: "sync" })).toEqual({
        status: "refused",
        reason: "malformed",
      });
    }
  });
});

describe("jwt: audiences, lifetime and sources", () => {
  it("refuses a token for one audience at another and throws for an unknown audience", async () => {
    const t = jwtSetup();
    const user = await t.signIn();
    const { token } = await t.issued(user.token, "sync");
    expect(await t.ik.jwt.verify(token, { audience: "other" })).toEqual({
      status: "refused",
      reason: "wrong_audience",
    });
    expect((await t.ik.jwt.verify(token, { audience: "sync" })).status).toBe("valid");
    await expect(
      t.ik.jwt.issue({ audience: "unknown", source: { kind: "session", token: user.token } }),
    ).rejects.toThrow(InvalidArgumentError);
    for (const audience of ["toString", "constructor", "__proto__"]) {
      await expect(
        t.ik.jwt.issue({ audience, source: { kind: "session", token: user.token } }),
      ).rejects.toThrow(InvalidArgumentError);
    }
    await expect(t.ik.jwt.verify(token, { audience: "unknown" })).rejects.toThrow(
      InvalidArgumentError,
    );
    expect(t.events.filter((e) => e.type === "jwt.issued")).toHaveLength(1);
  });

  it("ends the token no later than its source", async () => {
    const t = jwtSetup();
    const user = await t.signIn();
    // Idle timeout 900 s: after 840 s without use, the session has 60 s left.
    t.clock.advanceSeconds(840);
    const result = await t.issued(user.token, "sync", { ttlSeconds: 300 });
    const sessionEnd = user.session.expiresAt.getTime() / 1000;
    expect(parts(result.token).payload["exp"]).toBe(sessionEnd);
    expect(result.expiresAt).toEqual(user.session.expiresAt);
  });

  it("accepts only an integer ttlSeconds up to maxTtlSeconds; the source caps it", async () => {
    const t = jwtSetup();
    const user = await t.signIn();
    await expect(t.issued(user.token, "sync", { ttlSeconds: 3601 })).rejects.toThrow(
      InvalidArgumentError,
    );
    for (const ttlSeconds of [0, -1, 1.5, "60"]) {
      await expect(t.issued(user.token, "sync", { ttlSeconds })).rejects.toThrow(
        InvalidArgumentError,
      );
    }
    const max = await t.issued(user.token, "sync", { ttlSeconds: 3600 });
    const { payload } = parts(max.token);
    expect(Number(payload["exp"]) - Number(payload["iat"])).toBe(900); // the session's idle end
    await expect(
      t.ik.jwt.sign({
        audience: "service",
        subject: { accountId: user.account.id },
        ttlSeconds: 3601,
      }),
    ).rejects.toThrow(InvalidArgumentError);
  });

  it("refuses an unlisted source kind; throws for one that is not configured", async () => {
    const t = jwtSetup();
    const user = await t.signIn();
    expect(
      await t.ik.jwt.issue({ audience: "sync", source: { kind: "agent", token: "agt_x" } }),
    ).toEqual({
      status: "refused",
      reason: "source_not_allowed",
    });
    expect(
      await t.ik.jwt.issue({ audience: "agents", source: { kind: "session", token: user.token } }),
    ).toEqual({
      status: "refused",
      reason: "source_not_allowed",
    });
    await expect(
      t.ik.jwt.sign({ audience: "sync", subject: { accountId: user.account.id } }),
    ).rejects.toThrow(NotConfiguredError);
    // Allowed, but without the agents and devices options: refused loudly, never minted.
    await expect(
      t.ik.jwt.issue({ audience: "agents", source: { kind: "agent", token: "x" } }),
    ).rejects.toThrow(/not configured: agents/);
    await expect(
      t.ik.jwt.issue({ audience: "agents", source: { kind: "device", token: "x" } }),
    ).rejects.toThrow(/not configured: devices/);
    await expect(
      t.ik.jwt.issue({ audience: "sync", source: { kind: "device", token: "x" } }),
    ).rejects.toThrow(/not configured: devices/);
    expect(t.events.filter((e) => e.type === "jwt.issued")).toHaveLength(0);
  });

  it("a claims function cannot move exp by changing its source", async () => {
    const t = jwtSetup();
    const user = await t.signIn();
    // Idle timeout 900 s: after 840 s the session has 60 s left.
    t.clock.advanceSeconds(840);
    const sessionEnd = user.session.expiresAt.getTime();
    const result = await t.issued(user.token, "sync", {
      ttlSeconds: 3600,
      claims: (source: JwtSourceView) => {
        source.expiresAt.setTime(source.expiresAt.getTime() + 36_000_000);
        return {};
      },
    });
    expect(parts(result.token).payload["exp"]).toBe(sessionEnd / 1000);
    expect(result.expiresAt.getTime()).toBe(sessionEnd);
  });
});

describe("jwt: session and account state", () => {
  it("refuses a revoked or expired session and a disabled account", async () => {
    const t = jwtSetup();
    const revoked = await t.signIn();
    await t.ik.sessions.revoke(revoked.token);
    expect(
      await t.ik.jwt.issue({ audience: "sync", source: { kind: "session", token: revoked.token } }),
    ).toEqual({
      status: "refused",
      reason: "no_source",
    });
    const disabled = await t.signIn();
    await t.ik.accounts.disable(disabled.account.id);
    expect(
      await t.ik.jwt.issue({
        audience: "sync",
        source: { kind: "session", token: disabled.token },
      }),
    ).toMatchObject({
      status: "refused",
    });
    expect(
      await t.ik.jwt.sign({ audience: "service", subject: { accountId: disabled.account.id } }),
    ).toEqual({
      status: "refused",
      reason: "account_disabled",
    });
    expect(await t.ik.jwt.sign({ audience: "service", subject: { accountId: "missing" } })).toEqual(
      {
        status: "refused",
        reason: "no_source",
      },
    );
    const expired = await t.signIn();
    t.clock.advanceSeconds(901);
    expect(
      await t.ik.jwt.issue({ audience: "sync", source: { kind: "session", token: expired.token } }),
    ).toEqual({
      status: "refused",
      reason: "no_source",
    });
    expect(t.events.filter((e) => e.type === "jwt.issued")).toHaveLength(0);
  });

  it("checkSource refuses a token whose sid is a live session of another account", async () => {
    const t = jwtSetup();
    const a = await t.signIn();
    const b = await t.signIn();
    const tokenFor = async (accountId: string) => {
      const result = await t.ik.jwt.sign({
        audience: "service",
        subject: { accountId, sessionId: b.session.id },
      });
      if (result.status !== "issued") throw new Error(result.reason);
      return result.token;
    };
    const verified = async (token: string) =>
      t.ik.jwt.verify(token, { audience: "service", checkSource: true });
    expect((await verified(await tokenFor(b.account.id))).status).toBe("valid");
    expect(await verified(await tokenFor(a.account.id))).toEqual({
      status: "refused",
      reason: "source_ended",
    });
  });

  it("issue refuses a session that waits for its second factor", async () => {
    const t = setup({ policy: mfaPolicy, jwt: baseJwt() });
    const email = "second-factor@example.org";
    const first = await t.signIn(email);
    const { secret } = await t.enrolTotp(first.token);
    t.clock.advanceSeconds(STEP);
    const { flowId, code } = await t.codeFor(email);
    const pending = await t.ik.emailSignIn.verifyCode({ flowId, code });
    if (pending.status !== "second_factor_required") throw new Error(pending.status);
    expect(
      await t.ik.jwt.issue({
        audience: "sync",
        source: { kind: "session", token: pending.pendingToken },
      }),
    ).toEqual({ status: "refused", reason: "no_source" });
    // The same sign-in, once complete, gets a token.
    const done = await t.ik.totp.verifySecondFactor(pending.pendingToken, {
      code: t.totpCode(secret),
    });
    if (done.status !== "signed_in") throw new Error(done.status);
    const issued = await t.ik.jwt.issue({
      audience: "sync",
      source: { kind: "session", token: done.token },
    });
    expect(issued.status).toBe("issued");
  });
});

describe("jwt: custom claims", () => {
  it("custom claims cannot set a reserved claim", async () => {
    const t = jwtSetup();
    const user = await t.signIn();
    for (const claims of [
      { sub: "other" },
      { exp: 9e9 },
      { act: { sub: "agent" } },
      { iss: "x" },
      { aud: "x" },
      { sid: "x" },
      { jti: "x" },
      { iat: 1 },
      { nbf: 1 },
      { cnf: {} },
    ]) {
      await expect(
        t.issued(user.token, "sync", { claims }),
        JSON.stringify(claims),
      ).rejects.toThrow(InvalidArgumentError);
      await expect(
        t.ik.jwt.sign({ audience: "service", subject: { accountId: user.account.id }, claims }),
      ).rejects.toThrow(InvalidArgumentError);
    }
  });

  it("throws for oversized or non-JSON claims", async () => {
    const t = jwtSetup();
    const user = await t.signIn();
    await expect(
      t.issued(user.token, "sync", { claims: { blob: "x".repeat(5000) } }),
    ).rejects.toThrow(/at most 4096 bytes/);
    const sparse: unknown[] = [1];
    sparse[2] = 3;
    const cycle: Record<string, unknown> = {};
    cycle["self"] = cycle;
    const bad: unknown[] = [
      { n: 1n },
      { u: undefined },
      { f: () => 1 },
      { s: Symbol("x") },
      { d: new Date(0) },
      { n: Number.NaN },
      { n: Number.POSITIVE_INFINITY },
      // A sparse array: index 1 is a hole.
      { a: sparse },
      { [Symbol("k")]: 1 },
      cycle,
      [1, 2],
      "text",
      null,
    ];
    for (const claims of bad) {
      await expect(t.issued(user.token, "sync", { claims })).rejects.toThrow(InvalidArgumentError);
    }
    // Exactly at the limit is fine: {"blob":"..."} is 11 bytes plus the string.
    const fits = await t.issued(user.token, "sync", { claims: { blob: "x".repeat(4096 - 11) } });
    expect(parts(fits.token).payload["blob"]).toHaveLength(4085);
    await expect(
      t.issued(user.token, "sync", { claims: { blob: "x".repeat(4096 - 10) } }),
    ).rejects.toThrow(InvalidArgumentError);
    // A large token still verifies.
    const large = jwtSetup({ ...baseJwt(), maxClaimsBytes: 16_384 });
    const other = await large.signIn();
    const big = await large.issued(other.token, "sync", { claims: { blob: "é".repeat(8000) } });
    expect((await large.ik.jwt.verify(big.token, { audience: "sync" })).status).toBe("valid");
  });

  it("checks reserved claims on the copy that is signed, not on a Proxy's first answer", async () => {
    const t = jwtSetup();
    const user = await t.signIn();
    const reserved = ["nbf", "cnf", "sid", "act"];
    /** Hides each reserved member at its first look, and shows it at every later look. */
    const shifty = () => {
      const looked = new Set<PropertyKey>();
      const target: Record<string, unknown> = {
        scope: "x",
        nbf: 1,
        cnf: { jkt: "x" },
        sid: "forged",
        act: { sub: "forged" },
      };
      const hidden = (key: PropertyKey) => {
        if (typeof key !== "string" || !reserved.includes(key) || looked.has(key)) return false;
        looked.add(key);
        return true;
      };
      return new Proxy(target, {
        getOwnPropertyDescriptor: (object, key) =>
          hidden(key) ? undefined : Reflect.getOwnPropertyDescriptor(object, key),
        has: (object, key) => (hidden(key) ? false : Reflect.has(object, key)),
      }) as JwtClaims;
    };
    // identkit sets no nbf, cnf or act here, and sid only from issue: the rest came from the Proxy.
    const leaked = (token: string) =>
      reserved.filter((name) => {
        const value = parts(token).payload[name];
        return value !== undefined && !(name === "sid" && value === user.session.id);
      });
    // Either the call throws, or the token holds none of the hidden members.
    const issued = await t
      .issued(user.token, "sync", { claims: shifty() })
      .catch((error: unknown) => error);
    if (!(issued instanceof InvalidArgumentError)) {
      const { token } = issued as { token: string };
      expect(leaked(token)).toEqual([]);
    }
    const signed = await t.ik.jwt
      .sign({ audience: "service", subject: { accountId: user.account.id }, claims: shifty() })
      .catch((error: unknown) => error);
    if (!(signed instanceof InvalidArgumentError)) {
      const { token } = signed as { token: string };
      expect(leaked(token)).toEqual([]);
    }
  });

  it("throws for a claim member named __proto__, at any depth, also in an array", async () => {
    const t = jwtSetup();
    const user = await t.signIn();
    for (const claims of [
      JSON.parse('{"__proto__":{"sub":"x"}}') as object,
      JSON.parse('{"a":{"__proto__":{"admin":true}}}') as object,
      JSON.parse('{"a":[{"__proto__":{"admin":true}}]}') as object,
    ]) {
      await expect(t.issued(user.token, "sync", { claims })).rejects.toThrow(/__proto__/);
    }
  });
});

describe("jwt: keys", () => {
  it("rotation keeps old tokens valid while their key is published, and only the active key signs", async () => {
    const t = jwtSetup();
    const user = await t.signIn();
    const old = await t.issued(user.token);
    expect(old.keyId).toBe("a");
    const next = keyPair("ES256");
    // Step 1 and 2 of the README: B added, then made active; A still holds its private key.
    const both = createWebCryptoJwtSigner({
      keys: { a: { alg: "EdDSA", privateKey: ed.pem }, b: { alg: "ES256", privateKey: next.pem } },
      activeKeyId: "b",
    });
    const stage2 = t.build(baseJwt(both));
    const fromBoth = await stage2.jwt.issue({
      audience: "sync",
      source: { kind: "session", token: user.token },
    });
    expect(fromBoth).toMatchObject({ status: "issued", keyId: "b" });
    // Step 3: A moves to publishedOnly.
    const rotated = createWebCryptoJwtSigner({
      keys: { b: { alg: "ES256", privateKey: next.pem } },
      activeKeyId: "b",
      publishedOnly: { a: { alg: "EdDSA", publicKey: ed.publicJwk } },
    });
    const stage3 = t.build(baseJwt(rotated));
    expect(await stage3.jwt.verify(old.token, { audience: "sync" })).toMatchObject({
      status: "valid",
      keyId: "a",
    });
    const fresh = await stage3.jwt.issue({
      audience: "sync",
      source: { kind: "session", token: user.token },
    });
    expect(fresh).toMatchObject({ status: "issued", keyId: "b" });
    expect(parts((fresh as { token: string }).token).header["kid"]).toBe("b");
    // Step 4: A removed.
    const done = t.build(
      baseJwt(
        createWebCryptoJwtSigner({
          keys: { b: { alg: "ES256", privateKey: next.pem } },
          activeKeyId: "b",
        }),
      ),
    );
    expect(await done.jwt.verify(old.token, { audience: "sync" })).toEqual({
      status: "refused",
      reason: "unknown_key",
    });
    expect(
      (await done.jwt.verify((fresh as { token: string }).token, { audience: "sync" })).status,
    ).toBe("valid");
  });

  it("a broken other key does not stop verify; a broken named key is unknown", async () => {
    const inner = signerA();
    const brokenKey = {
      kty: "OKP",
      crv: "Ed25519",
      x: "AAAA",
      kid: "b",
      alg: "EdDSA",
      use: "sig",
    } as PublicJwk;
    let extra: PublicJwk[] = [brokenKey];
    const signer: JwtSigner = {
      activeKey: () => inner.activeKey(),
      sign: (kid, data) => inner.sign(kid, data),
      publicKeys: async () => [...(await inner.publicKeys()), ...extra],
    };
    const t = jwtSetup(baseJwt(signer));
    const user = await t.signIn();
    const { token } = await t.issued(user.token);
    expect((await t.ik.jwt.verify(token, { audience: "sync" })).status).toBe("valid");
    const { header, payload, signature } = parts(token);
    const asB = `${b64({ ...header, kid: "b" })}.${b64(payload)}.${signature.toString("base64url")}`;
    expect(await t.ik.jwt.verify(asB, { audience: "sync" })).toEqual({
      status: "refused",
      reason: "unknown_key",
    });
    expect((await t.ik.jwt.jwks()).body.keys.map((key) => key.kid)).toEqual(["a"]);
    // The named key listed twice: refused, never a guess.
    extra = await inner.publicKeys();
    expect(await t.ik.jwt.verify(token, { audience: "sync" })).toEqual({
      status: "refused",
      reason: "unknown_key",
    });
  });

  it("jwks leaves out a key that verify refuses and a twice listed kid, and reports", async () => {
    const inner = signerA();
    const twice = keyPair("EdDSA").publicJwk;
    // Valid base64url coordinates of 32 bytes, but not a point on P-256.
    const offCurve = {
      x: Buffer.alloc(32, 1).toString("base64url"),
      y: Buffer.alloc(32, 2).toString("base64url"),
    };
    const listed = [
      ...(await inner.publicKeys()),
      { kty: "OKP", crv: "Ed25519", x: "AAAA", kid: "b", alg: "EdDSA", use: "sig" },
      { kty: "OKP", crv: "Ed25519", x: twice.x, kid: "c", alg: "EdDSA", use: "sig" },
      { kty: "OKP", crv: "Ed25519", x: twice.x, kid: "c", alg: "EdDSA", use: "sig" },
      { kty: "OKP", crv: "Ed25519", x: twice.x, alg: "EdDSA" },
      { kty: "EC", crv: "P-256", ...offCurve, kid: "e", alg: "ES256", use: "sig" },
      { kty: "OKP", crv: "Ed25519", x: twice.x, kid: "d", alg: "RS256", use: "sig" },
      { kty: "OKP", crv: "Ed25519", x: twice.x, kid: "d", alg: "EdDSA", use: "sig" },
    ] as PublicJwk[];
    const signer: JwtSigner = {
      activeKey: () => inner.activeKey(),
      sign: (kid, data) => inner.sign(kid, data),
      publicKeys: async () => listed,
    };
    const reported: unknown[] = [];
    const t = jwtSetup({ ...baseJwt(signer), onKeyError: (error) => void reported.push(error) });
    const { body } = await t.ik.jwt.jwks();
    expect(body.keys).toEqual([
      { kty: "OKP", crv: "Ed25519", x: ed.publicJwk.x, kid: "a", alg: "EdDSA", use: "sig" },
    ]);
    expect(reported.map((error) => (error as Error).message)).toEqual([
      expect.stringContaining('"b"'),
      expect.stringContaining('"c" twice'),
      expect.stringContaining("without a valid kid or alg"),
      expect.stringContaining('"e"'),
      expect.stringContaining('"d" twice'),
    ]);
    expect(JSON.stringify(reported.map(String))).not.toContain(twice.x);
    expect(JSON.stringify(reported.map(String))).not.toContain(offCurve.x);
    expect(
      await t.ik.jwt.verify(
        [
          b64({ alg: "ES256", typ: "JWT", kid: "e" }),
          b64({}),
          Buffer.alloc(64).toString("base64url"),
        ].join("."),
        { audience: "sync" },
      ),
    ).toEqual({ status: "refused", reason: "unknown_key" });

    const throwing = jwtSetup({
      ...baseJwt(signer),
      onKeyError: () => {
        throw new Error("logger down");
      },
    });
    expect((await throwing.ik.jwt.jwks()).body.keys.map((key) => key.kid)).toEqual(["a"]);
    const silent = jwtSetup(baseJwt(signer));
    expect((await silent.ik.jwt.jwks()).body.keys.map((key) => key.kid)).toEqual(["a"]);
  });

  it("issue and sign throw and sign nothing if publicKeys() omits the active key", async () => {
    const inner = signerA();
    let published: PublicJwk[] = [];
    let signatures = 0;
    const signer: JwtSigner = {
      activeKey: () => inner.activeKey(),
      sign: (kid, data) => {
        signatures += 1;
        return inner.sign(kid, data);
      },
      publicKeys: async () => published,
    };
    const t = jwtSetup(baseJwt(signer));
    const user = await t.signIn();
    const issue = () =>
      t.ik.jwt.issue({ audience: "sync", source: { kind: "session", token: user.token } });
    const sign = () =>
      t.ik.jwt.sign({ audience: "service", subject: { accountId: user.account.id } });
    const message = /signer\.publicKeys\(\) does not publish the active key "a"/;
    await expect(issue()).rejects.toThrow(message);
    await expect(sign()).rejects.toThrow(message);
    // Published under another algorithm, or twice: not the key that signs.
    const [own] = await inner.publicKeys();
    if (!own) throw new Error("no key");
    published = [{ ...own, alg: "ES256" }];
    await expect(issue()).rejects.toThrow(message);
    published = [own, own];
    await expect(issue()).rejects.toThrow(message);
    expect(signatures).toBe(0);
    expect(t.events.filter((event) => event.type === "jwt.issued")).toEqual([]);

    published = [own];
    expect((await issue()).status).toBe("issued");
    expect(signatures).toBe(1);
  });

  it("keeps at most 64 imported verification keys", async () => {
    const xs = Array.from({ length: 65 }, () => keyPair("EdDSA").publicJwk.x as string);
    let current = 0;
    const signer: JwtSigner = {
      activeKey: () => ({ kid: "a", alg: "EdDSA" }),
      sign: () => Promise.resolve(new Uint8Array(64)),
      publicKeys: async () => [
        { kty: "OKP", crv: "Ed25519", x: xs[current] ?? "", kid: "a", alg: "EdDSA", use: "sig" },
      ],
    };
    const t = jwtSetup(baseJwt(signer));
    const forged = `${b64({ alg: "EdDSA", typ: "JWT", kid: "a" })}.${b64({})}.${Buffer.alloc(64).toString("base64url")}`;
    const importKey = vi.spyOn(crypto.subtle, "importKey");
    try {
      const importsFor = async (index: number) => {
        current = index;
        const before = importKey.mock.calls.length;
        expect(await t.ik.jwt.verify(forged, { audience: "sync" })).toEqual({
          status: "refused",
          reason: "bad_signature",
        });
        return importKey.mock.calls.length - before;
      };
      expect(await importsFor(0)).toBe(1);
      expect(await importsFor(0)).toBe(0);
      for (let index = 1; index < 65; index += 1) expect(await importsFor(index)).toBe(1);
      // 65 keys seen: the least recently used one (index 0) was dropped, the newest is kept.
      expect(await importsFor(64)).toBe(0);
      expect(await importsFor(0)).toBe(1);
    } finally {
      importKey.mockRestore();
    }
  });

  it("a kid that no key can have costs no signer call", async () => {
    const inner = signerA();
    let calls = 0;
    const signer: JwtSigner = {
      activeKey: () => inner.activeKey(),
      sign: (kid, data) => inner.sign(kid, data),
      publicKeys: () => {
        calls += 1;
        return inner.publicKeys();
      },
    };
    const t = jwtSetup(baseJwt(signer));
    for (const kid of ["a b", "", "x".repeat(65)]) {
      const token = `${b64({ alg: "EdDSA", typ: "JWT", kid })}.${b64({})}.${Buffer.alloc(64).toString("base64url")}`;
      expect(await t.ik.jwt.verify(token, { audience: "sync" })).toEqual({
        status: "refused",
        reason: "unknown_key",
      });
    }
    expect(calls).toBe(0);
  });

  it("identkit tokens verify with node:crypto and the JWKS", async () => {
    for (const signer of [
      signerA(),
      createWebCryptoJwtSigner({
        keys: { e: { alg: "ES256", privateKey: ec.pem } },
        activeKeyId: "e",
      }),
    ]) {
      const t = jwtSetup(baseJwt(signer));
      const user = await t.signIn();
      const { token } = await t.issued(user.token);
      const { header, signingInput, signature } = parts(token);
      const jwk = (await t.ik.jwt.jwks()).body.keys.find((k) => k.kid === header["kid"]);
      expect(jwk).toBeDefined();
      expect(header["alg"]).toBe(jwk?.alg);
      expect(nodeVerifies(jwk as PublicJwk, Buffer.from(signingInput), signature)).toBe(true);
      const tampered = Buffer.from(signingInput.replace(/.$/, (c) => (c === "A" ? "B" : "A")));
      expect(nodeVerifies(jwk as PublicJwk, tampered, signature)).toBe(false);
    }
  });
});

describe("jwt: audit events", () => {
  it("fails the call and returns no token when the jwt.issued event is refused", async () => {
    const t = jwtSetup();
    const user = await t.signIn();
    t.sink.refuse = true;
    await expect(
      t.ik.jwt.issue({ audience: "sync", source: { kind: "session", token: user.token } }),
    ).rejects.toThrow("audit sink down");
    await expect(
      t.ik.jwt.sign({ audience: "service", subject: { accountId: user.account.id } }),
    ).rejects.toThrow("audit sink down");
  });

  it("best_effort returns the token and reports the refused event", async () => {
    const reported: [unknown, AuditEvent][] = [];
    const t = jwtSetup({
      ...baseJwt(),
      auditIssued: "best_effort",
      onAuditError: (error, event) => {
        reported.push([error, event]);
        throw new Error("handler fails too");
      },
    });
    const user = await t.signIn();
    t.sink.refuse = true;
    const result = await t.ik.jwt.issue({
      audience: "sync",
      source: { kind: "session", token: user.token },
    });
    expect(result.status).toBe("issued");
    expect(reported).toHaveLength(1);
    expect(String(reported[0]?.[0])).toContain("audit sink down");
    expect(reported[0]?.[1]).toMatchObject({
      type: "jwt.issued",
      jwtId: (result as { jwtId: string }).jwtId,
    });
  });
});

describe("jwt: sign", () => {
  it("signs for a bare subject with sid and act, capped by expiresNotAfter", async () => {
    const t = jwtSetup();
    const user = await t.signIn();
    const notAfter = new Date(t.clock.now().getTime() + 120_000);
    const result = await t.ik.jwt.sign({
      audience: "service",
      subject: { accountId: user.account.id, sessionId: "own-session-1", agentId: "agent-7" },
      expiresNotAfter: notAfter,
      claims: { scope: "jobs:read" },
    });
    if (result.status !== "issued") throw new Error(result.reason);
    const { payload } = parts(result.token);
    expect(payload).toMatchObject({
      sub: user.account.id,
      sid: "own-session-1",
      act: { sub: "agent-7" },
      aud: "service",
      scope: "jobs:read",
      exp: notAfter.getTime() / 1000,
    });
    expect(t.events.filter((e) => e.type === "jwt.issued").at(-1)).toEqual({
      type: "jwt.issued",
      at: t.clock.now(),
      accountId: user.account.id,
      sessionId: "own-session-1",
      agentId: "agent-7",
      audience: "service",
      keyId: "a",
      jwtId: result.jwtId,
      method: "subject",
    });
  });

  it("checks its input", async () => {
    const t = jwtSetup();
    const user = await t.signIn();
    const accountId = user.account.id;
    const bad: unknown[] = [
      null,
      { audience: "service" },
      { audience: "service", subject: { accountId: "" } },
      { audience: "service", subject: { accountId: "x".repeat(257) } },
      { audience: "service", subject: { accountId, sessionId: "" } },
      { audience: "service", subject: { accountId, agentId: 7 } },
      { audience: "service", subject: { accountId }, expiresNotAfter: t.clock.now() },
      { audience: "service", subject: { accountId }, expiresNotAfter: new Date(Number.NaN) },
      { audience: "service", subject: { accountId }, expiresNotAfter: "2030-01-02" },
    ];
    for (const input of bad) {
      await expect(t.ik.jwt.sign(input as never), JSON.stringify(input)).rejects.toThrow(
        InvalidArgumentError,
      );
    }
  });
});

describe("jwt: verify", () => {
  it("refuses malformed tokens, unknown keys, other issuers and broken signatures", async () => {
    const t = jwtSetup();
    const user = await t.signIn();
    const { token } = await t.issued(user.token);
    const refused = async (value: unknown) => {
      const result = await t.ik.jwt.verify(value as string, { audience: "sync" });
      return result.status === "refused" ? result.reason : "valid";
    };
    for (const value of [
      "",
      "a.b",
      "a.b.c.d",
      token.replace(/\.[^.]+$/, ""),
      42,
      null,
      "x".repeat(30_000),
    ]) {
      expect(await refused(value)).toBe("malformed");
    }
    const { header, payload, signature } = parts(token);
    const withHeader = (h: object) =>
      `${b64(h)}.${b64(payload)}.${signature.toString("base64url")}`;
    expect(await refused(withHeader({ ...header, kid: "zzz" }))).toBe("unknown_key");
    expect(await refused(withHeader({ alg: header["alg"], typ: "JWT" }))).toBe("malformed");
    expect(await refused(withHeader({ ...header, crit: ["exp"] }))).toBe("malformed");
    const flipped = Buffer.from(signature);
    flipped[0] = (flipped[0] ?? 0) ^ 1;
    expect(await refused(`${b64(header)}.${b64(payload)}.${flipped.toString("base64url")}`)).toBe(
      "bad_signature",
    );
    const changedPayload = `${b64(header)}.${b64({ ...payload, sub: "other" })}.${signature.toString("base64url")}`;
    expect(await refused(changedPayload)).toBe("bad_signature");

    const elsewhere = t.build({ ...baseJwt(signerA()), issuer: "https://other.example.com" });
    expect(await elsewhere.jwt.verify(token, { audience: "sync" })).toEqual({
      status: "refused",
      reason: "wrong_issuer",
    });
    await expect(t.ik.jwt.verify(token, null as never)).rejects.toThrow(InvalidArgumentError);
  });

  it("applies exp and iat with the clock skew", async () => {
    const t = jwtSetup();
    const user = await t.signIn();
    const { token } = await t.issued(user.token, "sync", { ttlSeconds: 60 });
    const start = t.clock.now();
    t.clock.advanceSeconds(60 + 59);
    expect((await t.ik.jwt.verify(token, { audience: "sync" })).status).toBe("valid");
    t.clock.advanceSeconds(1);
    expect(await t.ik.jwt.verify(token, { audience: "sync" })).toEqual({
      status: "refused",
      reason: "expired",
    });
    t.clock.set(new Date(start.getTime() - 60_000));
    expect((await t.ik.jwt.verify(token, { audience: "sync" })).status).toBe("valid");
    t.clock.set(new Date(start.getTime() - 61_000));
    expect(await t.ik.jwt.verify(token, { audience: "sync" })).toEqual({
      status: "refused",
      reason: "not_yet_valid",
    });
    const strict = t.build({ ...baseJwt(signerA()), clockSkewSeconds: 0 });
    t.clock.set(new Date(start.getTime() + 60_000));
    expect(await strict.jwt.verify(token, { audience: "sync" })).toEqual({
      status: "refused",
      reason: "expired",
    });
  });

  it("accepts an audience array that contains the audience", async () => {
    const t = jwtSetup();
    const now = Math.floor(t.clock.now().getTime() / 1000);
    const input = `${b64({ alg: "EdDSA", typ: "JWT", kid: "a" })}.${b64({ iss: ISSUER, sub: "s", aud: ["x", "sync"], iat: now, exp: now + 60, jti: "j" })}`;
    const signature = nodeSign(null, Buffer.from(input), createPrivateKey(ed.pem)).toString(
      "base64url",
    );
    expect((await t.ik.jwt.verify(`${input}.${signature}`, { audience: "sync" })).status).toBe(
      "valid",
    );
    expect((await t.ik.jwt.verify(`${input}.${signature}`, { audience: "other" })).status).toBe(
      "refused",
    );
    const noJti = `${b64({ alg: "EdDSA", typ: "JWT", kid: "a" })}.${b64({ iss: ISSUER, sub: "s", aud: "sync", iat: now, exp: now + 60 })}`;
    const sig2 = nodeSign(null, Buffer.from(noJti), createPrivateKey(ed.pem)).toString("base64url");
    expect(await t.ik.jwt.verify(`${noJti}.${sig2}`, { audience: "sync" })).toEqual({
      status: "refused",
      reason: "malformed",
    });
  });

  it("checkSource refuses a token whose session or account ended", async () => {
    const t = jwtSetup();
    const user = await t.signIn();
    const { token } = await t.issued(user.token);
    expect((await t.ik.jwt.verify(token, { audience: "sync", checkSource: true })).status).toBe(
      "valid",
    );
    await t.ik.sessions.revoke(user.token);
    expect((await t.ik.jwt.verify(token, { audience: "sync" })).status).toBe("valid");
    expect(await t.ik.jwt.verify(token, { audience: "sync", checkSource: true })).toEqual({
      status: "refused",
      reason: "source_ended",
    });

    const other = await t.signIn();
    const signed = await t.ik.jwt.sign({
      audience: "service",
      subject: { accountId: other.account.id },
    });
    const signedToken = (signed as { token: string }).token;
    expect(
      (await t.ik.jwt.verify(signedToken, { audience: "service", checkSource: true })).status,
    ).toBe("valid");
    await t.ik.accounts.disable(other.account.id);
    expect(await t.ik.jwt.verify(signedToken, { audience: "service", checkSource: true })).toEqual({
      status: "refused",
      reason: "source_ended",
    });

    const third = await t.signIn();
    const withAgent = await t.ik.jwt.sign({
      audience: "service",
      subject: { accountId: third.account.id, agentId: "ag" },
    });
    await expect(
      t.ik.jwt.verify((withAgent as { token: string }).token, {
        audience: "service",
        checkSource: true,
      }),
    ).rejects.toThrow(/not configured: agents/);
  });
});

describe("jwt: input snapshot", () => {
  const audiences = {
    sync: { ttlSeconds: 300, maxTtlSeconds: 3600 },
    wide: { maxTtlSeconds: 3600, sources: ["subject" as const] },
    narrow: { ttlSeconds: 30, maxTtlSeconds: 30, sources: ["subject" as const] },
  };

  it("issue signs the audience it checked, also if a claims function changes the input", async () => {
    const t = jwtSetup({ ...baseJwt(), audiences });
    const user = await t.signIn();
    const input: Parameters<typeof t.ik.jwt.issue>[0] = {
      audience: "sync",
      source: { kind: "session", token: user.token },
      ttlSeconds: 3600,
      claims: () => {
        input.audience = "narrow";
        input.ttlSeconds = 1;
        return {};
      },
    };
    const result = await t.ik.jwt.issue(input);
    if (result.status !== "issued") throw new Error(result.reason);
    expect(parts(result.token).payload["aud"]).toBe("sync");
    expect(t.events.filter((e) => e.type === "jwt.issued").at(-1)?.audience).toBe("sync");
    expect(await t.ik.jwt.verify(result.token, { audience: "narrow" })).toEqual({
      status: "refused",
      reason: "wrong_audience",
    });
    expect((await t.ik.jwt.verify(result.token, { audience: "sync" })).status).toBe("valid");
  });

  it("sign reads the audience once, so a getter cannot swap it after the check", async () => {
    const t = jwtSetup({ ...baseJwt(), audiences });
    const user = await t.signIn();
    let reads = 0;
    const input = {
      get audience() {
        reads += 1;
        return reads === 1 ? "wide" : "narrow";
      },
      subject: { accountId: user.account.id },
      ttlSeconds: 3600,
    };
    const result = await t.ik.jwt.sign(input);
    if (result.status !== "issued") throw new Error(result.reason);
    const { payload } = parts(result.token);
    expect(payload["aud"]).toBe("wide");
    expect(Number(payload["exp"]) - Number(payload["iat"])).toBe(3600);
    expect(reads).toBe(1);
    await expect(
      t.ik.jwt.sign({ audience: 42 as never, subject: { accountId: user.account.id } }),
    ).rejects.toThrow(InvalidArgumentError);
  });

  it("sign reads each subject id once, so a getter cannot swap it after the check", async () => {
    const t = jwtSetup();
    const user = await t.signIn();
    const reads = { accountId: 0, sessionId: 0, agentId: 0 };
    const subject = {
      get accountId() {
        reads.accountId += 1;
        return reads.accountId === 1 ? user.account.id : "";
      },
      get sessionId() {
        reads.sessionId += 1;
        return reads.sessionId === 1 ? "first-session" : "second-session";
      },
      get agentId() {
        reads.agentId += 1;
        return reads.agentId === 1 ? "first-agent" : "second-agent";
      },
    };
    const result = await t.ik.jwt.sign({ audience: "service", subject });
    if (result.status !== "issued") throw new Error(result.reason);
    const { payload } = parts(result.token);
    expect(payload["sub"]).toBe(user.account.id);
    expect(payload["sid"]).toBe("first-session");
    expect(payload["act"]).toEqual({ sub: "first-agent" });
    const event = t.events.filter((e) => e.type === "jwt.issued").at(-1);
    expect(event).toMatchObject({ sessionId: "first-session", agentId: "first-agent" });
    expect(reads).toEqual({ accountId: 1, sessionId: 1, agentId: 1 });
  });

  it("sign reads expiresNotAfter once, with Date's own getTime", async () => {
    const t = jwtSetup();
    const user = await t.signIn();
    const end = t.clock.now().getTime() + 120_000;
    class Shifty extends Date {
      override getTime() {
        return Number.NaN;
      }
    }
    const result = await t.ik.jwt.sign({
      audience: "service",
      subject: { accountId: user.account.id },
      expiresNotAfter: new Shifty(end),
    });
    if (result.status !== "issued") throw new Error(result.reason);
    expect(parts(result.token).payload["exp"]).toBe(end / 1000);
  });

  const fakeDates: [string, (end: number) => Date][] = [
    ["has no Date internal slot", () => Object.create(Date.prototype) as Date],
    ["is a Proxy of a real Date", (end) => new Proxy(new Date(end), {})],
    [
      "has its own getTime on a Date prototype",
      (end) => Object.create(Date.prototype, { getTime: { value: () => end } }) as Date,
    ],
    [
      "is a revoked Proxy of a Date",
      (end) => {
        const { proxy, revoke } = Proxy.revocable(new Date(end), {});
        revoke();
        return proxy;
      },
    ],
    [
      "is a Proxy whose getPrototypeOf trap throws",
      (end) =>
        new Proxy(new Date(end), {
          getPrototypeOf: () => {
            throw new RangeError("trap");
          },
        }),
    ],
  ];

  it.each(fakeDates)("sign refuses an expiresNotAfter that %s", async (_, fake) => {
    const t = jwtSetup();
    const user = await t.signIn();
    const expiresNotAfter = fake(t.clock.now().getTime() + 120_000);
    await expect(
      t.ik.jwt.sign({
        audience: "service",
        subject: { accountId: user.account.id },
        expiresNotAfter,
      }),
    ).rejects.toThrow(InvalidArgumentError);
  });
});
