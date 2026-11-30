import { generateKeyPairSync } from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  createWebCryptoJwtSigner,
  InvalidArgumentError,
  type JwtAlgorithm,
  type JwtSigningJwk,
  type PublicJwk,
} from "../src/index.js";
import { keyPair, nodeVerifies } from "./jwt-helpers.js";

const PRIVATE_MEMBERS = ["d", "p", "q", "dp", "dq", "qi", "k", "oth"];

afterEach(() => {
  vi.restoreAllMocks();
});

describe("createWebCryptoJwtSigner", () => {
  for (const alg of ["EdDSA", "ES256"] as const) {
    for (const form of ["pem", "jwk"] as const) {
      it(`signs with ${alg} from a ${form} key, verifiable by node:crypto (J13)`, async () => {
        const pair = keyPair(alg);
        const signer = createWebCryptoJwtSigner({
          keys: { k1: { alg, privateKey: pair[form] } },
          activeKeyId: "k1",
        });
        expect(signer.activeKey()).toEqual({ kid: "k1", alg });
        const data = new TextEncoder().encode("header.payload");
        const signature = await signer.sign("k1", data);
        expect(signature.byteLength).toBe(64);
        const [jwk] = await signer.publicKeys();
        expect(jwk).toMatchObject({ kid: "k1", alg, use: "sig" });
        expect(nodeVerifies(jwk as PublicJwk, data, signature)).toBe(true);
        const changed = new TextEncoder().encode("header.payloaD");
        expect(nodeVerifies(jwk as PublicJwk, changed, signature)).toBe(false);
      });
    }
  }

  it("publishes no private member, from PEM and from JWK keys (J9)", async () => {
    const ed = keyPair("EdDSA");
    const ec = keyPair("ES256");
    const retired = keyPair("ES256");
    const signer = createWebCryptoJwtSigner({
      keys: {
        a: { alg: "EdDSA", privateKey: ed.pem },
        b: { alg: "ES256", privateKey: ec.jwk },
        c: { alg: "EdDSA", privateKey: keyPair("EdDSA").jwk },
        k4: { alg: "ES256", privateKey: keyPair("ES256").pem },
      },
      activeKeyId: "b",
      publishedOnly: { old: { alg: "ES256", publicKey: retired.publicJwk } },
    });
    const keys = await signer.publicKeys();
    expect(keys.map((k) => k.kid)).toEqual(["b", "a", "c", "k4", "old"]);
    const text = JSON.stringify(keys);
    for (const member of PRIVATE_MEMBERS) expect(text).not.toContain(`"${member}":`);
    for (const key of keys) {
      const allowed =
        key.kty === "EC"
          ? ["kty", "crv", "x", "y", "kid", "alg", "use"]
          : ["kty", "crv", "x", "kid", "alg", "use"];
      expect(Object.keys(key).toSorted()).toEqual(allowed.toSorted());
    }
  });

  it("refuses a JWK whose public part belongs to another key (J8)", async () => {
    for (const alg of ["EdDSA", "ES256"] as const) {
      const mine = keyPair(alg);
      const other = keyPair(alg);
      const mixed = {
        ...mine.jwk,
        x: other.publicJwk.x as string,
        ...(alg === "ES256" ? { y: other.publicJwk.y as string } : {}),
      };
      const signer = createWebCryptoJwtSigner({
        keys: { k1: { alg, privateKey: mixed } },
        activeKeyId: "k1",
      });
      await expect(signer.publicKeys()).rejects.toThrow(InvalidArgumentError);
      await expect(signer.sign("k1", new Uint8Array(1))).rejects.toThrow(InvalidArgumentError);
    }
  });

  it("refuses a mismatched JWK also on a runtime that does not check it at import (J8)", async () => {
    // Node refuses the mismatched JWK at importKey. A runtime that imports it from `d` alone
    // would not; this stands in for it, so only the signer's self-test can catch the mismatch.
    const subtle = crypto.subtle;
    const importKey = subtle.importKey.bind(subtle);
    for (const alg of ["EdDSA", "ES256"] as const) {
      const mine = keyPair(alg);
      const other = keyPair(alg);
      const mixed = {
        ...mine.jwk,
        x: other.publicJwk.x as string,
        ...(alg === "ES256" ? { y: other.publicJwk.y as string } : {}),
      };
      const spy = vi.spyOn(subtle, "importKey").mockImplementation(((
        format: string,
        keyData: unknown,
        ...rest: unknown[]
      ) => {
        const data = keyData as Record<string, unknown>;
        if (format === "jwk" && data["d"] === mine.jwk.d) {
          // The lax runtime: the private key from `d`, the public part ignored.
          return (importKey as (...args: unknown[]) => unknown)(format, { ...mine.jwk }, ...rest);
        }
        return (importKey as (...args: unknown[]) => unknown)(format, keyData, ...rest);
      }) as typeof subtle.importKey);
      const signer = createWebCryptoJwtSigner({
        keys: { k1: { alg, privateKey: mixed } },
        activeKeyId: "k1",
      });
      await expect(signer.publicKeys()).rejects.toThrow(/does not match its private key/);
      spy.mockRestore();
    }
  });

  it("refuses a key that does not match its alg, at the first use", async () => {
    const cases: [JwtAlgorithm, string | JwtSigningJwk][] = [
      ["ES256", keyPair("EdDSA").pem],
      ["EdDSA", keyPair("ES256").pem],
      ["ES256", keyPair("EdDSA").jwk],
      ["EdDSA", keyPair("ES256").jwk],
      [
        "ES256",
        generateKeyPairSync("ec", { namedCurve: "P-384" })
          .privateKey.export({ format: "pem", type: "pkcs8" })
          .toString(),
      ],
      [
        "ES256",
        generateKeyPairSync("rsa", { modulusLength: 2048 })
          .privateKey.export({ format: "pem", type: "pkcs8" })
          .toString(),
      ],
    ];
    for (const [alg, privateKey] of cases) {
      const signer = createWebCryptoJwtSigner({
        keys: { k: { alg, privateKey } },
        activeKeyId: "k",
      });
      await expect(signer.publicKeys()).rejects.toThrow(InvalidArgumentError);
    }
  });

  it("refuses a PEM that is not PKCS#8", async () => {
    const sec1 = generateKeyPairSync("ec", { namedCurve: "P-256" })
      .privateKey.export({ format: "pem", type: "sec1" })
      .toString();
    for (const privateKey of [
      sec1,
      "not a key",
      "-----BEGIN PRIVATE KEY-----\n!!\n-----END PRIVATE KEY-----",
    ]) {
      const signer = createWebCryptoJwtSigner({
        keys: { k: { alg: "ES256", privateKey } },
        activeKeyId: "k",
      });
      await expect(signer.sign("k", new Uint8Array(1))).rejects.toThrow(/PKCS#8 PEM/);
    }
  });

  it("checks the options at construction", () => {
    const pem = keyPair("EdDSA").pem;
    const bad: unknown[] = [
      undefined,
      {},
      { keys: {}, activeKeyId: "k" },
      { keys: { k: { alg: "EdDSA", privateKey: pem } }, activeKeyId: "other" },
      { keys: { "bad id": { alg: "EdDSA", privateKey: pem } }, activeKeyId: "bad id" },
      { keys: { k: { alg: "RS256", privateKey: pem } }, activeKeyId: "k" },
      { keys: { k: { alg: "HS256", privateKey: pem } }, activeKeyId: "k" },
      { keys: { k: { alg: "EdDSA", privateKey: 42 } }, activeKeyId: "k" },
      {
        keys: { k: { alg: "EdDSA", privateKey: pem } },
        activeKeyId: "k",
        publishedOnly: { k: { alg: "EdDSA", publicKey: keyPair("EdDSA").publicJwk } },
      },
      {
        keys: { k: { alg: "EdDSA", privateKey: pem } },
        activeKeyId: "k",
        publishedOnly: { old: { alg: "EdDSA", publicKey: keyPair("EdDSA").jwk } },
      },
      {
        keys: { k: { alg: "EdDSA", privateKey: pem } },
        activeKeyId: "k",
        publishedOnly: { old: { alg: "ES256", publicKey: keyPair("EdDSA").publicJwk } },
      },
    ];
    for (const options of bad) {
      expect(() => createWebCryptoJwtSigner(options as never)).toThrow(InvalidArgumentError);
    }
  });

  it("refuses a public part of the wrong length, publishedOnly at construction (L4)", async () => {
    const ed = keyPair("EdDSA");
    const ec = keyPair("ES256");
    const short = "AAAA";
    const long = Buffer.alloc(33).toString("base64url");
    // The same 32 bytes with a set unused bit: not the canonical spelling.
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const x = ed.publicJwk.x as string;
    const respelled = `${x.slice(0, -1)}${alphabet.charAt(alphabet.indexOf(x.charAt(42)) ^ 1)}`;
    expect(Buffer.from(respelled, "base64url").equals(Buffer.from(x, "base64url"))).toBe(true);
    for (const publicKey of [
      { ...ed.publicJwk, x: short },
      { ...ed.publicJwk, x: long },
      { ...ed.publicJwk, x: respelled },
    ]) {
      expect(() =>
        createWebCryptoJwtSigner({
          keys: { k: { alg: "EdDSA", privateKey: ed.pem } },
          activeKeyId: "k",
          publishedOnly: { old: { alg: "EdDSA", publicKey } },
        }),
      ).toThrow(InvalidArgumentError);
    }
    for (const publicKey of [
      { ...ec.publicJwk, x: short },
      { ...ec.publicJwk, y: short },
    ]) {
      expect(() =>
        createWebCryptoJwtSigner({
          keys: { k: { alg: "EdDSA", privateKey: ed.pem } },
          activeKeyId: "k",
          publishedOnly: { old: { alg: "ES256", publicKey } },
        }),
      ).toThrow(InvalidArgumentError);
    }
    // A private JWK with a short public part fails at the first use.
    const signer = createWebCryptoJwtSigner({
      keys: { k: { alg: "ES256", privateKey: { ...ec.jwk, y: short } } },
      activeKeyId: "k",
    });
    await expect(signer.publicKeys()).rejects.toThrow(InvalidArgumentError);
  });

  it("signs only with keys that hold a private key", async () => {
    const signer = createWebCryptoJwtSigner({
      keys: { k: { alg: "EdDSA", privateKey: keyPair("EdDSA").pem } },
      activeKeyId: "k",
      publishedOnly: { old: { alg: "EdDSA", publicKey: keyPair("EdDSA").publicJwk } },
    });
    await expect(signer.sign("old", new Uint8Array(1))).rejects.toThrow(/no private key/);
    await expect(signer.sign("missing", new Uint8Array(1))).rejects.toThrow(/no private key/);
  });

  it("is not changed by a later change to its input", async () => {
    const pair = keyPair("ES256");
    const jwk = { ...pair.jwk };
    const signer = createWebCryptoJwtSigner({
      keys: { k: { alg: "ES256", privateKey: jwk } },
      activeKeyId: "k",
    });
    jwk.x = keyPair("ES256").publicJwk.x as string;
    const [published] = await signer.publicKeys();
    expect(published?.x).toBe(pair.publicJwk.x);
    (published as { x: string }).x = "changed";
    const [again] = await signer.publicKeys();
    expect(again?.x).toBe(pair.publicJwk.x);
  });
});
