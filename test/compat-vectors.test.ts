import { createDecipheriv, hkdfSync } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  approvalChallenge,
  approvalChallengeAsync,
  createAesGcmSealer,
  createHmacHasher,
  hashPayload,
  hashPayloadAsync,
  type HashPurpose,
} from "../src/index.js";
import {
  APPROVAL_CHALLENGES,
  DIGESTS,
  HASH_KEY_HEX,
  PAYLOAD_HASHES,
  SEAL_KEY_K1_HEX,
  SEAL_KEY_OLD_HEX,
  SEALED,
  SEALED_V2,
  LATER_DIGESTS,
} from "./compat-vectors.js";

const hex = (text: string) => new Uint8Array(Buffer.from(text, "hex"));

const sealer = () =>
  createAesGcmSealer({
    keys: { k1: hex(SEAL_KEY_K1_HEX), old: hex(SEAL_KEY_OLD_HEX) },
    activeKeyId: "k1",
  });

describe("compatibility with values stored by identkit 0.1.1", () => {
  it("rule: digests match the 0.1.1 digests for every purpose", async () => {
    const hasher = createHmacHasher(hex(HASH_KEY_HEX));
    for (const [purpose, value, digest] of DIGESTS) {
      expect(await hasher.digest(purpose as HashPurpose, value), `${purpose} ${value}`).toBe(
        digest,
      );
    }
  });

  it("rule: digests of the purposes added later stay fixed, and every purpose has vectors", async () => {
    const hasher = createHmacHasher(hex(HASH_KEY_HEX));
    for (const [purpose, value, digest] of LATER_DIGESTS) {
      expect(await hasher.digest(purpose as HashPurpose, value), `${purpose} ${value}`).toBe(
        digest,
      );
    }
    // Compile-time complete: a new HashPurpose fails here until it has vectors.
    const purposes: Record<HashPurpose, true> = {
      "otp-code": true,
      address: true,
      "session-token": true,
      "webauthn-challenge": true,
      "enrollment-token": true,
      "person-key": true,
      "approval-id": true,
      "approval-evidence": true,
      "api-token": true,
      "oauth-client-secret": true,
      "oauth-code": true,
      "oauth-access-token": true,
      "oauth-refresh-ref": true,
      "oauth-refresh-token": true,
      "oauth-registration-address": true,
      "device-session-token": true,
      "device-proof-challenge": true,
      "agent-token": true,
      "agent-jwt-binding": true,
      "send-client-key": true,
      "invitation-token": true,
      "sign-in-link-token": true,
      "otp-client-key": true,
      "recovery-code": true,
    };
    const covered = new Set([...DIGESTS, ...LATER_DIGESTS].map(([purpose]) => purpose));
    expect([...covered].toSorted()).toEqual(Object.keys(purposes).toSorted());
  });

  it("rule: values sealed by 0.1.1 still open, also with a rotated-out key", async () => {
    const opener = sealer();
    for (const [plaintext, context, sealed] of SEALED) {
      expect(Buffer.from(await opener.open(sealed, context)).toString("hex")).toBe(plaintext);
    }
  });

  it("rule: values sealed in the 0.10.0 form open, also with a rotated-out key", async () => {
    const opener = sealer();
    for (const [plaintext, context, sealed] of SEALED_V2) {
      expect(Buffer.from(await opener.open(sealed, context)).toString("hex")).toBe(plaintext);
    }
  });

  it("rule: new sealed values use a key derived per context and open with node:crypto", async () => {
    const plaintext = hex("000102030405060708090a0b0c0d0e0f10111213");
    const context = "identkit/totp-secret\u0000factor-1\u0000account-1";
    const sealed = await sealer().seal(plaintext, context);
    const [format, keyId, iv, ciphertext, tag, ...rest] = sealed.split(".");
    expect([format, keyId, rest.length]).toEqual(["v2", "k1", 0]);
    expect(Buffer.from(iv ?? "", "base64url").byteLength).toBe(12);
    const decrypt = (key: Uint8Array) => {
      const decipher = createDecipheriv("aes-256-gcm", key, Buffer.from(iv ?? "", "base64url"), {
        authTagLength: 16,
      });
      decipher.setAAD(Buffer.from(`identkit/sealed/v2\u0000k1\u0000${context}`, "utf8"));
      decipher.setAuthTag(Buffer.from(tag ?? "", "base64url"));
      return Buffer.concat([
        decipher.update(Buffer.from(ciphertext ?? "", "base64url")),
        decipher.final(),
      ]).toString("hex");
    };
    const derive = (info: string) =>
      new Uint8Array(
        hkdfSync(
          "sha256",
          hex(SEAL_KEY_K1_HEX),
          new Uint8Array(0),
          `identkit/sealed/v2\u0000${info}`,
          32,
        ),
      );
    expect(decrypt(derive(context))).toBe(Buffer.from(plaintext).toString("hex"));
    // Neither the configured key itself nor the key of another purpose opens it.
    expect(() => decrypt(hex(SEAL_KEY_K1_HEX))).toThrow();
    expect(() => decrypt(derive("identkit/oidc/transaction/v1"))).toThrow();
  });

  it("rule: payload hashes match 0.1.1, sync and async", async () => {
    for (const [payload, digest] of PAYLOAD_HASHES) {
      const input = payload.startsWith("bytes:") ? hex(payload.slice(6)) : payload;
      expect(hashPayload(input), `sync ${payload}`).toBe(digest);
      expect(await hashPayloadAsync(input), `async ${payload}`).toBe(digest);
    }
  });

  it("rule: approval challenges match 0.1.1, sync and async", async () => {
    for (const [nonce, payloadHash, accountId, challenge] of APPROVAL_CHALLENGES) {
      expect(approvalChallenge(nonce, payloadHash, accountId), `sync ${nonce}`).toBe(challenge);
      expect(await approvalChallengeAsync(nonce, payloadHash, accountId), `async ${nonce}`).toBe(
        challenge,
      );
    }
  });
});
