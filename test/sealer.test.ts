import { randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import { createAesGcmSealer, SealedSecretError } from "../src/index.js";
import { SEAL_KEY_K1_HEX, SEALED } from "./compat-vectors.js";

const secret = new Uint8Array(randomBytes(20));
const context = "identkit/totp-secret\u0000factor-1\u0000account-1";
const hex = (text: string) => new Uint8Array(Buffer.from(text, "hex"));

function flipChar(text: string, index: number): string {
  const char = text[index] === "A" ? "B" : "A";
  return text.slice(0, index) + char + text.slice(index + 1);
}

describe("AES-256-GCM sealer", () => {
  it("seals and opens; the sealed form holds no plaintext", async () => {
    const sealer = createAesGcmSealer({ keys: { k1: randomBytes(32) }, activeKeyId: "k1" });
    const sealed = await sealer.seal(secret, context);
    expect(sealed.startsWith("v2.k1.")).toBe(true);
    expect(sealed).not.toContain(Buffer.from(secret).toString("base64url"));
    expect(sealed).not.toContain(Buffer.from(secret).toString("hex"));
    expect(Buffer.from(await sealer.open(sealed, context)).equals(Buffer.from(secret))).toBe(true);
    // A fresh IV per value: the same secret seals differently each time.
    expect(await sealer.seal(secret, context)).not.toBe(sealed);
  });

  it("rule: sealed secret unreadable with a wrong key", async () => {
    const right = createAesGcmSealer({ keys: { k1: randomBytes(32) }, activeKeyId: "k1" });
    const wrong = createAesGcmSealer({ keys: { k1: randomBytes(32) }, activeKeyId: "k1" });
    const sealed = await right.seal(secret, context);
    await expect(wrong.open(sealed, context)).rejects.toBeInstanceOf(SealedSecretError);
    const unknownId = createAesGcmSealer({ keys: { k2: randomBytes(32) }, activeKeyId: "k2" });
    await expect(unknownId.open(sealed, context)).rejects.toBeInstanceOf(SealedSecretError);
  });

  it("rule: sealed secret tamper detected - ciphertext, tag, IV, key id and context", async () => {
    const k1 = randomBytes(32);
    const sealer = createAesGcmSealer({ keys: { k1, k2: k1 }, activeKeyId: "k1" });
    const sealed = await sealer.seal(secret, context);
    const [format, keyId, iv, ciphertext, tag] = sealed.split(".") as [
      string,
      string,
      string,
      string,
      string,
    ];
    const variants = [
      [format, keyId, iv, flipChar(ciphertext, 3), tag],
      [format, keyId, iv, ciphertext, flipChar(tag, 3)],
      [format, keyId, flipChar(iv, 3), ciphertext, tag],
      // Same key bytes under another id: the id is authenticated, so this fails too.
      [format, "k2", iv, ciphertext, tag],
      // The same value presented in the older form, which opens with the configured key.
      ["v1", keyId, iv, ciphertext, tag],
      ["v3", keyId, iv, ciphertext, tag],
      [format, keyId, iv, ciphertext],
    ].map((parts) => parts.join("."));
    for (const variant of variants) {
      await expect(sealer.open(variant, context), variant).rejects.toBeInstanceOf(
        SealedSecretError,
      );
    }
    await expect(sealer.open(sealed, `${context}x`)).rejects.toBeInstanceOf(SealedSecretError);
    await expect(sealer.open("", context)).rejects.toBeInstanceOf(SealedSecretError);
  });

  it("the error says nothing about key, plaintext or ciphertext", async () => {
    const sealer = createAesGcmSealer({ keys: { k1: randomBytes(32) }, activeKeyId: "k1" });
    const sealed = await sealer.seal(secret, context);
    const error = await sealer.open(sealed, "other").catch((e: unknown) => e);
    expect(error).toBeInstanceOf(SealedSecretError);
    const text = `${String(error)} ${JSON.stringify(error)}`;
    expect(text).not.toContain(sealed.split(".")[3]);
    expect(text).not.toContain(Buffer.from(secret).toString("hex"));
  });

  it("rotation: an old key still opens, new values use the active key", async () => {
    const old = randomBytes(32);
    const before = createAesGcmSealer({ keys: { old }, activeKeyId: "old" });
    const sealed = await before.seal(secret, context);
    const after = createAesGcmSealer({ keys: { old, next: randomBytes(32) }, activeKeyId: "next" });
    expect(Buffer.from(await after.open(sealed, context)).equals(Buffer.from(secret))).toBe(true);
    const resealed = await after.seal(await after.open(sealed, context), context);
    expect(resealed.startsWith("v2.next.")).toBe(true);
  });

  it("rule: values in the older v1 form open, sealing them again writes v2", async () => {
    const sealer = createAesGcmSealer({ keys: { k1: hex(SEAL_KEY_K1_HEX) }, activeKeyId: "k1" });
    const [plaintext, legacyContext, legacy] = SEALED[1] ?? ["", "", ""];
    expect(legacy.startsWith("v1.k1.")).toBe(true);
    const opened = await sealer.open(legacy, legacyContext);
    expect(Buffer.from(opened).toString("hex")).toBe(plaintext);
    const resealed = await sealer.seal(opened, legacyContext);
    expect(resealed.startsWith("v2.k1.")).toBe(true);
    expect(Buffer.from(await sealer.open(resealed, legacyContext)).toString("hex")).toBe(plaintext);
    // A v1 value is still bound to its context, and tampering is still detected.
    await expect(sealer.open(legacy, `${legacyContext}x`)).rejects.toBeInstanceOf(
      SealedSecretError,
    );
    const parts = legacy.split(".");
    const changedTag = [...parts.slice(0, 4), flipChar(parts[4] ?? "", 3)].join(".");
    await expect(sealer.open(changedTag, legacyContext)).rejects.toBeInstanceOf(SealedSecretError);
    // The v1 ciphertext relabelled as v2 does not open under the derived key.
    const relabelled = ["v2", ...parts.slice(1)].join(".");
    await expect(sealer.open(relabelled, legacyContext)).rejects.toBeInstanceOf(SealedSecretError);
  });

  it("limits the context to 1005 bytes in UTF-8 on every runtime", async () => {
    const sealer = createAesGcmSealer({ keys: { k1: randomBytes(32) }, activeKeyId: "k1" });
    const longest = "x".repeat(1005);
    const sealed = await sealer.seal(secret, longest);
    expect(Buffer.from(await sealer.open(sealed, longest)).equals(Buffer.from(secret))).toBe(true);
    // Node.js itself rejects longer HKDF info with an OperationError; the sealer's own check
    // throws a RangeError first, and also in workerd, which has no such limit.
    await expect(sealer.seal(secret, "x".repeat(1006))).rejects.toThrow(
      new RangeError("sealer context must have at most 1005 bytes in UTF-8"),
    );
    // The limit counts bytes: 503 two-byte characters are 1006 bytes.
    await expect(sealer.seal(secret, "\u00e4".repeat(503))).rejects.toBeInstanceOf(RangeError);
    await expect(sealer.open(sealed, "x".repeat(1006))).rejects.toBeInstanceOf(SealedSecretError);
  });

  it("refuses keys of the wrong length, bad ids and an unknown active key", () => {
    expect(() => createAesGcmSealer({ keys: { k: randomBytes(31) }, activeKeyId: "k" })).toThrow(
      RangeError,
    );
    expect(() =>
      createAesGcmSealer({ keys: { "bad.id": randomBytes(32) }, activeKeyId: "bad.id" }),
    ).toThrow(RangeError);
    expect(() => createAesGcmSealer({ keys: { k: randomBytes(32) }, activeKeyId: "x" })).toThrow(
      RangeError,
    );
  });
});
