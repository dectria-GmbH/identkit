import { toBase64Url } from "../bytes.js";
import { deviceProofInput, type DevicePublicJwk } from "../devices.js";

/** A device key pair held in software, for tests of device session proofs. */
export interface SoftwareDeviceKey {
  alg: "ES256" | "EdDSA";
  /** Pass it to `devices.create` as `publicKey`. */
  publicJwk: DevicePublicJwk;
  /**
   * The `signature` of a proof for `devices.refresh`: base64url of the signature over the proof
   * input of `sessionId` and `challenge` (ECDSA r || s for ES256, raw Ed25519 for EdDSA).
   */
  prove(sessionId: string, challenge: string): Promise<string>;
}

/**
 * Makes a device key pair with Web Crypto: P-256 for `ES256` (the default, as the secure
 * hardware of most phones holds), Ed25519 for `EdDSA`. A phone keeps its private key in that
 * hardware; this one keeps it in memory, for tests only.
 */
export async function createSoftwareDeviceKey(
  alg: "ES256" | "EdDSA" = "ES256",
): Promise<SoftwareDeviceKey> {
  const algorithm = alg === "ES256" ? { name: "ECDSA", namedCurve: "P-256" } : { name: "Ed25519" };
  const pair = await crypto.subtle.generateKey(algorithm, true, ["sign", "verify"]);
  if (!("privateKey" in pair)) throw new Error("expected a key pair");
  const exported = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const publicJwk: DevicePublicJwk =
    alg === "ES256"
      ? { kty: "EC", crv: "P-256", x: String(exported.x), y: String(exported.y) }
      : { kty: "OKP", crv: "Ed25519", x: String(exported.x) };
  const signing = alg === "ES256" ? { name: "ECDSA", hash: "SHA-256" } : { name: "Ed25519" };
  return {
    alg,
    publicJwk,
    async prove(sessionId, challenge) {
      const signature = await crypto.subtle.sign(
        signing,
        pair.privateKey,
        deviceProofInput(sessionId, challenge),
      );
      return toBase64Url(new Uint8Array(signature));
    },
  };
}
