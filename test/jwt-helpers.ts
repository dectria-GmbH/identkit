import {
  createPublicKey,
  generateKeyPairSync,
  verify as nodeVerify,
  type JsonWebKey,
} from "node:crypto";
import type { JwtAlgorithm, JwtSigningJwk, PublicJwk } from "../src/index.js";

/** A fresh key pair as PKCS#8 PEM and as private JWK. */
export function keyPair(alg: JwtAlgorithm) {
  const { privateKey, publicKey } =
    alg === "EdDSA"
      ? generateKeyPairSync("ed25519")
      : generateKeyPairSync("ec", { namedCurve: "P-256" });
  return {
    pem: privateKey.export({ format: "pem", type: "pkcs8" }).toString(),
    jwk: privateKey.export({ format: "jwk" }) as JwtSigningJwk,
    publicJwk: publicKey.export({ format: "jwk" }) as JwtSigningJwk,
  };
}

/** Verifies a JWS signature with node:crypto and a JWK from the JWKS, not with identkit. */
export function nodeVerifies(jwk: PublicJwk, data: Uint8Array, signature: Uint8Array): boolean {
  const key = createPublicKey({ key: jwk as unknown as JsonWebKey, format: "jwk" });
  if (jwk.alg === "EdDSA") return nodeVerify(null, data, key, signature);
  return nodeVerify("sha256", data, { key, dsaEncoding: "ieee-p1363" }, signature);
}
