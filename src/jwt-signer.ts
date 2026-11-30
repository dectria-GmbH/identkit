import { fromBase64Url, isCanonicalBase64Url, utf8, type WebCryptoKey } from "./bytes.js";
import { InvalidArgumentError } from "./errors.js";

/**
 * Signature algorithms of the tokens identkit issues: Ed25519 (`EdDSA`, RFC 8037) and ECDSA
 * P-256 with SHA-256 (`ES256`, RFC 7518). No `none`, no shared-secret HMAC, no RSA.
 */
export type JwtAlgorithm = "EdDSA" | "ES256";

export const JWT_ALGORITHMS: readonly JwtAlgorithm[] = ["EdDSA", "ES256"];

/** A public key as the JWKS publishes it. Never holds a private member. */
export interface PublicJwk {
  kty: "OKP" | "EC";
  crv: "Ed25519" | "P-256";
  x: string;
  /** P-256 only. */
  y?: string;
  kid: string;
  alg: JwtAlgorithm;
  use: "sig";
}

/**
 * Members of a JWK that identkit reads (RFC 7517, RFC 7518 section 6.2, RFC 8037 section 2).
 * Other members, such as `key_ops` or `ext`, are ignored and never passed on.
 */
export interface JwtSigningJwk {
  kty?: string;
  crv?: string;
  x?: string;
  y?: string;
  /** The private key. Required for a signing key; refused in a published-only key. */
  d?: string;
}

/**
 * Signs with private keys it holds. `createWebCryptoJwtSigner` is the in-process
 * implementation; implement this interface to keep the keys in an external key service.
 */
export interface JwtSigner {
  /** The key that new tokens are signed with. */
  activeKey(): { kid: string; alg: JwtAlgorithm };
  /**
   * JWS signature over `data` with key `kid`: the raw 64-byte Ed25519 signature, or for ES256
   * the 64 bytes `r || s` (RFC 7518 section 3.4), not DER.
   */
  sign(kid: string, data: Uint8Array): Promise<Uint8Array>;
  /**
   * The public keys to publish, the active key included, as JWK with `kid`, `alg` and
   * `use: "sig"`. Return only public members: identkit publishes what this returns, filtered to
   * the public members again. identkit calls it on every `verify` and every `jwks()`, so keep
   * it cheap: cache the list, do not call a key service each time.
   */
  publicKeys(): Promise<PublicJwk[]>;
}

export interface WebCryptoJwtSignerOptions {
  /**
   * Signing keys by id (`[A-Za-z0-9_-]{1,64}`). Each key is a PKCS#8 PEM string
   * (`-----BEGIN PRIVATE KEY-----`) or a private JWK with its public part (`x`, and `y` for
   * P-256). `alg` must match the key: an Ed25519 key for `EdDSA`, a P-256 key for `ES256`.
   */
  keys: Record<string, { alg: JwtAlgorithm; privateKey: string | JwtSigningJwk }>;
  /** Id of the key that signs. Must be in `keys`. */
  activeKeyId: string;
  /**
   * Public keys without a private key: a retired key that stays published until the last token
   * it signed has expired. Ids must not repeat an id of `keys`. They verify, they never sign.
   */
  publishedOnly?: Record<string, { alg: JwtAlgorithm; publicKey: JwtSigningJwk }>;
}

const KEY_ID = /^[A-Za-z0-9_-]{1,64}$/;
const PEM = /^-----BEGIN PRIVATE KEY-----([A-Za-z0-9+/=\s]+)-----END PRIVATE KEY-----$/;
const SELF_TEST_DATA = utf8("identkit jwt signer self-test");
/** Bytes of an Ed25519 and of an ES256 signature in JWS form. */
export const JWT_SIGNATURE_BYTES = 64;

type ImportParams = Parameters<typeof crypto.subtle.importKey>[2];
type SignParams = Parameters<typeof crypto.subtle.sign>[0];

const IMPORT: Record<JwtAlgorithm, ImportParams> = {
  EdDSA: { name: "Ed25519" },
  ES256: { name: "ECDSA", namedCurve: "P-256" },
};
const SIGN: Record<JwtAlgorithm, SignParams> = {
  EdDSA: { name: "Ed25519" },
  ES256: { name: "ECDSA", hash: "SHA-256" },
};
const KEY_TYPE: Record<JwtAlgorithm, { kty: "OKP" | "EC"; crv: "Ed25519" | "P-256" }> = {
  EdDSA: { kty: "OKP", crv: "Ed25519" },
  ES256: { kty: "EC", crv: "P-256" },
};

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

const isAlgorithm = (value: unknown): value is JwtAlgorithm =>
  value === "EdDSA" || value === "ES256";

const isBase64Url = (value: unknown): value is string =>
  typeof value === "string" && value !== "" && fromBase64Url(value) !== null;

/** Bytes of an Ed25519 public key and of each P-256 coordinate (RFC 8037, RFC 7518 6.2.1). */
const COORDINATE_BYTES = 32;

/**
 * True for canonical base64url text of exactly `COORDINATE_BYTES` bytes, so one key has one
 * spelling in the JWKS and in the verification-key cache.
 */
const isCoordinate = (value: unknown): value is string =>
  typeof value === "string" &&
  isCanonicalBase64Url(value) &&
  fromBase64Url(value)?.byteLength === COORDINATE_BYTES;

/**
 * The public JWK of a key with only the public members, in a fixed order. Throws if `jwk` is not
 * a key of `alg`, or if `x` (and `y` for P-256) is not 32 bytes. Never copies `d` or any other
 * member.
 */
export function publicJwkOf(kid: string, alg: JwtAlgorithm, jwk: unknown): PublicJwk {
  const { kty, crv } = KEY_TYPE[alg];
  if (!isObject(jwk) || jwk["kty"] !== kty || jwk["crv"] !== crv || !isCoordinate(jwk["x"])) {
    throw new InvalidArgumentError(`jwt signer: key "${kid}" is not a ${crv} key for ${alg}`);
  }
  if (alg === "ES256") {
    if (!isCoordinate(jwk["y"])) {
      throw new InvalidArgumentError(`jwt signer: key "${kid}" is not a ${crv} key for ${alg}`);
    }
    return { kty, crv, x: jwk["x"], y: jwk["y"], kid, alg, use: "sig" };
  }
  return { kty, crv, x: jwk["x"], kid, alg, use: "sig" };
}

/** The key material of a public JWK, for `importKey`. */
function keyMaterial(jwk: PublicJwk): Record<string, string> {
  return jwk.y === undefined
    ? { kty: jwk.kty, crv: jwk.crv, x: jwk.x }
    : { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y };
}

/** Imports a public JWK of `alg` as a verification key. */
export function importPublicJwk(jwk: PublicJwk): Promise<WebCryptoKey> {
  return crypto.subtle.importKey("jwk", keyMaterial(jwk), IMPORT[jwk.alg], false, ["verify"]);
}

/** Checks a JWS signature of `alg`. False for a wrong length or any library error. */
export async function verifyJwsSignature(
  alg: JwtAlgorithm,
  key: WebCryptoKey,
  signature: Uint8Array<ArrayBuffer>,
  data: Uint8Array<ArrayBuffer>,
): Promise<boolean> {
  if (signature.byteLength !== JWT_SIGNATURE_BYTES) return false;
  try {
    return await crypto.subtle.verify(SIGN[alg], key, signature, data);
  } catch {
    return false;
  }
}

/** The DER bytes of a PKCS#8 PEM string, or null if it is not one. */
function pemBytes(pem: string): Uint8Array<ArrayBuffer> | null {
  const match = PEM.exec(pem.trim());
  if (!match) return null;
  const body = (match[1] ?? "").replace(/\s+/g, "");
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(body) || body.length % 4 !== 0) return null;
  return fromBase64Url(body.replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_"));
}

interface SigningKey {
  alg: JwtAlgorithm;
  privateKey: WebCryptoKey;
  publicJwk: PublicJwk;
}

/**
 * Imports one signing key, non-extractable. A PEM key is imported once as extractable only to
 * read its public part, then again from the same bytes as non-extractable. The bytes are wiped.
 */
async function importSigningKey(
  kid: string,
  alg: JwtAlgorithm,
  source: string | JwtSigningJwk,
): Promise<SigningKey> {
  const wrongKey = () =>
    new InvalidArgumentError(`jwt signer: key "${kid}" is not a valid private key for ${alg}`);
  if (typeof source === "string") {
    const der = pemBytes(source);
    if (!der) {
      throw new InvalidArgumentError(
        `jwt signer: key "${kid}" must be a PKCS#8 PEM ("BEGIN PRIVATE KEY") or a JWK`,
      );
    }
    try {
      let exported: unknown;
      try {
        const extractable = await crypto.subtle.importKey("pkcs8", der, IMPORT[alg], true, [
          "sign",
        ]);
        exported = await crypto.subtle.exportKey("jwk", extractable);
      } catch {
        throw wrongKey();
      }
      const publicJwk = publicJwkOf(kid, alg, exported);
      const privateKey = await crypto.subtle.importKey("pkcs8", der, IMPORT[alg], false, ["sign"]);
      return { alg, privateKey, publicJwk };
    } finally {
      der.fill(0);
    }
  }
  const publicJwk = publicJwkOf(kid, alg, source);
  const d = isObject(source) ? source["d"] : undefined;
  if (!isBase64Url(d)) throw wrongKey();
  try {
    const privateKey = await crypto.subtle.importKey(
      "jwk",
      { ...keyMaterial(publicJwk), d },
      IMPORT[alg],
      false,
      ["sign"],
    );
    return { alg, privateKey, publicJwk };
  } catch {
    // Node refuses a JWK whose public part does not match `d` here; other runtimes may not,
    // so the self-test below checks it again.
    throw wrongKey();
  }
}

/**
 * Signs a fixed string with the private key and verifies it with the public JWK that would be
 * published, so a JWK whose public part belongs to another key fails at the first use instead
 * of publishing a key that verifies nothing.
 */
async function selfTest(kid: string, key: SigningKey): Promise<void> {
  let ok = false;
  try {
    const signature = new Uint8Array(
      await crypto.subtle.sign(SIGN[key.alg], key.privateKey, SELF_TEST_DATA),
    );
    const verifier = await importPublicJwk(key.publicJwk);
    ok = await verifyJwsSignature(key.alg, verifier, signature, SELF_TEST_DATA);
  } catch {
    ok = false;
  }
  if (!ok) {
    throw new InvalidArgumentError(
      `jwt signer: the public part of key "${kid}" does not match its private key`,
    );
  }
}

/**
 * A `JwtSigner` over Web Crypto, with the keys in process memory. It checks the shape of the
 * options at once and throws `InvalidArgumentError`. It imports the keys at the first `sign` or
 * `publicKeys` call, not here, because some runtimes allow no crypto work while a module loads;
 * a key that does not import, does not match its `alg`, or whose public part does not match its
 * private part makes that call throw `InvalidArgumentError`.
 */
export function createWebCryptoJwtSigner(options: WebCryptoJwtSignerOptions): JwtSigner {
  if (!isObject(options) || !isObject(options.keys)) {
    throw new InvalidArgumentError("jwt signer: options need keys and activeKeyId");
  }
  const sources = new Map<string, { alg: JwtAlgorithm; privateKey: string | JwtSigningJwk }>();
  for (const [kid, entry] of Object.entries(options.keys)) {
    if (!KEY_ID.test(kid)) {
      throw new InvalidArgumentError("jwt signer: key ids must match [A-Za-z0-9_-]{1,64}");
    }
    if (!isObject(entry) || !isAlgorithm(entry["alg"])) {
      throw new InvalidArgumentError(`jwt signer: key "${kid}" needs alg "EdDSA" or "ES256"`);
    }
    const privateKey = entry["privateKey"];
    if (typeof privateKey === "string") {
      sources.set(kid, { alg: entry["alg"], privateKey });
    } else if (isObject(privateKey)) {
      // A copy of the members identkit reads, so a later change to the input has no effect.
      const copy: JwtSigningJwk = {};
      for (const member of ["kty", "crv", "x", "y", "d"] as const) {
        const value = privateKey[member];
        if (typeof value === "string") copy[member] = value;
      }
      sources.set(kid, { alg: entry["alg"], privateKey: copy });
    } else {
      throw new InvalidArgumentError(`jwt signer: key "${kid}" needs a PEM string or a JWK`);
    }
  }
  const activeKeyId = options.activeKeyId;
  if (typeof activeKeyId !== "string" || !sources.has(activeKeyId)) {
    throw new InvalidArgumentError("jwt signer: activeKeyId must name one of the keys");
  }
  const activeAlg = sources.get(activeKeyId)?.alg ?? "EdDSA";

  const publishedOnly: PublicJwk[] = [];
  if (options.publishedOnly !== undefined) {
    if (!isObject(options.publishedOnly)) {
      throw new InvalidArgumentError("jwt signer: publishedOnly must be an object");
    }
    for (const [kid, entry] of Object.entries(options.publishedOnly)) {
      if (!KEY_ID.test(kid)) {
        throw new InvalidArgumentError("jwt signer: key ids must match [A-Za-z0-9_-]{1,64}");
      }
      if (sources.has(kid)) {
        throw new InvalidArgumentError(`jwt signer: key id "${kid}" is in keys and publishedOnly`);
      }
      if (!isObject(entry) || !isAlgorithm(entry["alg"])) {
        throw new InvalidArgumentError(`jwt signer: key "${kid}" needs alg "EdDSA" or "ES256"`);
      }
      const publicKey = entry["publicKey"];
      if (isObject(publicKey) && publicKey["d"] !== undefined) {
        throw new InvalidArgumentError(
          `jwt signer: publishedOnly key "${kid}" holds a private key; pass the public part`,
        );
      }
      publishedOnly.push(publicJwkOf(kid, entry["alg"], publicKey));
    }
  }

  let pending: Promise<{ imported: Map<string, SigningKey>; published: PublicJwk[] }> | undefined;
  const ready = () => {
    pending ??= (async () => {
      const imported = new Map<string, SigningKey>();
      for (const [kid, source] of sources) {
        const key = await importSigningKey(kid, source.alg, source.privateKey);
        await selfTest(kid, key);
        imported.set(kid, key);
      }
      for (const jwk of publishedOnly) {
        try {
          await importPublicJwk(jwk);
        } catch {
          throw new InvalidArgumentError(
            `jwt signer: publishedOnly key "${jwk.kid}" is not a valid public key`,
          );
        }
      }
      // The private material is imported; drop the copies (a string cannot be wiped).
      sources.clear();
      // The published list, built once: the active key first.
      const active = imported.get(activeKeyId);
      const published = [
        ...(active ? [active.publicJwk] : []),
        ...[...imported].filter(([kid]) => kid !== activeKeyId).map(([, key]) => key.publicJwk),
        ...publishedOnly,
      ];
      return { imported, published };
    })().catch((error: unknown) => {
      pending = undefined;
      throw error;
    });
    return pending;
  };

  return {
    activeKey: () => ({ kid: activeKeyId, alg: activeAlg }),

    async sign(kid, data) {
      const key = (await ready()).imported.get(kid);
      if (!key) throw new InvalidArgumentError(`jwt signer: no private key "${kid}"`);
      return new Uint8Array(
        await crypto.subtle.sign(SIGN[key.alg], key.privateKey, new Uint8Array(data)),
      );
    },

    // identkit calls this on every verify and jwks(); the list is built once in ready().
    async publicKeys() {
      const { published } = await ready();
      // Fresh objects, so a caller cannot change what the next call returns.
      return published.map((jwk) => ({ ...jwk }));
    },
  };
}
