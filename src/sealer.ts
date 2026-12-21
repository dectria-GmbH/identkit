import {
  concatBytes,
  fromBase64Url,
  lazyKey,
  randomBytes,
  toBase64Url,
  utf8,
  webCryptoBytes,
  type WebCryptoKey,
} from "./bytes.js";
import { IdentkitError } from "./errors.js";

/**
 * Encrypts secrets that identkit must read back, such as TOTP secrets, which cannot be
 * hashed because verification needs the plaintext. `seal` and `open` use authenticated
 * encryption bound to `context`: a sealed value opens only with the same context, so a
 * value copied to another row or account does not open. Implement this interface to keep
 * the key in an external key service; `createAesGcmSealer` is the in-process implementation.
 */
export interface SecretSealer {
  /** Returns an opaque string that holds the ciphertext and what `open` needs. */
  seal(plaintext: Uint8Array, context: string): Promise<string>;
  /**
   * Returns the plaintext. Rejects with `SealedSecretError` if the value was changed, was
   * sealed for another context, or no configured key opens it.
   */
  open(sealed: string, context: string): Promise<Uint8Array>;
}

/** A sealed value did not open. The message never contains key, plaintext or ciphertext. */
export class SealedSecretError extends IdentkitError {
  constructor() {
    super("sealed_secret_unreadable", "sealed secret could not be opened");
  }
}

export const SEALER_KEY_BYTES = 32;
const IV_BYTES = 12;
const TAG_BYTES = 16;
/** Values sealed before 0.10.0: the configured key encrypts directly. Read only. */
const LEGACY_FORMAT = "v1";
/** Each context has its own AES key, derived from the configured key with HKDF-SHA-256. */
const FORMAT = "v2";
type Format = typeof LEGACY_FORMAT | typeof FORMAT;
const KEY_ID_PATTERN = /^[A-Za-z0-9_-]{1,32}$/;
const PART_PATTERN = /^[A-Za-z0-9_-]+$/;
const EMPTY_SALT = new Uint8Array(0);
const INFO_PREFIX = `identkit/sealed/${FORMAT}\u0000`;
/**
 * Node.js accepts at most 1024 bytes of HKDF info, workerd accepts more. The sealer applies the
 * Node.js limit on every runtime, so a value sealed in workerd also opens on Node.js.
 */
const MAX_INFO_BYTES = 1024;
const MAX_CONTEXT_BYTES = MAX_INFO_BYTES - utf8(INFO_PREFIX).byteLength;

/** The key id and the context are authenticated, so neither can be swapped. */
const additionalData = (format: Format, keyId: string, context: string) =>
  utf8(`identkit/sealed/${format}\u0000${keyId}\u0000${context}`);

const gcm = (
  format: Format,
  iv: Uint8Array<ArrayBuffer>,
  keyId: string,
  context: string,
): Parameters<typeof crypto.subtle.encrypt>[0] => ({
  name: "AES-GCM",
  iv,
  additionalData: additionalData(format, keyId, context),
  tagLength: TAG_BYTES * 8,
});

/** The configured key in its two imported forms. */
interface ImportedKey {
  /** AES-GCM key over the raw bytes, for v1 values. */
  legacy: WebCryptoKey;
  /** HKDF base key that per-context v2 keys derive from. */
  base: WebCryptoKey;
}

async function importKeys(raw: Uint8Array): Promise<ImportedKey> {
  const bytes = webCryptoBytes(raw);
  const legacy = await crypto.subtle.importKey("raw", bytes, "AES-GCM", false, ["decrypt"]);
  const base = await crypto.subtle.importKey("raw", bytes, "HKDF", false, ["deriveKey"]);
  return { legacy, base };
}

/**
 * The AES-256-GCM key for one context. The context is the HKDF info, so each purpose (OIDC
 * transaction, consent ticket, each TOTP factor) encrypts under its own key and its seals do
 * not count against another purpose's IV budget. The configured key is uniformly random, so
 * HKDF needs no salt (RFC 5869, section 3.1).
 */
function contextKey(base: WebCryptoKey, context: string): Promise<WebCryptoKey> {
  const info = utf8(`${INFO_PREFIX}${context}`);
  if (info.byteLength > MAX_INFO_BYTES) {
    throw new RangeError(`sealer context must have at most ${MAX_CONTEXT_BYTES} bytes in UTF-8`);
  }
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: EMPTY_SALT, info },
    base,
    { name: "AES-GCM", length: SEALER_KEY_BYTES * 8 },
    false,
    ["encrypt", "decrypt"],
  );
}

export interface AesGcmSealerOptions {
  /**
   * Keys by id. Each key has exactly 32 random bytes. Keep old keys here until every value
   * sealed with them was sealed again with the active key.
   */
  keys: Record<string, Uint8Array>;
  /** Id of the key that new values are sealed with. */
  activeKeyId: string;
}

/**
 * AES-256-GCM with a random 96-bit IV per value, under a key that HKDF-SHA-256 derives from the
 * configured key and the context. The sealed form is `v2.<keyId>.<iv>.<ciphertext>.<tag>`
 * (base64url parts). The key id and the context are authenticated as additional data, so
 * neither can be swapped. Values in the earlier form `v1.` (the configured key directly) still
 * open; sealing them again writes `v2.`.
 */
export function createAesGcmSealer(options: AesGcmSealerOptions): SecretSealer {
  const keyBytes = new Map<string, Uint8Array<ArrayBuffer>>();
  for (const [id, key] of Object.entries(options.keys)) {
    if (!KEY_ID_PATTERN.test(id))
      throw new RangeError("sealer key id must match [A-Za-z0-9_-]{1,32}");
    if (key.byteLength !== SEALER_KEY_BYTES) {
      throw new RangeError(`sealer key must have exactly ${SEALER_KEY_BYTES} bytes`);
    }
    keyBytes.set(id, new Uint8Array(key));
  }
  if (!keyBytes.has(options.activeKeyId)) {
    throw new RangeError("activeKeyId must name one of the keys");
  }
  const activeKeyId = options.activeKeyId;

  // Keys are imported on first use, not here: some runtimes allow no crypto work while a
  // module is loading. Imported keys are not extractable; the raw copies are wiped after import.
  const cryptoKeys = new Map<string, () => Promise<ImportedKey>>();
  for (const [id, bytes] of keyBytes) cryptoKeys.set(id, lazyKey(bytes, importKeys));
  const cryptoKey = (id: string) => cryptoKeys.get(id)?.();

  return {
    async seal(plaintext, context) {
      const key = cryptoKey(activeKeyId);
      if (!key) throw new RangeError("activeKeyId must name one of the keys");
      const derived = await contextKey((await key).base, context);
      const iv = randomBytes(IV_BYTES);
      const input = new Uint8Array(plaintext);
      let sealed: Uint8Array;
      try {
        // Web Crypto returns the ciphertext with the tag appended.
        sealed = new Uint8Array(
          await crypto.subtle.encrypt(gcm(FORMAT, iv, activeKeyId, context), derived, input),
        );
      } finally {
        input.fill(0);
      }
      const ciphertext = sealed.subarray(0, sealed.byteLength - TAG_BYTES);
      const tag = sealed.subarray(sealed.byteLength - TAG_BYTES);
      return [FORMAT, activeKeyId, toBase64Url(iv), toBase64Url(ciphertext), toBase64Url(tag)].join(
        ".",
      );
    },

    async open(sealed, context) {
      try {
        const parts = typeof sealed === "string" ? sealed.split(".") : [];
        const [format, keyId, ivText, ciphertextText, tagText] = parts;
        if (
          parts.length !== 5 ||
          (format !== FORMAT && format !== LEGACY_FORMAT) ||
          keyId === undefined ||
          ivText === undefined ||
          ciphertextText === undefined ||
          tagText === undefined ||
          ![ivText, ciphertextText, tagText].every((p) => PART_PATTERN.test(p))
        ) {
          throw new SealedSecretError();
        }
        const key = cryptoKey(keyId);
        const iv = fromBase64Url(ivText);
        const tag = fromBase64Url(tagText);
        const ciphertext = fromBase64Url(ciphertextText);
        if (
          !key ||
          !iv ||
          !tag ||
          !ciphertext ||
          iv.byteLength !== IV_BYTES ||
          tag.byteLength !== TAG_BYTES
        ) {
          throw new SealedSecretError();
        }
        const imported = await key;
        const aesKey =
          format === FORMAT ? await contextKey(imported.base, context) : imported.legacy;
        // Web Crypto checks the tag before it returns any plaintext.
        return new Uint8Array(
          await crypto.subtle.decrypt(
            gcm(format, iv, keyId, context),
            aesKey,
            concatBytes(ciphertext, tag),
          ),
        );
      } catch {
        // The library error says nothing secret, but a fixed error keeps it that way.
        throw new SealedSecretError();
      }
    },
  };
}
