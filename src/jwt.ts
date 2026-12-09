import { z } from "zod";
import type { AuditEvent } from "./audit.js";
import { isCanonicalBase64Url, toBase64Url, utf8, type WebCryptoKey } from "./bytes.js";
import type { Context } from "./context.js";
import { randomId } from "./crypto.js";
import { InvalidArgumentError, NotConfiguredError } from "./errors.js";
import {
  JWT_SIGNATURE_BYTES,
  importPublicJwk,
  publicJwkOf,
  verifyJwsSignature,
  type JwtAlgorithm,
  type JwtSigner,
  type PublicJwk,
} from "./jwt-signer.js";
import { decodeJwt } from "./oidc-jwt.js";
import { isRecord } from "./records.js";
import type { AgentInternals } from "./agents.js";
import type { DeviceInternals } from "./devices.js";
import type { SessionInternals } from "./sessions.js";

/** Visible ASCII, no space: issuer and audience names. */
const VISIBLE = /^[\x21-\x7e]{1,256}$/;
/** Header `typ` (RFC 7515 section 4.1.9), for example `JWT` or `at+jwt`. */
const TYP = /^[\x21-\x7e]{1,64}$/;
const KEY_ID = /^[A-Za-z0-9_-]{1,64}$/;
/** Claim names that identkit sets. A custom claim with one of these names throws. */
export const RESERVED_JWT_CLAIMS: readonly string[] = [
  "iss",
  "sub",
  "aud",
  "exp",
  "nbf",
  "iat",
  "jti",
  "sid",
  "act",
  "cnf",
  "agent_token_binding",
];
/** Nesting depth of custom claims. A deeper value, or a cycle, throws. */
const MAX_CLAIM_DEPTH = 32;
/** Length of a subject id (`accountId`, `sessionId`, `agentId`) passed to `sign`. */
const MAX_SUBJECT_ID_LENGTH = 256;
/**
 * Imported verification keys that `verify` keeps per identkit instance. A signer rotates a few
 * keys a year; the bound only stops a signer that returns a new key on every call.
 */
const MAX_CACHED_KEYS = 64;

/** The kinds of credential a token can be minted from. `subject` is the bare subject of `sign`. */
export type JwtSourceKind = "session" | "device" | "agent" | "subject";

const audienceRuleSchema = z
  .object({
    /** Lifetime of a token when the call gives none, in seconds. Default 300. */
    ttlSeconds: z.number().int().min(30).max(86_400).default(300),
    /** Largest lifetime a call may ask for, in seconds. Default 3600. */
    maxTtlSeconds: z.number().int().min(30).max(86_400).default(3600),
    /**
     * Credentials that may mint a token for this audience. Default `["session", "device"]`.
     * `"subject"` allows `jwt.sign` with a bare subject; it is never in the default.
     */
    sources: z
      .array(z.enum(["session", "device", "agent", "subject"]))
      .min(1)
      .refine((values) => new Set(values).size === values.length, {
        message: "sources must not repeat a kind",
      })
      .default(["session", "device"]),
    /** Header `typ`. Default `JWT`; for example `at+jwt` for RFC 9068 access tokens. */
    typ: z.string().regex(TYP, "typ must be 1 to 64 visible ASCII characters").default("JWT"),
  })
  .strict()
  .refine((rule) => rule.ttlSeconds <= rule.maxTtlSeconds, {
    message: "ttlSeconds must not exceed maxTtlSeconds",
  });

/**
 * Checks the audience names on the raw input: a record schema drops a `__proto__` key and hides
 * the message of a key check.
 */
const audienceNamesSchema = z
  .custom<Record<string, z.input<typeof audienceRuleSchema>>>(() => true)
  .superRefine((value, context) => {
    if (!isRecord(value)) return;
    for (const name of Object.keys(value)) {
      if (!VISIBLE.test(name)) {
        context.addIssue({
          code: "custom",
          path: [name],
          message: "audience must be 1 to 256 visible ASCII characters",
        });
      } else if (name === "__proto__") {
        context.addIssue({
          code: "custom",
          path: [name],
          message: "audience must not be __proto__",
        });
      }
    }
  });

/**
 * Options of `createIdentkit({ jwt })`. `issuer`, `signer` and `audiences` are required; every
 * other value has a default. See the README section "JWT issuance".
 */
export const jwtOptionsSchema = z
  .object({
    /** The `iss` claim: 1 to 256 visible ASCII characters, for example `https://example.com`. */
    issuer: z.string().regex(VISIBLE, "issuer must be 1 to 256 visible ASCII characters"),
    /**
     * Holds the signing keys. See `createWebCryptoJwtSigner`. `issue` and `sign` throw if
     * `publicKeys()` does not list the active `kid` once, with its `alg`, as a public key that
     * imports. They do not check that the listed key belongs to the private key: a signer that
     * lists a wrong public key for the active `kid` still issues tokens that no `verify` accepts.
     */
    signer: z.custom<JwtSigner>(
      (value: unknown) =>
        isRecord(value) &&
        typeof value["activeKey"] === "function" &&
        typeof value["sign"] === "function" &&
        typeof value["publicKeys"] === "function",
      { message: "signer must have activeKey, sign and publicKeys" },
    ),
    /**
     * The audiences identkit signs for, by `aud` value (1 to 256 visible ASCII characters), 1 to
     * 16 of them. A call for another audience throws `InvalidArgumentError`.
     */
    audiences: audienceNamesSchema
      .pipe(z.record(z.string(), audienceRuleSchema))
      .refine((rules) => Object.keys(rules).length >= 1 && Object.keys(rules).length <= 16, {
        message: "audiences must have 1 to 16 entries",
      }),
    /** Leeway for `exp`, `iat` and `nbf` in `verify`, in seconds. Default 60. */
    clockSkewSeconds: z.number().int().min(0).max(300).default(60),
    /** `max-age` of the JWKS response that `jwks()` suggests, in seconds. Default 300. */
    jwksMaxAgeSeconds: z.number().int().min(0).max(86_400).default(300),
    /** Largest custom claims object, in UTF-8 bytes of its JSON. Default 4096. */
    maxClaimsBytes: z.number().int().min(256).max(16_384).default(4096),
    /**
     * `strict` (default): `jwt.issued` is recorded before the token is returned; if the sink
     * refuses it, the call throws and no token leaves. `best_effort`: a refused event goes to
     * `onAuditError` and the token is returned. There is no setting without the event.
     */
    auditIssued: z.enum(["strict", "best_effort"]).default("strict"),
    /**
     * With `auditIssued: "best_effort"`: receives the error when the sink refuses `jwt.issued`,
     * with the event. Without this option the error is dropped. identkit awaits the call and
     * drops what it throws; keep it quick.
     */
    onAuditError: z
      .custom<JwtAuditErrorHandler>((value) => typeof value === "function", {
        message: "onAuditError must be a function",
      })
      .optional(),
    /**
     * Receives an error for each key that `jwks()` leaves out: a key of `signer.publicKeys()`
     * without a valid `kid` or `alg`, with a `kid` listed more than once, not a public key of its
     * `alg`, or one that does not import (for example a P-256 point off the curve). Without this
     * option the error is dropped. identkit does not await the call and drops what it throws.
     */
    onKeyError: z
      .custom<JwtKeyErrorHandler>((value) => typeof value === "function", {
        message: "onKeyError must be a function",
      })
      .optional(),
  })
  .strict();

/** See the option `onAuditError`. */
export type JwtAuditErrorHandler = (error: unknown, event: AuditEvent) => void | Promise<void>;

/** See the option `onKeyError`. */
export type JwtKeyErrorHandler = (error: Error) => void | Promise<void>;

export type JwtOptions = z.input<typeof jwtOptionsSchema>;
export type JwtAudienceRule = z.input<typeof audienceRuleSchema>;
type JwtSettings = z.output<typeof jwtOptionsSchema>;
type AudienceRule = z.output<typeof audienceRuleSchema>;

/** A JSON value: what a custom claim may hold. */
export type JwtJsonValue =
  | string
  | number
  | boolean
  | null
  | JwtJsonValue[]
  | { [member: string]: JwtJsonValue };

/** Custom claims: a JSON object without the names in `RESERVED_JWT_CLAIMS`. */
export type JwtClaims = { [name: string]: JwtJsonValue };

/** The credential a token was minted from, as `issue` passes it to a `claims` function. */
export interface JwtSourceView {
  kind: "session" | "device" | "agent";
  accountId: string;
  /** The session id; for a device source, the device session id. */
  sessionId: string | null;
  /** For a device source: the consumer's device id and the platform; else null. */
  device: { id: string; platform: string | null } | null;
  /**
   * For an agent source: the agent id, its scopes that `allowedScopes` still lists, and its
   * `ref`; else null.
   */
  agent: { id: string; scopes: string[]; ref: string | null } | null;
  /** When the source ends; the token never outlives it. */
  expiresAt: Date;
}

/**
 * `no_source`: the credential is unknown, revoked or expired, or ends within the second (and for
 * `sign`: the account does not exist). A session of a disabled account counts as revoked.
 * `source_not_allowed`: the audience does not list the credential's kind in `sources`.
 * `account_disabled`: `sign` for an account that is not active.
 */
export type IssueJwtRefusal = "no_source" | "source_not_allowed" | "account_disabled";

export type IssueJwtResult =
  | {
      status: "issued";
      /** The compact JWS. Hand it to the client; identkit keeps no copy. */
      token: string;
      /** The `exp` claim as a date. */
      expiresAt: Date;
      /** The `jti` claim. The `jwt.issued` event names it. */
      jwtId: string;
      /** The `kid` of the signing key. */
      keyId: string;
    }
  | { status: "refused"; reason: IssueJwtRefusal };

export type VerifyJwtRefusal =
  | "malformed"
  | "unknown_key"
  | "bad_signature"
  | "wrong_issuer"
  | "wrong_audience"
  | "expired"
  | "not_yet_valid"
  | "source_ended";

export type VerifyJwtResult =
  | { status: "valid"; claims: Record<string, unknown>; keyId: string }
  | { status: "refused"; reason: VerifyJwtRefusal };

export interface IssueJwtInput {
  /** One of the configured audiences. */
  audience: string;
  /** The credential the token is minted from. */
  source:
    | { kind: "session"; token: string }
    | { kind: "device"; token: string }
    | { kind: "agent"; token: string };
  /** Lifetime in seconds, 1 to the audience's `maxTtlSeconds`. Default: its `ttlSeconds`. */
  ttlSeconds?: number;
  /**
   * Custom claims, or a function that builds them from the validated source. The function runs
   * after the source check, so a claim can name only the source's own session or device.
   */
  claims?: JwtClaims | ((source: JwtSourceView) => JwtClaims | Promise<JwtClaims>);
}

export interface SignJwtInput {
  /** One of the configured audiences. Its `sources` must list `"subject"`. */
  audience: string;
  /**
   * Who the token is for: `sub` is `accountId`, `sid` is `sessionId` and `act.sub` is `agentId`
   * if given. identkit checks only that the account exists and is active; it does not check the
   * session or agent ids, which may be ids of your own system.
   */
  subject: { accountId: string; sessionId?: string; agentId?: string };
  /** The token never lives past this time. Must be in the future. */
  expiresNotAfter?: Date;
  /** Lifetime in seconds, 1 to the audience's `maxTtlSeconds`. Default: its `ttlSeconds`. */
  ttlSeconds?: number;
  claims?: JwtClaims;
}

/**
 * Mints short-lived JWTs for third-party verifiers (a sync service, an edge cache) from a
 * credential identkit checked, and publishes the public keys as a JWKS. Not an OAuth or OpenID
 * provider feature: OAuth access tokens stay opaque.
 */
export interface Jwt {
  /**
   * Checks the source credential (live, account active, kind allowed for the audience) and
   * signs. `sub` is the account id, `sid` the session id. The token never outlives its source.
   * Reading an interactive session does not count as activity: it does not extend the idle
   * timeout.
   * A `device` source is a device session token and counts as a use of it, as at
   * `devices.validate`; it needs the `devices` option. An `agent` source is an agent token, counts
   * as a use as at `agents.validate`, and mints `sub` (the principal) and `act.sub` (the agent
   * id), without `sid`; it needs the `agents` option. Without the option of the source's kind,
   * `issue` throws `NotConfiguredError` after the `sources` check of the audience.
   */
  issue(input: IssueJwtInput): Promise<IssueJwtResult>;
  /**
   * Administrative: signs for a bare subject, like `apiTokens.create` trusts its caller. Use it
   * only after your own authentication of `accountId` (and of `sessionId` and `agentId` if
   * given). Throws `NotConfiguredError` if the audience does not list `"subject"` in `sources`.
   */
  sign(input: SignJwtInput): Promise<IssueJwtResult>;
  /**
   * Checks a token of this issuer: the key by `kid` from the signer's public keys, the algorithm
   * from that key (the header's `alg` must equal it), the signature, `iss`, `aud` (equal, or an
   * array that contains it), `exp`, `iat` and `nbf` with `clockSkewSeconds`. With
   * `checkSource: true` it also reads the session named by `sid` (or, without `sid`, the account
   * named by `sub`) and refuses `source_ended` if it is no longer live. `checkSource` reads `sid`
   * as an identkit session or device session id (a device session only with the `devices`
   * option); a token from `sign` with a `sessionId` of your own system
   * always refuses with it. A token with `act` also needs the agent named by `act.sub` to be
   * live, to act for `sub`, and a claim `agent_token_binding` of the agent's current token, so
   * a rotation ends the tokens of the old token (it needs the `agents` option, else
   * `NotConfiguredError`). A token from `sign` with an `agentId` has no binding and always
   * refuses under `checkSource`, also if the id names a live identkit agent.
   */
  verify(
    token: string,
    options: { audience: string; checkSource?: boolean },
  ): Promise<VerifyJwtResult>;
  /**
   * The JWKS document (RFC 7517 section 5) with only public members, and suggested response
   * headers: `content-type: application/jwk-set+json` and `cache-control` with
   * `max-age=<jwksMaxAgeSeconds>`.
   */
  jwks(): Promise<{ body: { keys: PublicJwk[] }; headers: Record<string, string> }>;
}

const notConfigured = () => Promise.reject(new NotConfiguredError("jwt"));

/** The service behind `identkit.jwt` when the `jwt` option is missing. */
export function unconfiguredJwt(): Jwt {
  return { issue: notConfigured, sign: notConfigured, verify: notConfigured, jwks: notConfigured };
}

function parseOptions(options: unknown): JwtSettings {
  const parsed = jwtOptionsSchema.safeParse(options);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    throw new InvalidArgumentError(
      `jwt: ${issue ? `${issue.path.map(String).join(".")} ${issue.message}`.trim() : "invalid options"}`,
    );
  }
  return parsed.data;
}

/**
 * A copy of `value` with only JSON values: no `undefined`, function, symbol, `BigInt`,
 * non-finite number, class instance or symbol key, and no nesting deeper than
 * `MAX_CLAIM_DEPTH` (which also stops a cycle). Throws `InvalidArgumentError`; never lets
 * `JSON.stringify` drop or convert a value silently.
 */
function jsonCopy(value: unknown, depth: number): JwtJsonValue {
  if (depth > MAX_CLAIM_DEPTH) {
    throw new InvalidArgumentError(`claims must not nest deeper than ${MAX_CLAIM_DEPTH} levels`);
  }
  if (value === null || typeof value === "string" || typeof value === "boolean") return value;
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new InvalidArgumentError("claims must hold finite numbers");
    return value;
  }
  if (Array.isArray(value)) {
    const copy: JwtJsonValue[] = [];
    // A hole in a sparse array reads as undefined and throws below.
    for (let i = 0; i < value.length; i += 1) copy.push(jsonCopy(value[i], depth + 1));
    return copy;
  }
  if (isRecord(value)) {
    const prototype: unknown = Object.getPrototypeOf(value);
    if (prototype !== Object.prototype && prototype !== null) {
      throw new InvalidArgumentError("claims must hold plain objects only");
    }
    if (Object.getOwnPropertySymbols(value).length > 0) {
      throw new InvalidArgumentError("claims must not have symbol keys");
    }
    const copy: { [member: string]: JwtJsonValue } = {};
    for (const key of Object.keys(value)) {
      // A verifier that merges claims into an object would change its prototype.
      if (key === "__proto__") throw new InvalidArgumentError("claims must not use __proto__");
      Object.defineProperty(copy, key, {
        value: jsonCopy(value[key], depth + 1),
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    return copy;
  }
  throw new InvalidArgumentError(`claims must hold JSON values only, not ${typeof value}`);
}

function requireSubjectId(value: unknown, what: string): string {
  if (typeof value !== "string" || value === "" || value.length > MAX_SUBJECT_ID_LENGTH) {
    throw new InvalidArgumentError(
      `${what} must be a string of 1 to ${MAX_SUBJECT_ID_LENGTH} characters`,
    );
  }
  return value;
}

/**
 * The epoch milliseconds of a Date, read once with Date's own `getTime`, so a subclass cannot
 * answer differently later. NaN for a value that is not a real Date, also one that only has
 * `Date.prototype` as its prototype or is a Proxy of a Date, a revoked one included.
 */
function dateMillis(value: unknown): number {
  try {
    // `instanceof` runs a Proxy's getPrototypeOf, which can throw.
    if (!(value instanceof Date)) return Number.NaN;
    return Date.prototype.getTime.call(value);
  } catch {
    return Number.NaN;
  }
}

const jsonPart = (value: unknown) => toBase64Url(utf8(JSON.stringify(value)));

/** Checks the `jwt` option. Throws before any call is made. */
export function createJwt(
  ctx: Context,
  sessions: SessionInternals,
  options: JwtOptions,
  devices: DeviceInternals | null = null,
  agents: AgentInternals | null = null,
): Jwt {
  const settings = parseOptions(options);
  const { clock } = ctx;
  const signer = settings.signer;
  // A Map, so an audience named like an Object.prototype member resolves to nothing.
  const audiences = new Map<string, AudienceRule>(Object.entries(settings.audiences));
  // Our own tokens: header, reserved claims and custom claims, base64url, and the signature.
  const maxTokenLength = Math.ceil(((settings.maxClaimsBytes + 4096) * 4) / 3) + 1024;

  /** The rule of a configured audience, with its name. Throws for anything else. */
  function ruleFor(audience: unknown): AudienceRule & { name: string } {
    const rule = typeof audience === "string" ? audiences.get(audience) : undefined;
    if (typeof audience !== "string" || !rule) {
      throw new InvalidArgumentError("audience must be one of the configured audiences");
    }
    return { ...rule, name: audience };
  }

  function ttlFor(rule: AudienceRule, ttl: unknown): number {
    if (ttl === undefined) return rule.ttlSeconds;
    if (typeof ttl !== "number" || !Number.isInteger(ttl) || ttl < 1 || ttl > rule.maxTtlSeconds) {
      throw new InvalidArgumentError(
        `ttlSeconds must be an integer from 1 to ${rule.maxTtlSeconds}`,
      );
    }
    return ttl;
  }

  /**
   * Validates custom claims and returns a JSON copy. Every check runs on the copy, which is read
   * once: a getter or a Proxy cannot show the checks other members than the token gets.
   */
  function checkClaims(claims: unknown): JwtClaims {
    if (claims === undefined) return {};
    if (!isRecord(claims)) throw new InvalidArgumentError("claims must be a JSON object");
    const copy = jsonCopy(claims, 0);
    if (!isRecord(copy)) throw new InvalidArgumentError("claims must be a JSON object");
    for (const name of RESERVED_JWT_CLAIMS) {
      if (Object.hasOwn(copy, name)) {
        throw new InvalidArgumentError(`claims must not set the reserved claim "${name}"`);
      }
    }
    const bytes = utf8(JSON.stringify(copy)).byteLength;
    if (bytes > settings.maxClaimsBytes) {
      throw new InvalidArgumentError(
        `claims must have at most ${settings.maxClaimsBytes} bytes of JSON, not ${bytes}`,
      );
    }
    return copy;
  }

  /**
   * Records `jwt.issued`. Strict by default: a refused event throws, and the caller returns no
   * token. With `best_effort`, the error goes to `onAuditError`.
   */
  async function emitIssued(event: Omit<AuditEvent, "at">): Promise<void> {
    if (settings.auditIssued === "strict") {
      await ctx.emit(event);
      return;
    }
    const full: AuditEvent = { ...event, at: clock.now() };
    try {
      await ctx.emit(full);
    } catch (error) {
      try {
        await settings.onAuditError?.(error, full);
      } catch {
        // Dropped: the handler is a report channel, not a gate.
      }
    }
  }

  async function mint(input: {
    audience: string;
    rule: AudienceRule;
    accountId: string;
    sessionId: string | null;
    agentId: string | null;
    /** For an agent source: `AgentInternals.tokenBinding` of the agent's current token. */
    agentBinding: string | null;
    method: JwtSourceKind;
    ttlSeconds: number;
    /** The source's end or `expiresNotAfter`, in epoch milliseconds. */
    notAfterMs: number;
    claims: JwtClaims;
  }): Promise<IssueJwtResult> {
    const now = clock.now().getTime();
    const iat = Math.floor(now / 1000);
    // exp = min(now + ttl, source end): the token never outlives its source.
    const exp = Math.floor(Math.min(now + input.ttlSeconds * 1000, input.notAfterMs) / 1000);
    if (exp <= iat) return { status: "refused", reason: "no_source" };
    const active = signer.activeKey();
    const kid = active?.kid;
    const alg: unknown = active?.alg;
    if (typeof kid !== "string" || !KEY_ID.test(kid) || (alg !== "EdDSA" && alg !== "ES256")) {
      throw new InvalidArgumentError("jwt: signer.activeKey() returned an invalid kid or alg");
    }
    // The active key must be published. This checks the listing only, not that the listed key
    // belongs to the private key that signs.
    const published = await verificationKey(kid);
    if (published?.alg !== alg) {
      throw new Error(`jwt: signer.publicKeys() does not publish the active key "${kid}" (${alg})`);
    }
    const jwtId = randomId();
    const header = { alg, typ: input.rule.typ, kid };
    // Custom claims first; identkit's claims after them. Reserved names are refused before.
    const payload: Record<string, unknown> = {
      ...input.claims,
      iss: settings.issuer,
      sub: input.accountId,
      aud: input.audience,
      iat,
      exp,
      jti: jwtId,
      ...(input.sessionId === null ? {} : { sid: input.sessionId }),
      ...(input.agentId === null ? {} : { act: { sub: input.agentId } }),
      ...(input.agentBinding === null ? {} : { agent_token_binding: input.agentBinding }),
    };
    const signingInput = `${jsonPart(header)}.${jsonPart(payload)}`;
    const signature = await signer.sign(kid, utf8(signingInput));
    if (!(signature instanceof Uint8Array) || signature.byteLength !== JWT_SIGNATURE_BYTES) {
      throw new Error("jwt: the signer returned a signature of the wrong length");
    }
    await emitIssued({
      type: "jwt.issued",
      accountId: input.accountId,
      ...(input.sessionId === null ? {} : { sessionId: input.sessionId }),
      ...(input.agentId === null ? {} : { agentId: input.agentId }),
      audience: input.audience,
      keyId: kid,
      jwtId,
      method: input.method,
    });
    return {
      status: "issued",
      token: `${signingInput}.${toBase64Url(signature)}`,
      expiresAt: new Date(exp * 1000),
      jwtId,
      keyId: kid,
    };
  }

  /**
   * Imported verification keys by their public JWK, so a signer that changes its keys is
   * followed. Least recently used first; at most `MAX_CACHED_KEYS` entries.
   */
  const imported = new Map<string, Promise<WebCryptoKey>>();

  function importCached(jwk: PublicJwk): Promise<WebCryptoKey> {
    const cacheKey = JSON.stringify(jwk);
    let key = imported.get(cacheKey);
    if (key) {
      imported.delete(cacheKey);
    } else {
      key = importPublicJwk(jwk);
      key.catch(() => imported.delete(cacheKey));
    }
    imported.set(cacheKey, key);
    for (const oldest of imported.keys()) {
      if (imported.size <= MAX_CACHED_KEYS) break;
      imported.delete(oldest);
    }
    return key;
  }

  /**
   * The verification key named `kid`, or null if the signer publishes no such key, publishes it
   * twice, or publishes one that is not a valid public key of its `alg`. Only that key is read
   * and imported: a broken other key does not stop the verification of this one.
   */
  async function verificationKey(
    kid: string,
  ): Promise<{ alg: JwtAlgorithm; key: WebCryptoKey } | null> {
    // A kid that no key can have costs no signer call.
    if (!KEY_ID.test(kid)) return null;
    const listed = await listedKeys();
    const named = listed.filter((entry) => isRecord(entry) && entry["kid"] === kid);
    const entry: unknown = named[0];
    if (named.length !== 1 || !isRecord(entry)) return null;
    const alg = entry["alg"];
    if (alg !== "EdDSA" && alg !== "ES256") return null;
    try {
      const jwk = publicJwkOf(kid, alg, entry);
      return { alg, key: await importCached(jwk) };
    } catch {
      return null;
    }
  }

  async function listedKeys(): Promise<unknown[]> {
    const listed: unknown = await signer.publicKeys();
    if (!Array.isArray(listed)) throw new Error("jwt: signer.publicKeys() returned no array");
    return listed;
  }

  /** Hands a left-out key to `onKeyError`. A throwing handler must not change the JWKS. */
  function reportKeyError(error: Error): void {
    try {
      const result: unknown = settings.onKeyError?.(error);
      if (result instanceof Promise) result.catch(() => {});
    } catch {
      // The host's logging failed. The JWKS is still served.
    }
  }

  /**
   * The signer's public keys, each rebuilt from its public members only. A key that `verify`
   * refuses (no valid `kid` or `alg`, a `kid` listed twice, not a public key of its `alg`, or a
   * key that does not import) is left out and reported, so one bad key does not take the other
   * keys down. Keys are reported in the order the signer lists them.
   */
  async function publishedKeys(): Promise<PublicJwk[]> {
    const listed = await listedKeys();
    const kids = listed.map((entry: unknown) => (isRecord(entry) ? entry["kid"] : undefined));
    const checked = await Promise.all(
      listed.map(async (entry: unknown, index): Promise<PublicJwk | Error | null> => {
        const kid = kids[index];
        if (
          typeof kid === "string" &&
          KEY_ID.test(kid) &&
          kids.indexOf(kid) !== kids.lastIndexOf(kid)
        ) {
          // Reported once, at its first entry, also when that entry is malformed.
          return kids.indexOf(kid) === index
            ? new Error(`jwt: signer.publicKeys() lists key "${kid}" twice`)
            : null;
        }
        const alg: unknown = isRecord(entry) ? entry["alg"] : undefined;
        if (typeof kid !== "string" || !KEY_ID.test(kid) || (alg !== "EdDSA" && alg !== "ES256")) {
          return new Error("jwt: signer.publicKeys() returned a key without a valid kid or alg");
        }
        try {
          const jwk = publicJwkOf(kid, alg, entry);
          await importCached(jwk);
          return jwk;
        } catch (error) {
          return error instanceof InvalidArgumentError
            ? error
            : new Error(`jwt: signer.publicKeys() returned key "${kid}" that does not import`);
        }
      }),
    );
    return checked.flatMap((result) => {
      if (result instanceof Error) reportKeyError(result);
      return result === null || result instanceof Error ? [] : [result];
    });
  }

  async function sourceLive(payload: Record<string, unknown>): Promise<boolean> {
    const accountId = payload["sub"];
    const act = payload["act"];
    if (act !== undefined) {
      if (!agents) throw new NotConfiguredError("agents");
      const agentId = isRecord(act) ? act["sub"] : undefined;
      if (typeof agentId !== "string" || typeof accountId !== "string") return false;
      // The agent must pass the standing checks of `agents.validate` and act for the token's
      // subject; a `sid` is checked as well.
      const agent = await agents.loadById(agentId);
      if (!agent || agent.accountId !== accountId) return false;
      // And the token must be minted from the agent's current token: a rotation ends the
      // tokens of the old one. A token from `sign` has no binding and refuses here.
      const binding = payload["agent_token_binding"];
      if (typeof binding !== "string" || binding !== (await agents.tokenBinding(agent))) {
        return false;
      }
    }
    if (typeof accountId !== "string") return false;
    const sid = payload["sid"];
    if (sid !== undefined) {
      if (typeof sid !== "string") return false;
      // An interactive session, else a device session: each loader refuses the other kind.
      const record =
        (await sessions.loadById(sid, "complete")) ?? (await devices?.loadById(sid)) ?? null;
      return record !== null && record.accountId === accountId;
    }
    const account = await ctx.store.accounts.findById(accountId);
    return account !== null && account.status === "active";
  }

  return {
    async issue(input) {
      if (typeof input !== "object" || input === null) {
        throw new InvalidArgumentError("issue needs an input object");
      }
      // Each input field is read once, before any consumer code runs: a claims function or a
      // getter cannot change what was checked after the check.
      const audience: unknown = input.audience;
      const source: unknown = input.source;
      const ttlInput: unknown = input.ttlSeconds;
      const claimsInput = input.claims;
      const rule = ruleFor(audience);
      const kind = isRecord(source) ? source["kind"] : undefined;
      const token = isRecord(source) ? source["token"] : undefined;
      if (
        (kind !== "session" && kind !== "device" && kind !== "agent") ||
        typeof token !== "string"
      ) {
        throw new InvalidArgumentError(
          'source must be { kind: "session" | "device" | "agent", token }',
        );
      }
      const ttlSeconds = ttlFor(rule, ttlInput);
      const claimsFunction = typeof claimsInput === "function" ? claimsInput : null;
      const staticClaims = claimsFunction ? null : checkClaims(claimsInput);
      if (!rule.sources.includes(kind)) return { status: "refused", reason: "source_not_allowed" };
      if (kind === "agent") {
        if (!agents) throw new NotConfiguredError("agents");
        // As `agents.validate`: a use of the agent token.
        const loaded = await agents.load(token);
        if (!loaded) return { status: "refused", reason: "no_source" };
        const { record, scopes } = loaded;
        // Read before the claims function runs; it gets its own Date, so it cannot move exp.
        const agentEndMs = record.expiresAt.getTime();
        const agentView: JwtSourceView = {
          kind: "agent",
          accountId: record.accountId,
          sessionId: null,
          device: null,
          agent: { id: record.id, scopes: [...scopes], ref: record.ref },
          expiresAt: new Date(agentEndMs),
        };
        const agentClaims = claimsFunction
          ? checkClaims(await claimsFunction(agentView))
          : (staticClaims ?? {});
        return mint({
          audience: rule.name,
          rule,
          accountId: record.accountId,
          sessionId: null,
          agentId: record.id,
          agentBinding: await agents.tokenBinding(record),
          method: "agent",
          ttlSeconds,
          notAfterMs: agentEndMs,
          claims: agentClaims,
        });
      }
      if (kind === "device") {
        if (!devices) throw new NotConfiguredError("devices");
        // As `devices.validate`: a use of the device token.
        const device = await devices.load(token);
        if (!device) return { status: "refused", reason: "no_source" };
        const { view } = device;
        // Read before the claims function runs; it gets its own Date, so it cannot move exp.
        const deviceEndMs = view.expiresAt.getTime();
        const deviceView: JwtSourceView = {
          kind: "device",
          accountId: view.accountId,
          sessionId: view.id,
          device: { id: view.device.id, platform: view.device.platform },
          agent: null,
          expiresAt: new Date(deviceEndMs),
        };
        const deviceClaims = claimsFunction
          ? checkClaims(await claimsFunction(deviceView))
          : (staticClaims ?? {});
        return mint({
          audience: rule.name,
          rule,
          accountId: view.accountId,
          sessionId: view.id,
          agentId: null,
          agentBinding: null,
          method: "device",
          ttlSeconds,
          notAfterMs: deviceEndMs,
          claims: deviceClaims,
        });
      }

      const loaded = await sessions.load(token, "complete");
      if (!loaded) return { status: "refused", reason: "no_source" };
      const view = sessions.view(loaded.record);
      // Read before the claims function runs; it gets its own Date, so it cannot move exp.
      const notAfterMs = view.expiresAt.getTime();
      const sourceView: JwtSourceView = {
        kind: "session",
        accountId: view.accountId,
        sessionId: view.id,
        device: null,
        agent: null,
        expiresAt: new Date(notAfterMs),
      };
      const claims = claimsFunction
        ? checkClaims(await claimsFunction(sourceView))
        : (staticClaims ?? {});
      return mint({
        audience: rule.name,
        rule,
        accountId: view.accountId,
        sessionId: view.id,
        agentId: null,
        agentBinding: null,
        method: "session",
        ttlSeconds,
        notAfterMs,
        claims,
      });
    },

    async sign(input) {
      if (typeof input !== "object" || input === null) {
        throw new InvalidArgumentError("sign needs an input object");
      }
      // Each input field is read once.
      const audience: unknown = input.audience;
      const subject: unknown = input.subject;
      const ttlInput: unknown = input.ttlSeconds;
      const notAfter: unknown = input.expiresNotAfter;
      const claimsInput: unknown = input.claims;
      const rule = ruleFor(audience);
      if (!rule.sources.includes("subject")) {
        throw new NotConfiguredError(`jwt.audiences["${rule.name}"].sources "subject"`);
      }
      if (!isRecord(subject)) throw new InvalidArgumentError("subject must be an object");
      const rawAccountId = subject["accountId"];
      const rawSessionId = subject["sessionId"];
      const rawAgentId = subject["agentId"];
      const accountId = requireSubjectId(rawAccountId, "subject.accountId");
      const sessionId =
        rawSessionId === undefined ? null : requireSubjectId(rawSessionId, "subject.sessionId");
      const agentId =
        rawAgentId === undefined ? null : requireSubjectId(rawAgentId, "subject.agentId");
      const ttlSeconds = ttlFor(rule, ttlInput);
      let notAfterMs = Number.POSITIVE_INFINITY;
      if (notAfter !== undefined) {
        const ms = dateMillis(notAfter);
        if (!Number.isFinite(ms)) {
          throw new InvalidArgumentError("expiresNotAfter must be a valid Date");
        }
        if (ms <= clock.now().getTime()) {
          throw new InvalidArgumentError("expiresNotAfter must be in the future");
        }
        notAfterMs = ms;
      }
      const claims = checkClaims(claimsInput);
      const account = await ctx.store.accounts.findById(accountId);
      if (!account) return { status: "refused", reason: "no_source" };
      if (account.status !== "active") return { status: "refused", reason: "account_disabled" };
      return mint({
        audience: rule.name,
        rule,
        accountId,
        sessionId,
        agentId,
        agentBinding: null,
        method: "subject",
        ttlSeconds,
        notAfterMs,
        claims,
      });
    },

    async verify(token, verifyOptions) {
      if (typeof verifyOptions !== "object" || verifyOptions === null) {
        throw new InvalidArgumentError("verify needs { audience }");
      }
      const audience = verifyOptions.audience;
      ruleFor(audience);
      const jwt = decodeJwt(token, maxTokenLength);
      if (!jwt) return { status: "refused", reason: "malformed" };
      // One token, one string: other encodings of the same bytes would pass a deny list keyed
      // on the token. (A high-S ECDSA signature still verifies; jti is the token's identity.)
      if (!token.split(".").every(isCanonicalBase64Url)) {
        return { status: "refused", reason: "malformed" };
      }
      const { header, payload } = jwt;
      const kid = header["kid"];
      const headerAlg = header["alg"];
      // An unknown critical extension must be refused (RFC 7515 section 4.1.11). identkit
      // knows none.
      if (
        typeof kid !== "string" ||
        typeof headerAlg !== "string" ||
        header["crit"] !== undefined
      ) {
        return { status: "refused", reason: "malformed" };
      }
      const key = await verificationKey(kid);
      if (!key) return { status: "refused", reason: "unknown_key" };
      // The algorithm comes from the key, never from the header: the header must name it.
      if (headerAlg !== key.alg) return { status: "refused", reason: "bad_signature" };
      if (!(await verifyJwsSignature(key.alg, key.key, jwt.signature, jwt.signingInput))) {
        return { status: "refused", reason: "bad_signature" };
      }
      const { sub, exp, iat, nbf, jti, aud, iss } = payload;
      if (
        typeof sub !== "string" ||
        typeof jti !== "string" ||
        typeof exp !== "number" ||
        !Number.isFinite(exp) ||
        typeof iat !== "number" ||
        !Number.isFinite(iat) ||
        (nbf !== undefined && (typeof nbf !== "number" || !Number.isFinite(nbf)))
      ) {
        return { status: "refused", reason: "malformed" };
      }
      if (iss !== settings.issuer) return { status: "refused", reason: "wrong_issuer" };
      const audienceMatches = Array.isArray(aud) ? aud.includes(audience) : aud === audience;
      if (!audienceMatches) return { status: "refused", reason: "wrong_audience" };
      const now = clock.now().getTime();
      const skew = settings.clockSkewSeconds * 1000;
      if (now >= exp * 1000 + skew) return { status: "refused", reason: "expired" };
      if (iat * 1000 > now + skew || (typeof nbf === "number" && nbf * 1000 > now + skew)) {
        return { status: "refused", reason: "not_yet_valid" };
      }
      if (verifyOptions.checkSource === true && !(await sourceLive(payload))) {
        return { status: "refused", reason: "source_ended" };
      }
      return { status: "valid", claims: { ...payload }, keyId: kid };
    },

    async jwks() {
      return {
        body: { keys: await publishedKeys() },
        headers: {
          "content-type": "application/jwk-set+json",
          "cache-control": `public, max-age=${settings.jwksMaxAgeSeconds}`,
        },
      };
    },
  };
}
