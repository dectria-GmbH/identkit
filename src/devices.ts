import { z } from "zod";
import { toAccountView, type AccountView } from "./account-view.js";
import { fromBase64Url, utf8 } from "./bytes.js";
import { addSeconds } from "./clock.js";
import type { Context } from "./context.js";
import { randomId, randomToken } from "./crypto.js";
import { InvalidArgumentError, NotConfiguredError, OperationRolledBackError } from "./errors.js";
import { importPublicJwk, publicJwkOf, verifyJwsSignature, type PublicJwk } from "./jwt-signer.js";
import { isRecord } from "./records.js";
import type { SessionInternals } from "./sessions.js";
import type {
  DeviceKeyAlgorithm,
  DeviceSessionLookup,
  IdentkitStore,
  SessionRecord,
} from "./storage/types.js";

/** Characters after the prefix: base64url of 32 random bytes. */
const TOKEN_BODY = /^[A-Za-z0-9_-]{43}$/;
const TOKEN_BODY_LENGTH = 43;
/** Device ids and caller-chosen session ids: 1 to 128 visible ASCII characters. */
const VISIBLE_ID = /^[\x21-\x7e]{1,128}$/;
const PLATFORM = /^[a-z0-9_-]{1,32}$/;
/** The rule of API token names: no control, format, surrogate or separator character. */
const NAME = /^[^\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]{1,64}$/u;
/** Characters that show nothing; a name needs at least one other character. */
const BLANK = /[\p{White_Space}\p{Z}͏ᅟᅠ⠀ㅤﾠ]/gu;
/** JWK members that only a private key has. */
const PRIVATE_MEMBERS = ["d", "p", "q", "dp", "dq", "qi", "k", "oth"];
/** The context string of a proof of possession. */
export const DEVICE_PROOF_CONTEXT = "identkit/device-proof/v1";
/** Most device sessions that `list` returns. */
const MAX_LIST_LIMIT = 1000;

const unique = (values: readonly unknown[]) => new Set(values).size === values.length;

/**
 * Options of `createIdentkit({ devices })`. Every value has a default; see the README section
 * "Device sessions".
 */
export const deviceOptionsSchema = z
  .object({
    /** Starts every device session token. Default `ikds_`. Must not overlap other prefixes. */
    prefix: z
      .string()
      .regex(/^[A-Za-z][A-Za-z0-9_]{0,31}$/, "prefix must be a letter, then [A-Za-z0-9_]")
      .default("ikds_"),
    /** Fixed absolute lifetime from creation or refresh, in seconds. Default 259200 (72 h). */
    lifetimeSeconds: z.number().int().min(3600).max(2_592_000).default(259_200),
    /** Idle timeout in seconds, or null for none (the default: offline devices need none). */
    idleTimeoutSeconds: z.number().int().min(3600).max(2_592_000).nullable().default(null),
    /**
     * The source session must have signed in or stepped up within this many seconds. Default
     * 600.
     */
    maxSourceAgeSeconds: z.number().int().min(60).max(86_400).default(600),
    /** End the interactive session that created the device session. Default true. */
    endSourceSession: z.boolean().default(true),
    /** Live device sessions per account. Default 10. */
    maxPerAccount: z.number().int().min(1).max(1000).default(10),
    /** Refuse a device id that another account holds a live session for. Default false. */
    exclusiveDeviceIds: z.boolean().default(false),
    /** Algorithms of the device keys that `create` accepts. Default `["ES256"]`. */
    keyAlgorithms: z
      .array(z.enum(["ES256", "EdDSA"]))
      .min(1)
      .refine(unique, { message: "keyAlgorithms must not repeat a value" })
      .default(["ES256"]),
    /**
     * `create` without a public key, and `refresh` of a session without one, answer
     * `key_required`. Default false.
     */
    requireKey: z.boolean().default(false),
    /**
     * A passkey or TOTP factor added or removed, or an OIDC link removed, ends every other
     * session of the account. With true (the default) device sessions end too; with false they
     * stay. A disable, an administrative revoke and `sessions.revokeAll` always end them.
     */
    endOnCredentialChange: z.boolean().default(true),
    refresh: z
      .object({
        /** `refresh` works only with true. Default false: no renewal without a new sign-in. */
        enabled: z.boolean().default(false),
        /** Refreshes never move the end past the chain's first creation plus this. 30 d. */
        maxChainSeconds: z.number().int().min(3600).max(7_776_000).default(2_592_000),
      })
      .strict()
      .prefault({}),
    /** Lifetime of a proof challenge, in seconds. Default 120. */
    challengeSeconds: z.number().int().min(30).max(600).default(120),
    /** `validate` writes `lastSeenAt` at most once per this many seconds. Default 300. */
    lastSeenIntervalSeconds: z.number().int().min(0).max(3600).default(300),
    /** A policy that can refuse `create` and `refresh`. Must return a boolean. */
    admit: z
      .custom<DeviceAdmitHook>((value) => typeof value === "function", {
        message: "admit must be a function",
      })
      .optional(),
    /** Receives a store error of the `lastSeenAt` write, which is best effort. */
    onStoreError: z
      .custom<DeviceStoreErrorHandler>((value) => typeof value === "function", {
        message: "onStoreError must be a function",
      })
      .optional(),
  })
  .strict()
  .superRefine((value, context) => {
    if (value.idleTimeoutSeconds !== null && value.idleTimeoutSeconds > value.lifetimeSeconds) {
      context.addIssue({
        code: "custom",
        path: ["idleTimeoutSeconds"],
        message: "must be at most lifetimeSeconds",
      });
    }
    if (value.refresh.maxChainSeconds < value.lifetimeSeconds) {
      context.addIssue({
        code: "custom",
        path: ["refresh", "maxChainSeconds"],
        message: "must be at least lifetimeSeconds",
      });
    }
  });

export type DeviceOptions = z.input<typeof deviceOptionsSchema>;
export type DeviceSettings = z.output<typeof deviceOptionsSchema>;

/** What the `admit` policy sees. `sourceSessionId` is null at `refresh`. */
export interface DeviceAdmitRequest {
  operation: "create" | "refresh";
  account: AccountView;
  sourceSessionId: string | null;
  device: { id: string; platform: string | null; keyAlgorithm: DeviceKeyAlgorithm | null };
}

export type DeviceAdmitHook = (request: DeviceAdmitRequest) => boolean | Promise<boolean>;

/** See the option `onStoreError`. `last_seen`: the `lastSeenAt` write of `validate`. */
export type DeviceStoreErrorHandler = (
  error: unknown,
  write: { kind: "last_seen"; sessionId: string },
) => void | Promise<void>;

/** What a consumer sees of a device session. Never contains the token. */
export interface DeviceSessionView {
  id: string;
  accountId: string;
  device: {
    id: string;
    name: string | null;
    platform: string | null;
    keyAlgorithm: DeviceKeyAlgorithm | null;
  };
  createdAt: Date;
  /** The fixed absolute end, or the idle end if that is earlier. Only `refresh` moves it. */
  expiresAt: Date;
  lastSeenAt: Date;
  refreshedAt: Date | null;
  /** The latest end that refreshes can reach; null when refresh is off. */
  chainExpiresAt: Date | null;
}

/**
 * `no_session`: the source token is not a live interactive session. `source_not_fresh`: its
 * sign-in or last step-up is older than `maxSourceAgeSeconds`. `limit_reached`: the account
 * holds `maxPerAccount` live device sessions of other devices. `device_taken`: with
 * `exclusiveDeviceIds`, another account holds a live session for the device id. `key_required`:
 * `requireKey` is on and no key came. `key_invalid`: the key is not a public key of an allowed
 * algorithm. `refused_by_policy`: `admit` said no. `id_taken`: the caller-chosen id exists.
 */
export type CreateDeviceSessionResult =
  | {
      status: "created";
      /** The bearer token for the device. Returned once; identkit stores only its digest. */
      token: string;
      session: DeviceSessionView;
      /** Earlier sessions of the same device that this one replaced. */
      replacedSessionIds: string[];
    }
  | { status: "no_session" }
  | { status: "source_not_fresh" }
  | { status: "limit_reached" }
  | { status: "account_disabled" }
  | { status: "device_taken" }
  | { status: "key_required" }
  | { status: "key_invalid" }
  | { status: "refused_by_policy" }
  | { status: "id_taken" };

/**
 * `not_enabled`: `refresh.enabled` is off. `no_session`: the token is unknown, ended, or lost a
 * race with a concurrent refresh. `proof_required`: the session has a key and no proof came.
 * `proof_failed`: the challenge is unknown, used, expired or of another session, or the
 * signature is wrong. `chain_ended`: the session's end is the refresh chain's end
 * (`refresh.maxChainSeconds` after its first creation) already; only a new sign-in helps.
 * `reused`: a token that the session retired at an earlier refresh came back, or the previous
 * token after the current one was used; the session is revoked. `key_required`: `requireKey`
 * is on and the session has no key (it was created before); it runs to its fixed end, then a new
 * sign-in creates a session with a key. `refused_by_policy`: `admit` said no.
 */
export type RefreshDeviceSessionRefusal =
  | "not_enabled"
  | "no_session"
  | "key_required"
  | "proof_required"
  | "proof_failed"
  | "chain_ended"
  | "reused"
  | "refused_by_policy";

export type RefreshDeviceSessionResult =
  | { status: "refreshed"; token: string; session: DeviceSessionView }
  | { status: "refused"; reason: RefreshDeviceSessionRefusal };

/**
 * A device's public key as a JWK: `{ kty: "EC", crv: "P-256", x, y }` for `ES256` or
 * `{ kty: "OKP", crv: "Ed25519", x }` for `EdDSA`. Other members are ignored; a private member
 * (`d` and the like) refuses the key.
 */
export interface DevicePublicJwk {
  kty: string;
  crv?: string;
  x?: string;
  y?: string;
  alg?: string;
  [member: string]: unknown;
}

export interface CreateDeviceSessionInput {
  /** A live interactive session that signed in or stepped up within `maxSourceAgeSeconds`. */
  sessionToken: string;
  /** Your id of the device, 1 to 128 visible ASCII characters. */
  deviceId: string;
  /** A label, at most 64 characters, no control, format or separator characters. */
  name?: string;
  /** 1 to 32 of `[a-z0-9_-]`, for example `ios` or `android`. */
  platform?: string;
  /** A public JWK (P-256 for `ES256`, Ed25519 for `EdDSA`) that `refresh` proofs must use. */
  publicKey?: DevicePublicJwk;
  /** Your id for the session, 1 to 128 visible ASCII characters; default random. */
  id?: string;
}

/**
 * Device sessions: a long-lived bearer credential for an app on a phone or another device,
 * created from a fresh interactive session. Its token has the prefix `prefix` and is refused by
 * every interactive session path.
 */
export interface Devices {
  /** From a live interactive session that signed in or stepped up within `maxSourceAgeSeconds`. */
  create(input: CreateDeviceSessionInput): Promise<CreateDeviceSessionResult>;
  /**
   * Per request: one read of the session and one of the account, and at most one write (the
   * first use of a token, and `lastSeenAt` once per `lastSeenIntervalSeconds`). Returns null for
   * an unknown, previous, revoked or expired token, and for a disabled account.
   */
  validate(token: string): Promise<DeviceSessionView | null>;
  /**
   * A single-use challenge for a proof of possession, bound to this session. Null if the session
   * is not live, has no key, or refresh is off. Accepts the previous token while the lost-response
   * rule lets it refresh.
   */
  challenge(token: string): Promise<{ challenge: string; expiresAt: Date } | null>;
  /** A new token and a new fixed end, without a new sign-in. Off unless `refresh.enabled`. */
  refresh(input: {
    token: string;
    proof?: { challenge: string; signature: string };
  }): Promise<RefreshDeviceSessionResult>;
  /**
   * Sign-out on the device itself, with the current token. Returns true if this call ended the
   * session. A retired token ends the session as reuse (`refresh_reuse`) and returns false.
   */
  signOut(token: string): Promise<boolean>;
  /** Administrative, bare id. Live device sessions of the account, oldest first. */
  list(accountId: string, options?: { limit?: number }): Promise<DeviceSessionView[]>;
  /** Administrative, bare ids. Returns true if this call revoked the device session. */
  revoke(input: {
    accountId: string;
    sessionId: string;
    by: "principal" | "administrator";
  }): Promise<boolean>;
  /**
   * Administrative, bare id. Revokes the account's device sessions; interactive sessions stay.
   * Does not run `onAllSessionsRevoked`. Returns how many this call revoked.
   */
  revokeAll(accountId: string, options?: { exceptSessionId?: string }): Promise<number>;
}

/** The internal parts that `jwt.issue` uses. */
export interface DeviceInternals {
  /** Like `validate`, with the stored record. */
  load(token: string): Promise<{ record: SessionRecord; view: DeviceSessionView } | null>;
  /** A live device session by id, without a write; null if it ended. */
  loadById(sessionId: string): Promise<SessionRecord | null>;
}

type DeviceStore = NonNullable<IdentkitStore["deviceSessions"]>;

const notConfigured = () => Promise.reject(new NotConfiguredError("devices"));

/** The service behind `identkit.devices` when the `devices` option is missing. */
export function unconfiguredDevices(): Devices {
  return {
    create: notConfigured,
    validate: notConfigured,
    challenge: notConfigured,
    refresh: notConfigured,
    signOut: notConfigured,
    list: notConfigured,
    revoke: notConfigured,
    revokeAll: notConfigured,
  };
}

/** Checks the `devices` option. Throws `InvalidArgumentError` for invalid options. */
export function parseDeviceOptions(options: unknown): DeviceSettings {
  const parsed = deviceOptionsSchema.safeParse(options);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    throw new InvalidArgumentError(
      `devices: ${issue ? `${issue.path.map(String).join(".")} ${issue.message}`.trim() : "invalid options"}`,
    );
  }
  return parsed.data;
}

function requireVisibleId(value: unknown, what: string): string {
  if (typeof value !== "string" || !VISIBLE_ID.test(value)) {
    throw new InvalidArgumentError(`${what} must be 1 to 128 visible ASCII characters`);
  }
  return value;
}

function requireId(value: unknown, what: string): string {
  if (typeof value !== "string" || value === "") {
    throw new InvalidArgumentError(`${what} must be a non-empty string`);
  }
  return value;
}

function checkName(value: unknown): string {
  if (typeof value !== "string" || !NAME.test(value) || value.replace(BLANK, "") === "") {
    throw new InvalidArgumentError(
      "name must have 1 to 64 characters, not all blank, and no control, format or separator characters",
    );
  }
  return value;
}

function checkPlatform(value: unknown): string {
  if (typeof value !== "string" || !PLATFORM.test(value)) {
    throw new InvalidArgumentError("platform must be 1 to 32 of [a-z0-9_-]");
  }
  return value;
}

/**
 * The public JWK of a device key, rebuilt from its public members only, or null if it is not a
 * public key of an allowed algorithm. Does not import it.
 */
function devicePublicKey(value: unknown, allowed: readonly DeviceKeyAlgorithm[]): PublicJwk | null {
  if (!isRecord(value)) return null;
  if (PRIVATE_MEMBERS.some((member) => member in value)) return null;
  const alg: DeviceKeyAlgorithm | null =
    value["kty"] === "EC" && value["crv"] === "P-256"
      ? "ES256"
      : value["kty"] === "OKP" && value["crv"] === "Ed25519"
        ? "EdDSA"
        : null;
  if (alg === null || !allowed.includes(alg)) return null;
  if (value["alg"] !== undefined && value["alg"] !== alg) return null;
  try {
    return publicJwkOf("device", alg, value);
  } catch {
    return null;
  }
}

/** What the store keeps of a device key: `kty`, `crv`, `x` and, for P-256, `y`. */
function storedKey(jwk: PublicJwk): string {
  const { kty, crv, x, y } = jwk;
  return JSON.stringify(y === undefined ? { kty, crv, x } : { kty, crv, x, y });
}

/** The bytes a device signs for a proof of possession. */
export function deviceProofInput(sessionId: string, challenge: string): Uint8Array<ArrayBuffer> {
  return utf8(`${DEVICE_PROOF_CONTEXT}\u0000${sessionId}\u0000${challenge}`);
}

/**
 * Whether presenting this token at `refresh` means that two parties hold tokens of the session
 * (RFC 9700 section 4.14.2): a retired token, or the previous token after the current one was
 * used.
 */
const isReuse = (found: DeviceSessionLookup) =>
  found.matched === "retired" ||
  (found.matched === "previous" && found.record.device?.tokenUsedAt !== null);

export function createDevices(
  ctx: Context,
  sessions: SessionInternals,
  settings: DeviceSettings,
): { devices: Devices; internals: DeviceInternals } {
  const maybeStore = ctx.store.deviceSessions;
  if (!maybeStore) throw new NotConfiguredError("store.deviceSessions");
  const store: DeviceStore = maybeStore;
  const { clock, hasher } = ctx;

  const digestOf = (token: string) => hasher.digest("device-session-token", token);
  const challengeDigest = (challenge: string) => hasher.digest("device-proof-challenge", challenge);

  function isTokenShaped(value: unknown): value is string {
    return (
      typeof value === "string" &&
      value.length === settings.prefix.length + TOKEN_BODY_LENGTH &&
      value.startsWith(settings.prefix) &&
      TOKEN_BODY.test(value.slice(settings.prefix.length))
    );
  }

  function chainEnd(record: SessionRecord): Date | null {
    const device = record.device;
    if (!settings.refresh.enabled || !device) return null;
    return addSeconds(device.chainStartedAt, settings.refresh.maxChainSeconds);
  }

  function idleEnd(record: SessionRecord): Date | null {
    return settings.idleTimeoutSeconds === null
      ? null
      : addSeconds(record.lastSeenAt, settings.idleTimeoutSeconds);
  }

  function view(record: SessionRecord): DeviceSessionView {
    const device = record.device;
    if (!device) throw new Error("not a device session");
    const idle = idleEnd(record);
    return {
      id: record.id,
      accountId: record.accountId,
      device: {
        id: device.id,
        name: device.name,
        platform: device.platform,
        keyAlgorithm: device.keyAlgorithm,
      },
      createdAt: record.createdAt,
      expiresAt:
        idle !== null && idle.getTime() < record.absoluteExpiresAt.getTime()
          ? idle
          : record.absoluteExpiresAt,
      lastSeenAt: record.lastSeenAt,
      refreshedAt: device.refreshedAt,
      chainExpiresAt: chainEnd(record),
    };
  }

  /** Records `session.revoked` for each id; the first sink error goes up after all of them. */
  async function emitRevoked(accountId: string, ids: readonly string[], reason: string) {
    let failure: { error: unknown } | null = null;
    for (const sessionId of ids) {
      try {
        await ctx.emit({ type: "session.revoked", accountId, sessionId, reason });
      } catch (error) {
        failure ??= { error };
      }
    }
    if (failure) throw failure.error;
  }

  /**
   * Revokes the new session of a `create` that failed after the insert. Its token was never
   * handed out. A store error gets one more attempt, so a single failed write does not leave
   * the session live (counting toward the cap and, with `exclusiveDeviceIds`, holding the
   * device id). Every other way to end it is a write to the same store, so if the second
   * attempt fails too, its error goes up and the unusable session stands until its fixed end
   * or the next `create` for the device replaces it. Returns true if this rollback revoked it,
   * also when the first attempt committed and lost its reply (the second then finds the
   * session revoked as `rolled_back`). If the second attempt finds the session ended and the
   * read of its reason fails, it returns false: the session is ended either way, and `create`
   * reports its own failure, not the store error of that read.
   */
  async function rollBack(record: SessionRecord): Promise<boolean> {
    try {
      return await ctx.store.sessions.revoke(record.id, clock.now(), "rolled_back");
    } catch {
      if (await ctx.store.sessions.revoke(record.id, clock.now(), "rolled_back")) return true;
      const stored = await ctx.store.sessions.findById(record.id).catch(() => null);
      return stored?.revokeReason === "rolled_back";
    }
  }

  /** Revokes one session and records it. Returns true if this call revoked it. */
  async function revokeOne(record: SessionRecord, reason: string): Promise<boolean> {
    const revoked = await ctx.store.sessions.revoke(record.id, clock.now(), reason);
    if (revoked) await emitRevoked(record.accountId, [record.id], reason);
    return revoked;
  }

  /**
   * Applies kind, revocation, the fixed and idle ends and the account status to a stored
   * session, as `checkLive` does for interactive sessions. An ended session is revoked.
   */
  async function checkLive(record: SessionRecord | null): Promise<SessionRecord | null> {
    if (!record || record.kind !== "device" || !record.device || record.revokedAt !== null) {
      return null;
    }
    const now = clock.now().getTime();
    const idle = idleEnd(record);
    if (now >= record.absoluteExpiresAt.getTime() || (idle !== null && now >= idle.getTime())) {
      if (await ctx.store.sessions.revoke(record.id, clock.now(), "expired")) {
        await ctx.emit({
          type: "session.expired",
          accountId: record.accountId,
          sessionId: record.id,
          deviceId: record.device.id,
        });
      }
      return null;
    }
    const account = await ctx.store.accounts.findById(record.accountId);
    if (!account || account.status !== "active") {
      await revokeOne(record, "account_disabled");
      return null;
    }
    return record;
  }

  /**
   * Asks the `admit` policy, if any. A result that is not a boolean throws `TypeError`. A
   * missing account row (deleted since the session was read) answers `no_account`.
   */
  async function admits(
    request: Omit<DeviceAdmitRequest, "account">,
    accountId: string,
  ): Promise<boolean | "no_account"> {
    const hook = settings.admit;
    if (!hook) return true;
    const account = await ctx.store.accounts.findById(accountId);
    if (!account) return "no_account";
    const allowed: unknown = await hook({ ...request, account: toAccountView(account) });
    if (typeof allowed !== "boolean") throw new TypeError("devices.admit must return a boolean");
    return allowed;
  }

  /**
   * A retired token came back: the session gave it up at a refresh, so whoever presents it is
   * not the current holder, or two parties hold tokens of the session. Ends the session.
   */
  async function revokeForReuse(record: SessionRecord) {
    if (record.revokedAt === null) await revokeOne(record, "refresh_reuse");
  }

  /** The current device session of a token, live, with its digest. */
  async function loadCurrent(token: string) {
    if (!isTokenShaped(token)) return null;
    const digest = await digestOf(token);
    const found = await store.findByAnyDigest(digest);
    if (found?.matched === "retired") await revokeForReuse(found.record);
    if (!found || found.matched !== "current") return null;
    const record = await checkLive(found.record);
    return record ? { record, digest } : null;
  }

  async function reportStoreError(error: unknown, sessionId: string) {
    try {
      await settings.onStoreError?.(error, { kind: "last_seen", sessionId });
    } catch {
      // Dropped: the handler is a report channel, not a gate.
    }
  }

  async function load(token: string) {
    const loaded = await loadCurrent(token);
    if (!loaded) return null;
    const { record, digest } = loaded;
    const device = record.device;
    if (!device) return null;
    const now = clock.now();
    const notAfter = addSeconds(now, -settings.lastSeenIntervalSeconds);
    const firstUse = device.tokenUsedAt === null;
    let seen = record;
    if (firstUse || record.lastSeenAt.getTime() <= notAfter.getTime()) {
      let written: boolean;
      try {
        written = await store.markSeen(record.id, digest, now, notAfter);
      } catch (error) {
        // The first use must be on record, or the previous token could refresh once more
        // after this one was used: fail closed. A later `lastSeenAt` write is best effort.
        if (firstUse) throw error;
        await reportStoreError(error, record.id);
        written = true;
      }
      if (!written) {
        // A concurrent write won: the token is no longer current. Read again, as `refresh`
        // does after a lost compare-and-set: if that write retired this token (a lost-response
        // refresh by another holder of the previous token), two parties hold tokens and the
        // session ends, as the next call with this token would decide. Else (a revoke, or a
        // refresh with this token) nothing more happens.
        const again = await store.findByAnyDigest(digest);
        if (again?.matched === "retired" && again.record.id === record.id) {
          await revokeForReuse(again.record);
        }
        return null;
      }
      seen = {
        ...record,
        lastSeenAt: record.lastSeenAt.getTime() <= notAfter.getTime() ? now : record.lastSeenAt,
        device: { ...device, tokenUsedAt: device.tokenUsedAt ?? now },
      };
    }
    return { record: seen, view: view(seen) };
  }

  async function failProof(record: SessionRecord, reason: string) {
    await ctx.emit({
      type: "device_session.proof_failed",
      accountId: record.accountId,
      sessionId: record.id,
      ...(record.device ? { deviceId: record.device.id } : {}),
      reason,
    });
  }

  /** Checks a proof of possession. Returns the refusal, or null if the proof holds. */
  async function checkProof(
    record: SessionRecord,
    proof: unknown,
  ): Promise<"proof_required" | "proof_failed" | null> {
    const device = record.device;
    if (!device || device.publicKey === null || device.keyAlgorithm === null) return null;
    if (proof === undefined) {
      await failProof(record, "missing");
      return "proof_required";
    }
    const challenge = isRecord(proof) ? proof["challenge"] : undefined;
    const signature = isRecord(proof) ? proof["signature"] : undefined;
    if (typeof challenge !== "string" || typeof signature !== "string") {
      await failProof(record, "malformed");
      return "proof_failed";
    }
    // Consumed whatever follows: one attempt per challenge.
    const stored = TOKEN_BODY.test(challenge)
      ? await ctx.store.challenges.consumeByDigest(await challengeDigest(challenge), "device_proof")
      : null;
    if (!stored) {
      await failProof(record, "unknown_challenge");
      return "proof_failed";
    }
    if (stored.sessionId !== record.id) {
      await failProof(record, "wrong_session");
      return "proof_failed";
    }
    if (clock.now().getTime() >= stored.expiresAt.getTime()) {
      await failProof(record, "expired_challenge");
      return "proof_failed";
    }
    const signatureBytes = fromBase64Url(signature);
    const jwk = devicePublicKey(JSON.parse(device.publicKey), [device.keyAlgorithm]);
    const valid =
      signatureBytes !== null &&
      jwk !== null &&
      (await verifyJwsSignature(
        jwk.alg,
        await importPublicJwk(jwk),
        signatureBytes,
        deviceProofInput(record.id, challenge),
      ));
    if (!valid) {
      await failProof(record, "bad_signature");
      return "proof_failed";
    }
    return null;
  }

  const devices: Devices = {
    async create(input) {
      if (!isRecord(input)) throw new InvalidArgumentError("create needs an input object");
      const deviceId = requireVisibleId(input.deviceId, "deviceId");
      const name = input.name === undefined ? null : checkName(input.name);
      const platform = input.platform === undefined ? null : checkPlatform(input.platform);
      const id = input.id === undefined ? randomId() : requireVisibleId(input.id, "id");
      if (typeof input.sessionToken !== "string") {
        throw new InvalidArgumentError("sessionToken must be a string");
      }
      let key: PublicJwk | null = null;
      if (input.publicKey === undefined) {
        if (settings.requireKey) return { status: "key_required" };
      } else {
        key = devicePublicKey(input.publicKey, settings.keyAlgorithms);
        if (!key) return { status: "key_invalid" };
        try {
          // The key must import: a point off the curve or a wrong length fails here.
          await importPublicJwk(key);
        } catch {
          return { status: "key_invalid" };
        }
      }

      const loaded = await sessions.load(input.sessionToken, "complete");
      if (!loaded) return { status: "no_session" };
      const source = loaded.record;
      const now = clock.now();
      // Sign-in or the last step-up, whichever is later, within `maxSourceAgeSeconds`.
      const authenticatedAt = Math.max(
        source.createdAt.getTime(),
        source.stepUp?.at.getTime() ?? 0,
      );
      if (now.getTime() - authenticatedAt > settings.maxSourceAgeSeconds * 1000) {
        return { status: "source_not_fresh" };
      }
      const allowed = await admits(
        {
          operation: "create",
          sourceSessionId: source.id,
          device: { id: deviceId, platform, keyAlgorithm: key?.alg ?? null },
        },
        source.accountId,
      );
      if (allowed === "no_account") return { status: "no_session" };
      if (!allowed) return { status: "refused_by_policy" };

      const token = `${settings.prefix}${randomToken()}`;
      const record: SessionRecord = {
        id,
        accountId: source.accountId,
        tokenDigest: await digestOf(token),
        state: "complete",
        authMethods: [...source.authMethods],
        createdAt: now,
        lastSeenAt: now,
        absoluteExpiresAt: addSeconds(now, settings.lifetimeSeconds),
        stepUp: null,
        revokedAt: null,
        revokeReason: null,
        kind: "device",
        device: {
          id: deviceId,
          name,
          platform,
          publicKey: key ? storedKey(key) : null,
          keyAlgorithm: key?.alg ?? null,
          chainStartedAt: now,
          previousTokenDigest: null,
          tokenUsedAt: null,
          refreshedAt: null,
        },
      };
      // The source must still be live in the same atomic step as the insert: a revoke-all
      // that ran between the load and the insert revoked the source but could not see the new
      // session. With `endSourceSession` that step also ends the source.
      const inserted = await store.insert(record, {
        maxLive: settings.maxPerAccount,
        at: now,
        idleSince:
          settings.idleTimeoutSeconds === null
            ? null
            : addSeconds(now, -settings.idleTimeoutSeconds),
        exclusiveDeviceId: settings.exclusiveDeviceIds,
        source: {
          sessionId: source.id,
          revokeReason: settings.endSourceSession ? "device_session_created" : null,
        },
      });
      if (inserted.status === "account_inactive") return { status: "account_disabled" };
      if (inserted.status === "source_revoked") return { status: "no_session" };
      if (inserted.status !== "inserted") return { status: inserted.status };
      const replaced = inserted.replaced;

      try {
        await ctx.emit({
          type: "device_session.created",
          accountId: record.accountId,
          sessionId: record.id,
          deviceId,
          method: key?.alg ?? "none",
        });
      } catch (error) {
        // No device session stands without its audit record. The store ended the replaced and
        // the source session in the insert, so their events are recorded (best effort) also
        // when the rollback fails; then the rollback's error goes up.
        let rollbackFailure: { error: unknown } | null = null;
        try {
          await rollBack(record);
        } catch (rollbackError) {
          rollbackFailure = { error: rollbackError };
        }
        await emitRevoked(record.accountId, replaced, "replaced").catch(() => undefined);
        if (settings.endSourceSession) {
          await emitRevoked(record.accountId, [source.id], "device_session_created").catch(
            () => undefined,
          );
        }
        if (rollbackFailure) throw rollbackFailure.error;
        throw new OperationRolledBackError(record.accountId, { cause: error, hookFailed: false });
      }
      // After the writes: a refused event goes up. The new session is revoked too, so no live
      // session stands whose token was never handed out (it would count toward the cap and,
      // with `exclusiveDeviceIds`, hold the device id).
      let failure: { error: unknown } | null = null;
      try {
        await emitRevoked(record.accountId, replaced, "replaced");
      } catch (error) {
        failure = { error };
      }
      if (settings.endSourceSession) {
        try {
          await emitRevoked(record.accountId, [source.id], "device_session_created");
        } catch (error) {
          failure ??= { error };
        }
      }
      if (failure) {
        if (await rollBack(record)) {
          await emitRevoked(record.accountId, [record.id], "rolled_back").catch(() => undefined);
        }
        throw failure.error;
      }
      return { status: "created", token, session: view(record), replacedSessionIds: replaced };
    },

    async validate(token) {
      return (await load(token))?.view ?? null;
    },

    async challenge(token) {
      if (!isTokenShaped(token)) return null;
      const found = await store.findByAnyDigest(await digestOf(token));
      // As at `validate` and `signOut`: a retired token ends the session, also when refresh is
      // off now (retired tokens of an earlier configuration stay known).
      if (found?.matched === "retired") {
        await revokeForReuse(found.record);
        return null;
      }
      if (!settings.refresh.enabled) return null;
      // The previous token only on the lost-response path: its successor was never used.
      if (!found || (found.matched === "previous" && found.record.device?.tokenUsedAt !== null)) {
        return null;
      }
      const record = await checkLive(found.record);
      if (!record?.device || record.device.publicKey === null) return null;
      const now = clock.now();
      const challenge = randomToken();
      const expiresAt = addSeconds(now, settings.challengeSeconds);
      await ctx.store.challenges.insert({
        id: randomId(),
        challengeDigest: await challengeDigest(challenge),
        purpose: "device_proof",
        accountId: record.accountId,
        sessionId: record.id,
        enrollmentTokenDigest: null,
        payloadHash: null,
        nonce: null,
        createdAt: now,
        expiresAt,
      });
      return { challenge, expiresAt };
    },

    async refresh(input) {
      if (!isRecord(input)) throw new InvalidArgumentError("refresh needs { token }");
      if (!settings.refresh.enabled) return { status: "refused", reason: "not_enabled" };
      const token = input.token;
      if (!isTokenShaped(token)) return { status: "refused", reason: "no_session" };
      const digest = await digestOf(token);
      const found: DeviceSessionLookup | null = await store.findByAnyDigest(digest);
      if (!found || found.record.kind !== "device" || !found.record.device) {
        return { status: "refused", reason: "no_session" };
      }
      if (found.record.revokedAt !== null) return { status: "refused", reason: "no_session" };
      // Two parties hold tokens of this session, so it ends and neither token works. A retired
      // token stays known for the life of the session, so no number of refreshes hides it.
      if (found.matched === "retired" || isReuse(found)) {
        await revokeOne(found.record, "refresh_reuse");
        return { status: "refused", reason: "reused" };
      }
      const matched = found.matched;
      const read = {
        matched,
        tokenDigest: found.record.tokenDigest,
        previousTokenDigest: found.record.device.previousTokenDigest,
      };
      const record = await checkLive(found.record);
      if (!record?.device) return { status: "refused", reason: "no_session" };
      const live = record.device;
      // `requireKey` applies to the sessions that `create` made before it was turned on, too.
      if (settings.requireKey && live.publicKey === null) {
        return { status: "refused", reason: "key_required" };
      }
      const now = clock.now();
      const end = chainEnd(record);
      // The session reaches the chain's end already: a refresh cannot extend it.
      if (end === null || end.getTime() <= record.absoluteExpiresAt.getTime()) {
        return { status: "refused", reason: "chain_ended" };
      }
      const proofRefusal = await checkProof(record, input.proof);
      if (proofRefusal) return { status: "refused", reason: proofRefusal };
      const allowed = await admits(
        {
          operation: "refresh",
          sourceSessionId: null,
          device: { id: live.id, platform: live.platform, keyAlgorithm: live.keyAlgorithm },
        },
        record.accountId,
      );
      if (allowed === "no_account") return { status: "refused", reason: "no_session" };
      if (!allowed) return { status: "refused", reason: "refused_by_policy" };

      const next = `${settings.prefix}${randomToken()}`;
      const lifetimeEnd = addSeconds(now, settings.lifetimeSeconds);
      const absoluteExpiresAt = lifetimeEnd.getTime() < end.getTime() ? lifetimeEnd : end;
      const update = {
        tokenDigest: await digestOf(next),
        // On the lost-response path the previous token stays the previous one.
        previousTokenDigest: digest,
        absoluteExpiresAt,
        lastSeenAt: now,
        refreshedAt: now,
      };
      const won = await store.refresh(record.id, read, update);
      if (!won) {
        // A concurrent write won. Read again: if that write retired this token (a lost-response
        // refresh by another holder of the previous token), two parties hold tokens and the
        // session ends, as a new call with this token would decide. Else (a refresh with the
        // same token won, or a revoke) this token is just no longer current.
        const again = await store.findByAnyDigest(digest);
        if (again && again.record.id === record.id && again.record.revokedAt === null) {
          if (isReuse(again)) {
            await revokeOne(again.record, "refresh_reuse");
            return { status: "refused", reason: "reused" };
          }
        }
        return { status: "refused", reason: "no_session" };
      }
      await ctx.emit({
        type: "device_session.refreshed",
        accountId: record.accountId,
        sessionId: record.id,
        deviceId: live.id,
        reason: matched === "current" ? "current" : "lost_response",
      });
      const refreshed: SessionRecord = {
        ...record,
        tokenDigest: update.tokenDigest,
        absoluteExpiresAt,
        lastSeenAt: now,
        device: {
          ...live,
          previousTokenDigest: digest,
          tokenUsedAt: null,
          refreshedAt: now,
        },
      };
      return { status: "refreshed", token: next, session: view(refreshed) };
    },

    async signOut(token) {
      if (!isTokenShaped(token)) return false;
      const found = await store.findByAnyDigest(await digestOf(token));
      if (found?.matched === "retired") {
        // As at `validate`: a retired token ends the session. It is not a sign-out.
        await revokeForReuse(found.record);
        return false;
      }
      if (!found || found.matched !== "current" || found.record.kind !== "device") return false;
      return revokeOne(found.record, "signed_out");
    },

    async list(accountId, options) {
      requireId(accountId, "accountId");
      const limit = options?.limit ?? 100;
      if (!Number.isInteger(limit) || limit < 1 || limit > MAX_LIST_LIMIT) {
        throw new InvalidArgumentError(`limit must be an integer from 1 to ${MAX_LIST_LIMIT}`);
      }
      const now = clock.now();
      const idleSince =
        settings.idleTimeoutSeconds === null ? null : addSeconds(now, -settings.idleTimeoutSeconds);
      return (await store.listLive(accountId, now, limit, idleSince)).map(view);
    },

    async revoke(input) {
      if (!isRecord(input)) {
        throw new InvalidArgumentError("revoke needs { accountId, sessionId, by }");
      }
      const accountId = requireId(input.accountId, "accountId");
      const sessionId = requireId(input.sessionId, "sessionId");
      if (input.by !== "principal" && input.by !== "administrator") {
        throw new InvalidArgumentError('by must be "principal" or "administrator"');
      }
      const record = await ctx.store.sessions.findById(sessionId);
      // Only a device session of this account: an account cannot end another's.
      if (!record || record.kind !== "device" || record.accountId !== accountId) return false;
      return revokeOne(
        record,
        input.by === "principal" ? "revoked_by_principal" : "revoked_by_administrator",
      );
    },

    async revokeAll(accountId, options) {
      requireId(accountId, "accountId");
      const except = options?.exceptSessionId;
      const ids = await ctx.store.sessions.revokeAllForAccount(
        accountId,
        clock.now(),
        "revoked_all_devices",
        except,
        { kinds: ["device"] },
      );
      await emitRevoked(accountId, ids, "revoked_all_devices");
      return ids.length;
    },
  };

  const internals: DeviceInternals = {
    async load(token) {
      return load(token);
    },
    async loadById(sessionId) {
      return checkLive(await ctx.store.sessions.findById(sessionId));
    },
  };

  return { devices, internals };
}
