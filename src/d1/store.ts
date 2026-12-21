import { addSeconds } from "../clock.js";
import { knownAuthMethods } from "../storage/auth-methods.js";
import { summarizeRecoveryCodes } from "../storage/recovery-code-summary.js";
import { applyThrottle, type ThrottleState } from "../storage/throttle-logic.js";
import type {
  AccountRecord,
  AgentRecord,
  ApiTokenRecord,
  ChallengeRecord,
  CredentialRecord,
  DeviceBindingRecord,
  EnrollmentTokenRecord,
  IdentkitStore,
  InvitationRecord,
  OAuthAccessTokenRecord,
  OAuthClientRecord,
  OAuthCodeRecord,
  OAuthGrantRecord,
  OidcLinkRecord,
  OtpFlowRecord,
  SessionRecord,
  TotpFactorRecord,
  VerificationRecord,
} from "../storage/types.js";
import type { D1DatabaseLike } from "./types.js";

export interface D1StoreOptions {
  /**
   * How often `throttle.reserve` reads the state again after a concurrent call changed it
   * first. Each round, one of the competing calls wins, so this bounds the wait under load.
   * When the rounds run out, `reserve` throws and the attempt does not pass. Each round is at
   * most two D1 queries, so one `reserve` makes at most `2 * throttleRetries` queries. The
   * default keeps that within the D1 limit of 50 queries per Worker invocation on the Workers
   * Free plan, with room for the other queries of the call. Default 16.
   */
  throttleRetries?: number;
  /**
   * Set this only if `db` is a D1 session that you started with
   * `env.DB.withSession("first-primary")` in the same request. Without it, `createD1Store`
   * refuses a D1 session (an object with `getBookmark`). Only the first query of such a session
   * goes to the primary; later queries can go to a read replica that is as recent as that first
   * query. So start a new session and a new store in each request (each Worker invocation), and
   * never keep either at module scope or reuse it in a later request: a reused session can read
   * a replica that has not seen a revoked session, a disabled account or a new lock. A session
   * with another constraint can read such a replica at once. The plain binding (`env.DB`) reads
   * only from the primary and needs no option.
   */
  sessionConstraint?: "first-primary";
}

/** The default of `D1StoreOptions.throttleRetries`. */
export const D1_DEFAULT_THROTTLE_RETRIES = 16;

/** `throttle.reserve` lost the race for a key more often than `throttleRetries` allows. */
export class D1ThrottleContentionError extends Error {
  constructor(rounds: number) {
    super(`throttle state changed concurrently in each of ${rounds} rounds`);
    this.name = "D1ThrottleContentionError";
  }
}

type Row = Record<string, unknown>;

function isUniqueViolation(error: unknown): boolean {
  for (let e: unknown = error; e instanceof Error; e = e.cause) {
    if (e.message.includes("UNIQUE constraint failed")) return true;
  }
  return false;
}

function oneOf<const T extends string>(value: unknown, allowed: readonly T[]): T {
  const found = allowed.find((candidate) => candidate === value);
  if (found === undefined) throw new Error(`unexpected value in database: ${String(value)}`);
  return found;
}

function oneOfOrNull<const T extends string>(value: unknown, allowed: readonly T[]): T | null {
  return value === null ? null : oneOf(value, allowed);
}

function text(value: unknown): string {
  if (typeof value !== "string") throw new Error("unexpected value in database: not text");
  return value;
}

function textOrNull(value: unknown): string | null {
  return value === null ? null : text(value);
}

function integer(value: unknown): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value)) {
    throw new Error("unexpected value in database: not an integer");
  }
  return value;
}

function integerOrNull(value: unknown): number | null {
  return value === null ? null : integer(value);
}

/** Times are stored as integer milliseconds since the epoch, so SQLite compares numbers. */
// An invalid Date has no time. D1 would bind it as NULL, so for example `revoked_at` would stay
// NULL and the session stay live. PostgreSQL refuses an invalid Date, and so does this store.
function ms(date: Date): number {
  const time = date.getTime();
  if (!Number.isFinite(time)) throw new RangeError("invalid date: the time is not finite");
  return time;
}
const msOrNull = (date: Date | null): number | null => (date === null ? null : ms(date));
const date = (value: unknown): Date => new Date(integer(value));
const dateOrNull = (value: unknown): Date | null => (value === null ? null : date(value));

function stringList(value: unknown): string[] {
  const parsed: unknown = JSON.parse(text(value));
  if (!Array.isArray(parsed) || !parsed.every((item) => typeof item === "string")) {
    throw new Error("unexpected value in database: not a list of strings");
  }
  return parsed;
}

/**
 * The least string after every string that starts with `prefix`, in byte order: the prefix with
 * its last character raised by one. Only for a prefix that ends with an ASCII character.
 */
function prefixEnd(prefix: string): string {
  const last = prefix.charCodeAt(prefix.length - 1);
  if (Number.isNaN(last) || last >= 0x7f) {
    throw new Error("a key prefix must end with an ASCII character");
  }
  return `${prefix.slice(0, -1)}${String.fromCharCode(last + 1)}`;
}

/** D1 binds an ArrayBuffer as a BLOB. A copy holds exactly the bytes of the view. */
const blob = (bytes: Uint8Array): ArrayBuffer => new Uint8Array(bytes).buffer;

/** D1 returns a BLOB as an array of numbers; other drivers may return a buffer. */
function bytesFrom(value: unknown): Uint8Array {
  if (Array.isArray(value)) return Uint8Array.from(value.map(integer));
  if (value instanceof ArrayBuffer) return new Uint8Array(value.slice(0));
  if (ArrayBuffer.isView(value)) {
    return new Uint8Array(
      value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength),
    );
  }
  throw new Error("unexpected value in database: not a blob");
}

const LEVELS = ["low", "substantial", "high"] as const;
const OIDC_PROVIDERS = ["microsoft", "google", "oidc"] as const;
const OIDC_LINK_SOURCES = ["sign_in", "import"] as const;
const STEP_UP_METHODS = ["email_otp", "passkey", "totp"] as const;
const API_TOKEN_ALGORITHMS = ["hmac-sha256", "sha256"] as const;
const API_TOKEN_SOURCES = ["created", "import"] as const;
const CHALLENGE_PURPOSES = [
  "registration",
  "sign_in",
  "second_factor",
  "step_up",
  "approval",
  "approval_code",
  "device_proof",
] as const;
const SESSION_KINDS = ["interactive", "device"] as const;
const DEVICE_KEY_ALGORITHMS = ["ES256", "EdDSA"] as const;
const VERIFICATION_STATUSES = [
  "pending",
  "processing",
  "verified",
  "failed",
  "expired",
  "conflict",
] as const;

const toOidcLink = (r: Row): OidcLinkRecord => ({
  id: text(r["id"]),
  accountId: text(r["account_id"]),
  linkKey: text(r["link_key"]),
  provider: oneOf(r["provider"], OIDC_PROVIDERS),
  issuer: text(r["issuer"]),
  subject: text(r["subject"]),
  tenantId: textOrNull(r["tenant_id"]),
  source: oneOf(r["source"], OIDC_LINK_SOURCES),
  createdAt: date(r["created_at"]),
});

const toApiToken = (r: Row): ApiTokenRecord => ({
  id: text(r["id"]),
  accountId: text(r["account_id"]),
  name: text(r["name"]),
  scopes: stringList(r["scopes"]),
  digest: text(r["digest"]),
  digestAlgorithm: oneOf(r["digest_algorithm"], API_TOKEN_ALGORITHMS),
  source: oneOf(r["source"], API_TOKEN_SOURCES),
  createdAt: date(r["created_at"]),
  expiresAt: date(r["expires_at"]),
  lastUsedAt: dateOrNull(r["last_used_at"]),
  revokedAt: dateOrNull(r["revoked_at"]),
  revokeReason: textOrNull(r["revoke_reason"]),
});

const API_TOKEN_COLUMNS =
  "id, account_id, name, scopes, digest, digest_algorithm, source, created_at, expires_at, " +
  "last_used_at, revoked_at, revoke_reason";

const AGENT_ALGORITHMS = ["hmac-sha256", "sha256"] as const;
const AGENT_SOURCES = ["created", "import"] as const;

const toAgent = (r: Row): AgentRecord => ({
  id: text(r["id"]),
  accountId: text(r["account_id"]),
  name: text(r["name"]),
  scopes: stringList(r["scopes"]),
  ref: textOrNull(r["ref"]),
  digest: text(r["token_digest"]),
  digestAlgorithm: oneOf(r["digest_algorithm"], AGENT_ALGORITHMS),
  source: oneOf(r["source"], AGENT_SOURCES),
  createdBySessionId: textOrNull(r["created_by_session_id"]),
  createdAt: date(r["created_at"]),
  expiresAt: date(r["expires_at"]),
  lastUsedAt: dateOrNull(r["last_used_at"]),
  revokedAt: dateOrNull(r["revoked_at"]),
  revokeReason: textOrNull(r["revoke_reason"]),
});

const AGENT_COLUMNS =
  "id, account_id, name, scopes, ref, token_digest, digest_algorithm, source, " +
  "created_by_session_id, created_at, expires_at, last_used_at, revoked_at, revoke_reason";

const OAUTH_ALGORITHMS = ["hmac-sha256", "sha256"] as const;
const OAUTH_AUTH_METHODS = ["none", "client_secret_basic", "client_secret_post"] as const;
const OAUTH_CLIENT_SOURCES = ["dynamic", "import"] as const;
const OAUTH_GRANT_SOURCES = ["created", "import"] as const;
const ACCOUNT_STATUSES = ["active", "disabled"] as const;

const OAUTH_CLIENT_COLUMNS =
  "id, secret_digest, secret_digest_algorithm, auth_method, grant_types, redirect_uris, name, " +
  "source, created_at, last_used_at";
const OAUTH_GRANT_COLUMNS =
  "id, account_id, client_id, scopes, resource, created_at, expires_at, generation, " +
  "refresh_ref_digest, refresh_digest, refresh_digest_algorithm, previous_refresh_digest, " +
  "refreshed_at, refresh_expires_at, code_digest, source";
/**
 * The tombstone insert for the imported grants that `where` selects, before their delete in the
 * same batch. `?at` is the parameter that holds the time.
 */
const tombstoneGrants = (where: string, at: string) =>
  `INSERT INTO identkit_oauth_import_tombstones (kind, id, ended_at)
   SELECT 'grant', id, ${at} FROM identkit_oauth_grants
   WHERE source = 'import' AND ${where}
   ON CONFLICT DO NOTHING`;
/** As `tombstoneGrants`, for the clients that `where` selects (table alias `c`). */
const tombstoneClients = (where: string, at: string) =>
  `INSERT INTO identkit_oauth_import_tombstones (kind, id, ended_at)
   SELECT 'client', c.id, ${at} FROM identkit_oauth_clients AS c
   WHERE c.source = 'import' AND ${where}
   ON CONFLICT DO NOTHING`;
const OAUTH_CODE_COLUMNS =
  "digest, client_id, account_id, redirect_uri, redirect_uri_explicit, code_challenge, resource, " +
  "scopes, created_at, expires_at";
const OAUTH_ACCESS_TOKEN_COLUMNS = "digest, grant_id, generation, scopes, created_at, expires_at";
/** The grant columns with the alias `g.`, for joins. */
const OAUTH_GRANT_COLUMNS_G = OAUTH_GRANT_COLUMNS.split(", ")
  .map((c) => `g.${c}`)
  .join(", ");

const toOAuthClient = (r: Row): OAuthClientRecord => ({
  id: text(r["id"]),
  secretDigest: textOrNull(r["secret_digest"]),
  secretDigestAlgorithm: oneOfOrNull(r["secret_digest_algorithm"], OAUTH_ALGORITHMS),
  authMethod: oneOf(r["auth_method"], OAUTH_AUTH_METHODS),
  grantTypes: stringList(r["grant_types"]),
  redirectUris: stringList(r["redirect_uris"]),
  name: textOrNull(r["name"]),
  source: oneOf(r["source"], OAUTH_CLIENT_SOURCES),
  createdAt: date(r["created_at"]),
  lastUsedAt: dateOrNull(r["last_used_at"]),
});

const toOAuthGrant = (r: Row): OAuthGrantRecord => ({
  id: text(r["id"]),
  accountId: text(r["account_id"]),
  clientId: text(r["client_id"]),
  scopes: stringList(r["scopes"]),
  resource: text(r["resource"]),
  createdAt: date(r["created_at"]),
  expiresAt: date(r["expires_at"]),
  generation: integer(r["generation"]),
  refreshRefDigest: textOrNull(r["refresh_ref_digest"]),
  refreshDigest: textOrNull(r["refresh_digest"]),
  refreshDigestAlgorithm: oneOfOrNull(r["refresh_digest_algorithm"], OAUTH_ALGORITHMS),
  previousRefreshDigest: textOrNull(r["previous_refresh_digest"]),
  refreshedAt: dateOrNull(r["refreshed_at"]),
  refreshExpiresAt: dateOrNull(r["refresh_expires_at"]),
  codeDigest: textOrNull(r["code_digest"]),
  source: oneOf(r["source"], OAUTH_GRANT_SOURCES),
});

const toOAuthCode = (r: Row): OAuthCodeRecord => ({
  digest: text(r["digest"]),
  clientId: text(r["client_id"]),
  accountId: text(r["account_id"]),
  redirectUri: text(r["redirect_uri"]),
  redirectUriExplicit: integer(r["redirect_uri_explicit"]) === 1,
  codeChallenge: text(r["code_challenge"]),
  resource: text(r["resource"]),
  scopes: stringList(r["scopes"]),
  createdAt: date(r["created_at"]),
  expiresAt: date(r["expires_at"]),
});

const oauthGrantValues = (g: OAuthGrantRecord): unknown[] => [
  g.id,
  g.accountId,
  g.clientId,
  JSON.stringify(g.scopes),
  g.resource,
  ms(g.createdAt),
  ms(g.expiresAt),
  g.generation,
  g.refreshRefDigest,
  g.refreshDigest,
  g.refreshDigestAlgorithm,
  g.previousRefreshDigest,
  msOrNull(g.refreshedAt),
  msOrNull(g.refreshExpiresAt),
  g.codeDigest,
  g.source,
];

const oauthAccessTokenValues = (t: OAuthAccessTokenRecord): unknown[] => [
  t.digest,
  t.grantId,
  t.generation,
  JSON.stringify(t.scopes),
  ms(t.createdAt),
  ms(t.expiresAt),
];

const isRow = (value: unknown): value is Row => typeof value === "object" && value !== null;

/** The rows that one statement of a `batch()` returned. */
function batchRows(result: unknown): Row[] {
  const rows: unknown = isRow(result) ? result["results"] : undefined;
  if (!Array.isArray(rows) || !rows.every(isRow)) {
    throw new Error("unexpected D1 batch result: no rows");
  }
  return rows;
}

const OIDC_LINK_COLUMNS =
  "id, account_id, link_key, provider, issuer, subject, tenant_id, source, created_at";

const toAccount = (r: Row): AccountRecord => ({
  id: text(r["id"]),
  email: text(r["email"]),
  webauthnUserId: text(r["webauthn_user_id"]),
  status: oneOf(r["status"], ["active", "disabled"]),
  createdAt: date(r["created_at"]),
  personKeyDigest: textOrNull(r["person_key_digest"]),
  assuranceLevel: oneOfOrNull(r["assurance_level"], LEVELS),
  identityVerifiedAt: dateOrNull(r["identity_verified_at"]),
});

/** The columns of an account insert, bound as ?1 to ?8 by `accountValues`. */
const ACCOUNT_INSERT_COLUMNS =
  "id, email, webauthn_user_id, status, created_at, person_key_digest, assurance_level, " +
  "identity_verified_at";

/** The values of an account insert; `accounts.insert` and `insertInvitedAccount` share them. */
const accountValues = (a: AccountRecord): unknown[] => [
  a.id,
  a.email,
  a.webauthnUserId,
  a.status,
  ms(a.createdAt),
  a.personKeyDigest,
  a.assuranceLevel,
  msOrNull(a.identityVerifiedAt),
];

const OTP_PURPOSES = ["sign_in", "step_up", "sign_in_link"] as const;
const INVITATION_END_REASONS = ["revoked", "account_disabled", "replaced"] as const;
const INVITATION_COLUMNS =
  "id, email, address_digest, display_name, ref, token_digest, created_at, expires_at, " +
  "last_sent_at, accepted_at, accepted_account_id, ended_at, end_reason";
/** Not accepted, not ended, and `expires_at` after the parameter `at` (for example `?3`). */
const openInvitation = (at: string) =>
  `accepted_at IS NULL AND ended_at IS NULL AND expires_at > ${at}`;

const toInvitation = (r: Row): InvitationRecord => ({
  id: text(r["id"]),
  email: text(r["email"]),
  addressDigest: text(r["address_digest"]),
  displayName: textOrNull(r["display_name"]),
  ref: textOrNull(r["ref"]),
  tokenDigest: text(r["token_digest"]),
  createdAt: date(r["created_at"]),
  expiresAt: date(r["expires_at"]),
  lastSentAt: date(r["last_sent_at"]),
  acceptedAt: dateOrNull(r["accepted_at"]),
  acceptedAccountId: textOrNull(r["accepted_account_id"]),
  endedAt: dateOrNull(r["ended_at"]),
  endReason: oneOfOrNull(r["end_reason"], INVITATION_END_REASONS),
});

const toFlow = (r: Row): OtpFlowRecord => ({
  id: text(r["id"]),
  purpose: oneOf(r["purpose"], OTP_PURPOSES),
  email: text(r["email"]),
  addressDigest: text(r["address_digest"]),
  sessionId: textOrNull(r["session_id"]),
  clientDigest: textOrNull(r["client_digest"]),
  codeDigest: text(r["code_digest"]),
  createdAt: date(r["created_at"]),
  expiresAt: date(r["expires_at"]),
  attempts: integer(r["attempts"]),
  maxAttempts: integer(r["max_attempts"]),
  consumedAt: dateOrNull(r["consumed_at"]),
  supersededAt: dateOrNull(r["superseded_at"]),
});

function toSession(r: Row): SessionRecord {
  const kind = oneOf(r["kind"], SESSION_KINDS);
  const stepUpMethod = oneOfOrNull(r["step_up_method"], STEP_UP_METHODS);
  const stepUpAt = dateOrNull(r["step_up_at"]);
  return {
    id: text(r["id"]),
    accountId: text(r["account_id"]),
    tokenDigest: text(r["token_digest"]),
    state: oneOf(r["state"], ["pending_second_factor", "complete"]),
    // Unknown methods, written by a later release, are dropped: fewer methods, never more rights.
    authMethods: knownAuthMethods(stringList(r["auth_methods"])),
    createdAt: date(r["created_at"]),
    lastSeenAt: date(r["last_seen_at"]),
    absoluteExpiresAt: date(r["absolute_expires_at"]),
    stepUp: stepUpMethod && stepUpAt ? { method: stepUpMethod, at: stepUpAt } : null,
    revokedAt: dateOrNull(r["revoked_at"]),
    revokeReason: textOrNull(r["revoke_reason"]),
    kind,
    device: kind === "device" ? toDeviceBinding(r) : null,
  };
}

function toDeviceBinding(r: Row): DeviceBindingRecord {
  return {
    id: text(r["device_id"]),
    name: textOrNull(r["device_name"]),
    platform: textOrNull(r["device_platform"]),
    publicKey: textOrNull(r["device_public_key"]),
    keyAlgorithm: oneOfOrNull(r["device_key_algorithm"], DEVICE_KEY_ALGORITHMS),
    chainStartedAt: date(r["chain_started_at"]),
    previousTokenDigest: textOrNull(r["previous_token_digest"]),
    tokenUsedAt: dateOrNull(r["token_used_at"]),
    refreshedAt: dateOrNull(r["refreshed_at"]),
  };
}

const toCredential = (r: Row): CredentialRecord => ({
  id: text(r["id"]),
  accountId: text(r["account_id"]),
  publicKey: bytesFrom(r["public_key"]),
  counter: integer(r["counter"]),
  transports: stringList(r["transports"]),
  deviceType: oneOf(r["device_type"], ["singleDevice", "multiDevice"]),
  backedUp: integer(r["backed_up"]) === 1,
  createdAt: date(r["created_at"]),
  lastUsedAt: dateOrNull(r["last_used_at"]),
  activatedAt: dateOrNull(r["activated_at"]),
});

const toChallenge = (r: Row): ChallengeRecord => ({
  id: text(r["id"]),
  challengeDigest: text(r["challenge_digest"]),
  purpose: oneOf(r["purpose"], CHALLENGE_PURPOSES),
  accountId: textOrNull(r["account_id"]),
  sessionId: textOrNull(r["session_id"]),
  enrollmentTokenDigest: textOrNull(r["enrollment_token_digest"]),
  payloadHash: textOrNull(r["payload_hash"]),
  nonce: textOrNull(r["nonce"]),
  createdAt: date(r["created_at"]),
  expiresAt: date(r["expires_at"]),
});

function toDigits(value: unknown): 6 | 8 {
  if (value === 6 || value === 8) return value;
  throw new Error(`unexpected value in database: ${String(value)}`);
}

const toTotpFactor = (r: Row): TotpFactorRecord => ({
  id: text(r["id"]),
  accountId: text(r["account_id"]),
  sealedSecret: text(r["sealed_secret"]),
  algorithm: oneOf(r["algorithm"], ["SHA1", "SHA256", "SHA512"]),
  digits: toDigits(r["digits"]),
  createdAt: date(r["created_at"]),
  enrolmentSessionId: textOrNull(r["enrolment_session_id"]),
  activatedAt: dateOrNull(r["activated_at"]),
  lastUsedStep: integerOrNull(r["last_used_step"]),
  lastUsedAt: dateOrNull(r["last_used_at"]),
});

const toEnrollmentToken = (r: Row): EnrollmentTokenRecord => ({
  tokenDigest: text(r["token_digest"]),
  accountId: text(r["account_id"]),
  createdAt: date(r["created_at"]),
  expiresAt: date(r["expires_at"]),
  consumedAt: dateOrNull(r["consumed_at"]),
  revokedAt: dateOrNull(r["revoked_at"]),
});

const toVerification = (r: Row): VerificationRecord => ({
  id: text(r["id"]),
  accountId: text(r["account_id"]),
  vendorReference: textOrNull(r["vendor_reference"]),
  status: oneOf(r["status"], VERIFICATION_STATUSES),
  assuranceLevel: oneOfOrNull(r["assurance_level"], LEVELS),
  evidenceReference: textOrNull(r["evidence_reference"]),
  failureReason: textOrNull(r["failure_reason"]),
  createdAt: date(r["created_at"]),
  expiresAt: date(r["expires_at"]),
  completedAt: dateOrNull(r["completed_at"]),
});

const toThrottleState = (r: Row): ThrottleState => ({
  windowStart: date(r["window_start"]),
  attempts: integer(r["attempts"]),
  lockedUntil: dateOrNull(r["locked_until"]),
  lockCount: integer(r["lock_count"]),
  consecutiveFailures: integer(r["consecutive_failures"]),
});

const sameThrottleState = (a: ThrottleState, b: ThrottleState): boolean =>
  ms(a.windowStart) === ms(b.windowStart) &&
  a.attempts === b.attempts &&
  msOrNull(a.lockedUntil) === msOrNull(b.lockedUntil) &&
  a.lockCount === b.lockCount &&
  a.consecutiveFailures === b.consecutiveFailures;

/** A D1 session from `withSession()` has `getBookmark`; the plain binding has not. */
const isD1Session = (db: D1DatabaseLike): boolean =>
  typeof Reflect.get(db, "getBookmark") === "function";

/** The columns an interactive session insert writes; the others keep their defaults. */
const SESSION_INSERT_COLUMNS =
  "id, account_id, token_digest, state, auth_methods, created_at, last_seen_at, " +
  "absolute_expires_at, step_up_method, step_up_at, revoked_at, revoke_reason";
/** Every session column (migration 0005 added the device columns). */
const SESSION_COLUMNS =
  `${SESSION_INSERT_COLUMNS}, kind, device_id, device_name, device_platform, ` +
  "device_public_key, device_key_algorithm, chain_started_at, previous_token_digest, " +
  "token_used_at, refreshed_at";
const CREDENTIAL_COLUMNS =
  "id, account_id, public_key, counter, transports, device_type, backed_up, created_at, " +
  "last_used_at, activated_at";
const TOTP_COLUMNS =
  "id, account_id, sealed_secret, algorithm, digits, created_at, enrolment_session_id, " +
  "activated_at, last_used_step, last_used_at";

/**
 * Cloudflare D1 (SQLite) store. Apply the D1 migrations first (`migrateIdentkitD1` or the
 * files in `migrations-d1/`). D1 has no interactive transactions. D1 runs the statements of a
 * database one after another, and each statement and each `batch()` is atomic. So every
 * guarded method is one conditional statement that checks the expected state in its `WHERE`
 * and reports through `RETURNING` whether it matched, or one `batch()`. The comment at each
 * guarded method names how its atomicity holds.
 */
export function createD1Store(db: D1DatabaseLike, options: D1StoreOptions = {}): IdentkitStore {
  const throttleRetries = options.throttleRetries ?? D1_DEFAULT_THROTTLE_RETRIES;
  if (!Number.isSafeInteger(throttleRetries) || throttleRetries < 1) {
    throw new RangeError("throttleRetries must be a positive integer");
  }
  if (isD1Session(db) && options.sessionConstraint !== "first-primary") {
    throw new TypeError(
      "createD1Store got a D1 session. A session can read from a lagging read replica, so a " +
        "revoked session or a disabled account can still read as active. Pass the plain " +
        'binding (env.DB), or a session from env.DB.withSession("first-primary") together ' +
        'with the option sessionConstraint: "first-primary".',
    );
  }
  const one = (query: string, ...values: unknown[]) =>
    db
      .prepare(query)
      .bind(...values)
      .first();
  const all = async (query: string, ...values: unknown[]) =>
    (
      await db
        .prepare(query)
        .bind(...values)
        .all()
    ).results;
  const run = async (query: string, ...values: unknown[]): Promise<void> => {
    await db
      .prepare(query)
      .bind(...values)
      .run();
  };

  return {
    accounts: {
      async insert(a) {
        // Atomic: one INSERT. The unique e-mail makes a second insert of the address a no-op.
        const row = await one(
          `INSERT INTO identkit_accounts (${ACCOUNT_INSERT_COLUMNS})
           VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
           ON CONFLICT (email) DO NOTHING
           RETURNING id`,
          ...accountValues(a),
        );
        return row ? "inserted" : "email_taken";
      },
      async findById(id) {
        const r = await one("SELECT * FROM identkit_accounts WHERE id = ?1", id);
        return r ? toAccount(r) : null;
      },
      async findByEmail(email) {
        const r = await one("SELECT * FROM identkit_accounts WHERE email = ?1", email);
        return r ? toAccount(r) : null;
      },
      async setStatus(id, status) {
        await run("UPDATE identkit_accounts SET status = ?2 WHERE id = ?1", id, status);
      },
      async linkPerson(id, digest, level, at) {
        // Atomic: one UPDATE that sets the person only while the account has none. The unique
        // person digest refuses a person that another account holds. The read after a miss
        // sees a value that never changes back.
        try {
          const updated = await one(
            `UPDATE identkit_accounts
             SET person_key_digest = ?2, assurance_level = ?3, identity_verified_at = ?4
             WHERE id = ?1 AND person_key_digest IS NULL
             RETURNING id`,
            id,
            digest,
            level,
            ms(at),
          );
          if (updated) return "linked";
        } catch (error) {
          if (isUniqueViolation(error)) return "person_linked_elsewhere";
          throw error;
        }
        const account = await one(
          "SELECT person_key_digest FROM identkit_accounts WHERE id = ?1",
          id,
        );
        if (!account) throw new Error("account not found");
        return account["person_key_digest"] === digest
          ? "already_linked"
          : "account_has_other_person";
      },
    },

    otp: {
      async claimSendSlot(gateKey, at, cooldownSeconds) {
        // Atomic: one upsert. Its update runs only if the cooldown elapsed, and RETURNING
        // reports whether it ran.
        const claimed = await one(
          `INSERT INTO identkit_otp_send_gates (gate_key, last_sent_at) VALUES (?1, ?2)
           ON CONFLICT (gate_key) DO UPDATE SET last_sent_at = excluded.last_sent_at
           WHERE identkit_otp_send_gates.last_sent_at <= ?3
           RETURNING last_sent_at`,
          gateKey,
          ms(at),
          ms(addSeconds(at, -cooldownSeconds)),
        );
        if (claimed) return { claimed: true, nextAllowedAt: addSeconds(at, cooldownSeconds) };
        const row = await one(
          "SELECT last_sent_at FROM identkit_otp_send_gates WHERE gate_key = ?1",
          gateKey,
        );
        if (!row) throw new Error("send gate not found");
        return {
          claimed: false,
          nextAllowedAt: addSeconds(date(row["last_sent_at"]), cooldownSeconds),
        };
      },
      async supersedeOpen({ addressDigest, purpose, clientDigest }, at) {
        // `IS` compares null like a value: a null client matches only flows without one.
        await run(
          `UPDATE identkit_otp_flows SET superseded_at = ?3
           WHERE address_digest = ?1 AND purpose = ?2 AND client_digest IS ?4
             AND consumed_at IS NULL AND superseded_at IS NULL`,
          addressDigest,
          purpose,
          ms(at),
          clientDigest,
        );
      },
      async insert(f) {
        await run(
          `INSERT INTO identkit_otp_flows (id, purpose, email, address_digest, session_id,
             code_digest, created_at, expires_at, attempts, max_attempts, consumed_at,
             superseded_at, client_digest)
           VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)`,
          f.id,
          f.purpose,
          f.email,
          f.addressDigest,
          f.sessionId,
          f.codeDigest,
          ms(f.createdAt),
          ms(f.expiresAt),
          f.attempts,
          f.maxAttempts,
          msOrNull(f.consumedAt),
          msOrNull(f.supersededAt),
          f.clientDigest,
        );
      },
      async findById(id) {
        const r = await one("SELECT * FROM identkit_otp_flows WHERE id = ?1", id);
        return r ? toFlow(r) : null;
      },
      async reserveAttempt(id, at) {
        // Atomic: one UPDATE that counts the attempt only below the limit of an open flow.
        // The read after a miss only picks the reason.
        const reserved = await one(
          `UPDATE identkit_otp_flows SET attempts = attempts + 1
           WHERE id = ?1 AND consumed_at IS NULL AND superseded_at IS NULL
             AND expires_at > ?2 AND attempts < max_attempts
           RETURNING attempts`,
          id,
          ms(at),
        );
        if (reserved) return { status: "reserved", attempts: integer(reserved["attempts"]) };
        const r = await one("SELECT * FROM identkit_otp_flows WHERE id = ?1", id);
        const flow = r ? toFlow(r) : null;
        if (
          flow &&
          flow.consumedAt === null &&
          flow.supersededAt === null &&
          flow.expiresAt.getTime() > at.getTime() &&
          flow.attempts >= flow.maxAttempts
        ) {
          return { status: "exhausted" };
        }
        return { status: "unavailable" };
      },
      async consume(id, at) {
        // Atomic: one UPDATE that matches only an open flow.
        const row = await one(
          `UPDATE identkit_otp_flows SET consumed_at = ?2
           WHERE id = ?1 AND consumed_at IS NULL AND superseded_at IS NULL AND expires_at > ?2
           RETURNING id`,
          id,
          ms(at),
        );
        return row !== null;
      },
      async purge({ before, limit }) {
        // Bounded: one DELETE of at most `limit` rows that match the rule, per table.
        const flows = await all(
          `DELETE FROM identkit_otp_flows WHERE id IN (
             SELECT id FROM identkit_otp_flows WHERE expires_at < ?1 LIMIT ?2
           )
           RETURNING id`,
          ms(before),
          limit,
        );
        const gates = await all(
          `DELETE FROM identkit_otp_send_gates WHERE gate_key IN (
             SELECT gate_key FROM identkit_otp_send_gates WHERE last_sent_at < ?1 LIMIT ?2
           )
           RETURNING gate_key`,
          ms(before),
          limit,
        );
        return { flows: flows.length, sendGates: gates.length };
      },
    },

    throttle: {
      async reserve(key, at, rule) {
        // Atomic by compare-and-set: read the state, apply `applyThrottle`, then write the
        // next state with one statement that matches only if every stored field still has
        // the value that was read (a new key: an INSERT that matches only if no row exists).
        // If a concurrent call changed the state first, the write matches nothing and the
        // round starts again on the new state. So each attempt counts on the state that the
        // previous attempt left, as under the row lock of the PostgreSQL store.
        for (let round = 0; round < throttleRetries; round += 1) {
          const row = await one(
            `SELECT window_start, attempts, locked_until, lock_count, consecutive_failures
             FROM identkit_throttles WHERE key = ?1`,
            key,
          );
          const state = row ? toThrottleState(row) : null;
          const { next, result } = applyThrottle(state, at, rule);
          // A running lock changes nothing. The read is the point the decision holds for.
          if (state && sameThrottleState(state, next)) return result;
          const written = state
            ? await one(
                `UPDATE identkit_throttles
                 SET window_start = ?2, attempts = ?3, locked_until = ?4, lock_count = ?5,
                   consecutive_failures = ?6
                 WHERE key = ?1 AND window_start = ?7 AND attempts = ?8 AND locked_until IS ?9
                   AND lock_count = ?10 AND consecutive_failures = ?11
                 RETURNING key`,
                key,
                ms(next.windowStart),
                next.attempts,
                msOrNull(next.lockedUntil),
                next.lockCount,
                next.consecutiveFailures,
                ms(state.windowStart),
                state.attempts,
                msOrNull(state.lockedUntil),
                state.lockCount,
                state.consecutiveFailures,
              )
            : await one(
                `INSERT INTO identkit_throttles (key, window_start, attempts, locked_until,
                   lock_count, consecutive_failures)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT (key) DO NOTHING
                 RETURNING key`,
                key,
                ms(next.windowStart),
                next.attempts,
                msOrNull(next.lockedUntil),
                next.lockCount,
                next.consecutiveFailures,
              );
          if (written) return result;
        }
        throw new D1ThrottleContentionError(throttleRetries);
      },
      async peek(key, at) {
        const row = await one("SELECT locked_until FROM identkit_throttles WHERE key = ?1", key);
        const lockedUntil = row ? dateOrNull(row["locked_until"]) : null;
        return lockedUntil && at.getTime() < lockedUntil.getTime() ? lockedUntil : null;
      },
      async reset(key) {
        await run("DELETE FROM identkit_throttles WHERE key = ?1", key);
      },
      async resetPrefix(prefix) {
        // SQLite compares text by its bytes (BINARY), so the range is exactly the keys that
        // start with the prefix, and the primary key index serves it.
        await run(
          "DELETE FROM identkit_throttles WHERE key >= ?1 AND key < ?2",
          prefix,
          prefixEnd(prefix),
        );
      },
      async purge({ prefix, before, limit }) {
        // Bounded: one DELETE of at most `limit` idle rows in the key range of the prefix.
        const rows = await all(
          `DELETE FROM identkit_throttles WHERE key IN (
             SELECT key FROM identkit_throttles
             WHERE key >= ?1 AND key < ?2 AND window_start < ?3
               AND (locked_until IS NULL OR locked_until < ?3)
             LIMIT ?4
           )
           RETURNING key`,
          prefix,
          prefixEnd(prefix),
          ms(before),
          limit,
        );
        return rows.length;
      },
    },

    sessions: {
      async insert(s) {
        await run(
          `INSERT INTO identkit_sessions (${SESSION_INSERT_COLUMNS})
           VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)`,
          s.id,
          s.accountId,
          s.tokenDigest,
          s.state,
          JSON.stringify(s.authMethods),
          ms(s.createdAt),
          ms(s.lastSeenAt),
          ms(s.absoluteExpiresAt),
          s.stepUp?.method ?? null,
          s.stepUp ? ms(s.stepUp.at) : null,
          msOrNull(s.revokedAt),
          s.revokeReason,
        );
      },
      async findByTokenDigest(digest) {
        const r = await one(
          `SELECT ${SESSION_COLUMNS} FROM identkit_sessions WHERE token_digest = ?1`,
          digest,
        );
        return r ? toSession(r) : null;
      },
      async findById(id) {
        const r = await one(`SELECT ${SESSION_COLUMNS} FROM identkit_sessions WHERE id = ?1`, id);
        return r ? toSession(r) : null;
      },
      async touch(id, at) {
        await run(
          `UPDATE identkit_sessions SET last_seen_at = ?2
           WHERE id = ?1 AND revoked_at IS NULL AND last_seen_at < ?2`,
          id,
          ms(at),
        );
      },
      async rotate(id, oldDigest, newDigest, u) {
        // Atomic: one UPDATE that matches only a live session that still has the old token.
        const row = await one(
          `UPDATE identkit_sessions
           SET token_digest = ?3, state = ?4, auth_methods = ?5, step_up_method = ?6,
             step_up_at = ?7, last_seen_at = ?8, absolute_expires_at = ?9
           WHERE id = ?1 AND token_digest = ?2 AND revoked_at IS NULL
           RETURNING id`,
          id,
          oldDigest,
          newDigest,
          u.state,
          JSON.stringify(u.authMethods),
          u.stepUp?.method ?? null,
          u.stepUp ? ms(u.stepUp.at) : null,
          ms(u.lastSeenAt),
          ms(u.absoluteExpiresAt),
        );
        return row !== null;
      },
      async revoke(id, at, reason) {
        // Atomic: one UPDATE that matches only a live session.
        const row = await one(
          `UPDATE identkit_sessions SET revoked_at = ?2, revoke_reason = ?3
           WHERE id = ?1 AND revoked_at IS NULL
           RETURNING id`,
          id,
          ms(at),
          reason,
        );
        return row !== null;
      },
      async revokeAllForAccount(accountId, at, reason, exceptId, filter) {
        const kinds = filter?.kinds;
        if (kinds !== undefined && kinds.length === 0) return [];
        const kindFilter =
          kinds === undefined ? "" : `AND kind IN (${kinds.map((_, i) => `?${i + 5}`).join(", ")})`;
        // Atomic: one UPDATE over the live sessions of the account.
        const rows = await all(
          `UPDATE identkit_sessions SET revoked_at = ?2, revoke_reason = ?3
           WHERE account_id = ?1 AND revoked_at IS NULL AND (?4 IS NULL OR id != ?4) ${kindFilter}
           RETURNING id`,
          accountId,
          ms(at),
          reason,
          exceptId ?? null,
          ...(kinds ?? []),
        );
        return rows.map((r) => text(r["id"]));
      },
    },

    deviceSessions: {
      async insert(s, limit) {
        const device = s.device;
        if (s.kind !== "device" || !device) {
          throw new Error("deviceSessions.insert needs a device session");
        }
        // Live as the contract defines it: not revoked, not past the end, not idle (?4).
        const live = `kind = 'device' AND revoked_at IS NULL AND absolute_expires_at > ?3
          AND (?4 IS NULL OR last_seen_at > ?4)`;
        // ?1 account, ?2 device id, ?3 at, ?4 idle cutoff, ?5 cap, ?6 exclusive (0 or 1),
        // ?7 source session id or null.
        const guard = `(SELECT status FROM identkit_accounts WHERE id = ?1) = 'active'
          AND (SELECT count(*) FROM identkit_sessions
               WHERE account_id = ?1 AND device_id <> ?2 AND ${live}) < ?5
          AND (?6 = 0 OR NOT EXISTS (SELECT 1 FROM identkit_sessions
               WHERE device_id = ?2 AND account_id <> ?1 AND ${live}))
          AND (?7 IS NULL OR EXISTS (SELECT 1 FROM identkit_sessions
               WHERE id = ?7 AND revoked_at IS NULL))`;
        const source = limit.source ?? null;
        const guardValues = [
          s.accountId,
          device.id,
          ms(limit.at),
          msOrNull(limit.idleSince),
          limit.maxLive,
          limit.exclusiveDeviceId ? 1 : 0,
          source?.sessionId ?? null,
        ];
        let replaced: unknown;
        let inserted: unknown;
        try {
          // Atomic: one batch, which D1 runs as one transaction. Both writes carry the same
          // guard. The update changes only sessions of this account and device, which the
          // guard does not count, so the insert reads the same guard state. A unique
          // violation (the id exists) rolls the whole batch back, the update included. The
          // source revoke, if any, runs last and only if the new row exists, so a revoke of
          // the source runs wholly before this batch (the guard fails) or after it.
          const endSource = !source?.revokeReason
            ? []
            : [
                db
                  .prepare(
                    `UPDATE identkit_sessions SET revoked_at = ?2, revoke_reason = ?3
                       WHERE id = ?1 AND revoked_at IS NULL
                         AND EXISTS (SELECT 1 FROM identkit_sessions
                           WHERE id = ?4 AND token_digest = ?5)`,
                  )
                  .bind(source.sessionId, ms(limit.at), source.revokeReason, s.id, s.tokenDigest),
              ];
          [replaced, inserted] = await db.batch([
            db
              .prepare(
                `UPDATE identkit_sessions SET revoked_at = ?3, revoke_reason = 'replaced'
                 WHERE account_id = ?1 AND device_id = ?2 AND kind = 'device'
                   AND revoked_at IS NULL AND ${guard}
                 RETURNING id`,
              )
              .bind(...guardValues),
            db
              .prepare(
                `INSERT INTO identkit_sessions (${SESSION_COLUMNS})
                 SELECT ?8, ?1, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, 'device', ?2,
                   ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26
                 WHERE ${guard}
                 RETURNING id`,
              )
              .bind(
                ...guardValues,
                s.id,
                s.tokenDigest,
                s.state,
                JSON.stringify(s.authMethods),
                ms(s.createdAt),
                ms(s.lastSeenAt),
                ms(s.absoluteExpiresAt),
                s.stepUp?.method ?? null,
                s.stepUp ? ms(s.stepUp.at) : null,
                msOrNull(s.revokedAt),
                s.revokeReason,
                device.name,
                device.platform,
                device.publicKey,
                device.keyAlgorithm,
                ms(device.chainStartedAt),
                device.previousTokenDigest,
                msOrNull(device.tokenUsedAt),
                msOrNull(device.refreshedAt),
              ),
            ...endSource,
          ]);
        } catch (error) {
          if (isUniqueViolation(error)) {
            const sameId = await one("SELECT id FROM identkit_sessions WHERE id = ?1", s.id);
            if (sameId) return { status: "id_taken" };
          }
          throw error;
        }
        if (batchRows(inserted).length === 1) {
          return { status: "inserted", replaced: batchRows(replaced).map((r) => text(r["id"])) };
        }
        // The read after a miss only names the reason.
        const account = await one(
          "SELECT status FROM identkit_accounts WHERE id = ?1",
          s.accountId,
        );
        if (account?.["status"] !== "active") return { status: "account_inactive" };
        if (source) {
          const sourceLive = await one(
            "SELECT id FROM identkit_sessions WHERE id = ?1 AND revoked_at IS NULL",
            source.sessionId,
          );
          if (!sourceLive) return { status: "source_revoked" };
        }
        const reason = await one(
          `SELECT
             (SELECT count(*) FROM identkit_sessions
              WHERE account_id = ?1 AND device_id <> ?2 AND ${live}) >= ?5 AS full,
             (?6 = 1 AND EXISTS (SELECT 1 FROM identkit_sessions
              WHERE device_id = ?2 AND account_id <> ?1 AND ${live})) AS taken`,
          ...guardValues.slice(0, 6),
        );
        if (reason?.["full"] === 1) return { status: "limit_reached" };
        if (reason?.["taken"] === 1) return { status: "device_taken" };
        // The guard passed now: it failed only at the batch, so a concurrent change decided.
        return { status: "limit_reached" };
      },
      async findByAnyDigest(digest) {
        // Each of the three terms is an indexed lookup: the unique token digest, the previous
        // digest index, and the primary key of the retired digest table.
        const rows = await all(
          `SELECT ${SESSION_COLUMNS} FROM identkit_sessions
           WHERE token_digest = ?1 OR previous_token_digest = ?1
             OR id = (SELECT session_id FROM identkit_device_retired_digests WHERE digest = ?1)`,
          digest,
        );
        const current = rows.find((r) => r["token_digest"] === digest);
        if (current) return { record: toSession(current), matched: "current" };
        const previous = rows.find((r) => r["previous_token_digest"] === digest);
        if (previous) return { record: toSession(previous), matched: "previous" };
        const [retired] = rows;
        return retired ? { record: toSession(retired), matched: "retired" } : null;
      },
      async listLive(accountId, at, limit, idleSince) {
        const rows = await all(
          `SELECT ${SESSION_COLUMNS} FROM identkit_sessions
           WHERE account_id = ?1 AND kind = 'device' AND revoked_at IS NULL
             AND absolute_expires_at > ?2 AND (?4 IS NULL OR last_seen_at > ?4)
           ORDER BY created_at, id
           LIMIT ?3`,
          accountId,
          ms(at),
          limit,
          msOrNull(idleSince),
        );
        return rows.map(toSession);
      },
      async markSeen(id, tokenDigest, at, notAfter) {
        // Atomic: one UPDATE that matches only the live session with this token.
        const row = await one(
          `UPDATE identkit_sessions
           SET token_used_at = COALESCE(token_used_at, ?3),
             last_seen_at = CASE WHEN last_seen_at <= ?4 THEN ?3 ELSE last_seen_at END
           WHERE id = ?1 AND token_digest = ?2 AND kind = 'device' AND revoked_at IS NULL
           RETURNING id`,
          id,
          tokenDigest,
          ms(at),
          ms(notAfter),
        );
        return row !== null;
      },
      async refresh(id, read, u) {
        // Atomic: one batch, which D1 runs as one transaction. The UPDATE matches only the live
        // session whose digests are still the ones read. The retired digest is written only if
        // the row now holds the new token digest, that is if this UPDATE won.
        const lostResponse = read.matched === "previous";
        const retired = lostResponse ? read.tokenDigest : read.previousTokenDigest;
        const retire =
          retired === null
            ? []
            : [
                db
                  .prepare(
                    `INSERT INTO identkit_device_retired_digests (digest, session_id, retired_at)
                     SELECT ?1, id, ?2 FROM identkit_sessions WHERE id = ?3 AND token_digest = ?4`,
                  )
                  .bind(retired, ms(u.refreshedAt), id, u.tokenDigest),
              ];
        const [updated] = await db.batch([
          db
            .prepare(
              `UPDATE identkit_sessions
               SET token_digest = ?4, previous_token_digest = ?5, absolute_expires_at = ?6,
                 last_seen_at = ?7, refreshed_at = ?8, token_used_at = NULL
               WHERE id = ?1 AND kind = 'device' AND revoked_at IS NULL AND token_digest = ?2
                 AND previous_token_digest IS ?3
                 ${lostResponse ? "AND token_used_at IS NULL" : ""}
               RETURNING id`,
            )
            .bind(
              id,
              read.tokenDigest,
              read.previousTokenDigest,
              u.tokenDigest,
              u.previousTokenDigest,
              ms(u.absoluteExpiresAt),
              ms(u.lastSeenAt),
              ms(u.refreshedAt),
            ),
          ...retire,
        ]);
        return batchRows(updated).length === 1;
      },
    },

    credentials: {
      async insert(c) {
        // Atomic: one INSERT. An id that exists makes it a no-op.
        const row = await one(
          `INSERT INTO identkit_credentials (${CREDENTIAL_COLUMNS})
           VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
           ON CONFLICT (id) DO NOTHING
           RETURNING id`,
          c.id,
          c.accountId,
          blob(c.publicKey),
          c.counter,
          JSON.stringify(c.transports),
          c.deviceType,
          c.backedUp ? 1 : 0,
          ms(c.createdAt),
          msOrNull(c.lastUsedAt),
          msOrNull(c.activatedAt),
        );
        return row ? "inserted" : "duplicate";
      },
      async activate(id, accountId, publicKey, at) {
        // Atomic: one UPDATE that matches only the row of this account and public key.
        const row = await one(
          `UPDATE identkit_credentials SET activated_at = COALESCE(activated_at, ?4)
           WHERE id = ?1 AND account_id = ?2 AND public_key = ?3
           RETURNING id`,
          id,
          accountId,
          blob(publicKey),
          ms(at),
        );
        return row !== null;
      },
      async findById(id) {
        const r = await one(
          `SELECT ${CREDENTIAL_COLUMNS} FROM identkit_credentials
           WHERE id = ?1 AND activated_at IS NOT NULL`,
          id,
        );
        return r ? toCredential(r) : null;
      },
      async listByAccount(accountId) {
        const rows = await all(
          `SELECT ${CREDENTIAL_COLUMNS} FROM identkit_credentials
           WHERE account_id = ?1 AND activated_at IS NOT NULL
           ORDER BY created_at`,
          accountId,
        );
        return rows.map(toCredential);
      },
      async updateCounter(id, expected, next, usedAt) {
        // Atomic: compare-and-set in one UPDATE on the expected counter.
        const row = await one(
          `UPDATE identkit_credentials SET counter = ?3, last_used_at = ?4
           WHERE id = ?1 AND counter = ?2 AND activated_at IS NOT NULL
           RETURNING id`,
          id,
          expected,
          next,
          ms(usedAt),
        );
        return row !== null;
      },
      async delete(id, accountId, publicKey) {
        const row = publicKey
          ? await one(
              `DELETE FROM identkit_credentials
               WHERE id = ?1 AND account_id = ?2 AND public_key = ?3
               RETURNING id`,
              id,
              accountId,
              blob(publicKey),
            )
          : await one(
              "DELETE FROM identkit_credentials WHERE id = ?1 AND account_id = ?2 RETURNING id",
              id,
              accountId,
            );
        return row !== null;
      },
    },

    challenges: {
      async insert(c) {
        await run(
          `INSERT INTO identkit_challenges (id, challenge_digest, purpose, account_id,
             session_id, enrollment_token_digest, payload_hash, nonce, created_at, expires_at)
           VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)`,
          c.id,
          c.challengeDigest,
          c.purpose,
          c.accountId,
          c.sessionId,
          c.enrollmentTokenDigest,
          c.payloadHash,
          c.nonce,
          ms(c.createdAt),
          ms(c.expiresAt),
        );
      },
      async consumeByDigest(digest, purpose) {
        // Atomic: one DELETE ... RETURNING. Only the call that deletes the row gets it.
        const r = await one(
          `DELETE FROM identkit_challenges WHERE challenge_digest = ?1 AND purpose = ?2
           RETURNING *`,
          digest,
          purpose,
        );
        return r ? toChallenge(r) : null;
      },
      async purge({ before, limit }) {
        // Bounded: one DELETE of at most `limit` ids that match the rule.
        const rows = await all(
          `DELETE FROM identkit_challenges WHERE id IN (
             SELECT id FROM identkit_challenges WHERE expires_at < ?1 LIMIT ?2
           )
           RETURNING id`,
          ms(before),
          limit,
        );
        return rows.length;
      },
    },

    totp: {
      async insert(f) {
        await run(
          `INSERT INTO identkit_totp_factors (${TOTP_COLUMNS})
           VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)`,
          f.id,
          f.accountId,
          f.sealedSecret,
          f.algorithm,
          f.digits,
          ms(f.createdAt),
          f.enrolmentSessionId,
          msOrNull(f.activatedAt),
          f.lastUsedStep,
          msOrNull(f.lastUsedAt),
        );
      },
      async findPending(id) {
        const r = await one(
          `SELECT ${TOTP_COLUMNS} FROM identkit_totp_factors
           WHERE id = ?1 AND activated_at IS NULL`,
          id,
        );
        return r ? toTotpFactor(r) : null;
      },
      async findActive(accountId) {
        const r = await one(
          `SELECT ${TOTP_COLUMNS} FROM identkit_totp_factors
           WHERE account_id = ?1 AND activated_at IS NOT NULL`,
          accountId,
        );
        return r ? toTotpFactor(r) : null;
      },
      async activate(id, accountId, step, at) {
        // Atomic: one UPDATE that matches only a pending factor. The unique partial index on
        // active factors refuses a second active factor of the account.
        try {
          const row = await one(
            `UPDATE identkit_totp_factors
             SET activated_at = ?4, last_used_step = ?3, last_used_at = ?4
             WHERE id = ?1 AND account_id = ?2 AND activated_at IS NULL
             RETURNING id`,
            id,
            accountId,
            step,
            ms(at),
          );
          return row !== null;
        } catch (error) {
          if (isUniqueViolation(error)) return false;
          throw error;
        }
      },
      async recordStep(id, accountId, step, at) {
        // Atomic: one UPDATE that matches only if the step is above the stored one.
        const row = await one(
          `UPDATE identkit_totp_factors SET last_used_step = ?3, last_used_at = ?4
           WHERE id = ?1 AND account_id = ?2 AND activated_at IS NOT NULL
             AND (last_used_step IS NULL OR last_used_step < ?3)
           RETURNING id`,
          id,
          accountId,
          step,
          ms(at),
        );
        return row !== null;
      },
      async delete(id, accountId) {
        const row = await one(
          "DELETE FROM identkit_totp_factors WHERE id = ?1 AND account_id = ?2 RETURNING id",
          id,
          accountId,
        );
        return row !== null;
      },
      async deleteAllForAccount(accountId) {
        const rows = await all(
          "DELETE FROM identkit_totp_factors WHERE account_id = ?1 RETURNING id",
          accountId,
        );
        return rows.length;
      },
      async replaceSealedSecret(id, expected, next) {
        // Atomic: compare-and-set in one UPDATE on the expected sealed secret.
        const row = await one(
          `UPDATE identkit_totp_factors SET sealed_secret = ?3
           WHERE id = ?1 AND sealed_secret = ?2
           RETURNING id`,
          id,
          expected,
          next,
        );
        return row !== null;
      },
      async purgePending({ createdBefore, limit }) {
        // Bounded: one DELETE of at most `limit` ids that match the rule; the outer condition
        // keeps a factor that an activation reached first.
        const rows = await all(
          `DELETE FROM identkit_totp_factors
           WHERE id IN (
             SELECT id FROM identkit_totp_factors
             WHERE activated_at IS NULL AND created_at < ?1 LIMIT ?2
           )
             AND activated_at IS NULL
           RETURNING id`,
          ms(createdBefore),
          limit,
        );
        return rows.length;
      },
    },

    enrollment: {
      async issue(t) {
        // Atomic: one batch, which D1 runs as one transaction with no other statement in
        // between. It revokes the earlier tokens and inserts this one, so of two concurrent
        // issues the later one revokes the earlier token. `revokeAllForAccount` is one
        // statement, so it runs wholly before or wholly after this batch.
        await db.batch([
          db
            .prepare(
              `UPDATE identkit_enrollment_tokens SET revoked_at = ?2
               WHERE account_id = ?1 AND revoked_at IS NULL`,
            )
            .bind(t.accountId, ms(t.createdAt)),
          db
            .prepare(
              `INSERT INTO identkit_enrollment_tokens (token_digest, account_id, created_at,
                 expires_at, consumed_at, revoked_at)
               VALUES (?1, ?2, ?3, ?4, ?5, ?6)`,
            )
            .bind(
              t.tokenDigest,
              t.accountId,
              ms(t.createdAt),
              ms(t.expiresAt),
              msOrNull(t.consumedAt),
              msOrNull(t.revokedAt),
            ),
        ]);
      },
      async findByDigest(digest) {
        const r = await one(
          "SELECT * FROM identkit_enrollment_tokens WHERE token_digest = ?1",
          digest,
        );
        return r ? toEnrollmentToken(r) : null;
      },
      async consume(digest, at) {
        // Atomic: one UPDATE that matches only an unexpired, unconsumed, unrevoked token.
        const r = await one(
          `UPDATE identkit_enrollment_tokens SET consumed_at = ?2
           WHERE token_digest = ?1 AND consumed_at IS NULL AND revoked_at IS NULL
             AND expires_at > ?2
           RETURNING *`,
          digest,
          ms(at),
        );
        return r ? toEnrollmentToken(r) : null;
      },
      async revokeAllForAccount(accountId, at) {
        // Atomic: one UPDATE. It runs wholly before or wholly after an `issue` batch, so it
        // never misses a token that a concurrent issue inserts before it.
        const rows = await all(
          `UPDATE identkit_enrollment_tokens SET revoked_at = ?2
           WHERE account_id = ?1 AND revoked_at IS NULL
           RETURNING token_digest`,
          accountId,
          ms(at),
        );
        return rows.length;
      },
    },

    recoveryCodes: {
      async replaceSet(accountId, codes) {
        // Atomic: one batch, which D1 runs as one transaction with no other statement in
        // between. It deletes the earlier set and inserts the new one, so of two concurrent
        // calls one set stays. A `consume` is one statement and runs wholly before or after it.
        const [deleted] = await db.batch([
          db
            .prepare("DELETE FROM identkit_recovery_codes WHERE account_id = ?1 RETURNING id")
            .bind(accountId),
          ...codes.map((code) =>
            db
              .prepare(
                `INSERT INTO identkit_recovery_codes (id, account_id, set_id, code_digest,
                   created_at, used_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)`,
              )
              .bind(
                code.id,
                code.accountId,
                code.setId,
                code.codeDigest,
                ms(code.createdAt),
                msOrNull(code.usedAt),
              ),
          ),
        ]);
        return batchRows(deleted).length;
      },
      async consume(accountId, codeDigest, at) {
        // Atomic: one UPDATE that matches only an unused code of the account.
        const r = await one(
          `UPDATE identkit_recovery_codes SET used_at = ?3
           WHERE account_id = ?1 AND code_digest = ?2 AND used_at IS NULL
           RETURNING id, set_id`,
          accountId,
          codeDigest,
          ms(at),
        );
        return r ? { id: text(r["id"]), setId: text(r["set_id"]) } : null;
      },
      async summary(accountId) {
        const rows = await all(
          "SELECT set_id, created_at, used_at FROM identkit_recovery_codes WHERE account_id = ?1",
          accountId,
        );
        return summarizeRecoveryCodes(
          rows.map((r) => ({
            setId: text(r["set_id"]),
            createdAt: date(r["created_at"]),
            usedAt: dateOrNull(r["used_at"]),
          })),
        );
      },
      async deleteAllForAccount(accountId) {
        const rows = await all(
          "DELETE FROM identkit_recovery_codes WHERE account_id = ?1 RETURNING id",
          accountId,
        );
        return rows.length;
      },
      async deleteSet(accountId, setId) {
        const rows = await all(
          "DELETE FROM identkit_recovery_codes WHERE account_id = ?1 AND set_id = ?2 RETURNING id",
          accountId,
          setId,
        );
        return rows.length;
      },
    },

    verifications: {
      async insert(v) {
        await run(
          `INSERT INTO identkit_verifications (id, account_id, vendor_reference, status,
             assurance_level, evidence_reference, failure_reason, created_at, expires_at,
             completed_at)
           VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)`,
          v.id,
          v.accountId,
          v.vendorReference,
          v.status,
          v.assuranceLevel,
          v.evidenceReference,
          v.failureReason,
          ms(v.createdAt),
          ms(v.expiresAt),
          msOrNull(v.completedAt),
        );
      },
      async findById(id) {
        const r = await one("SELECT * FROM identkit_verifications WHERE id = ?1", id);
        return r ? toVerification(r) : null;
      },
      async findByVendorReference(reference) {
        const r = await one(
          "SELECT * FROM identkit_verifications WHERE vendor_reference = ?1",
          reference,
        );
        return r ? toVerification(r) : null;
      },
      async setVendorReference(id, reference) {
        await run(
          "UPDATE identkit_verifications SET vendor_reference = ?2 WHERE id = ?1",
          id,
          reference,
        );
      },
      async claim(id) {
        // Atomic: one UPDATE that matches only a pending verification.
        const row = await one(
          `UPDATE identkit_verifications SET status = 'processing'
           WHERE id = ?1 AND status = 'pending'
           RETURNING id`,
          id,
        );
        return row !== null;
      },
      async finalize(id, u) {
        return finish(id, "processing", u);
      },
      async complete(id, u) {
        return finish(id, "pending", u);
      },
    },

    oidcLinks: {
      async insert(link, insertOptions) {
        // Atomic: one INSERT ... SELECT. Its WHERE checks that the account has no link (if
        // exclusive) in the same statement, and the unique link key makes a second insert of a
        // subject a no-op. The read after a miss only names the reason.
        const row = await one(
          `INSERT INTO identkit_oidc_links (${OIDC_LINK_COLUMNS})
           SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9
           WHERE ?10 = 0 OR NOT EXISTS (
             SELECT 1 FROM identkit_oidc_links WHERE account_id = ?2
           )
           ON CONFLICT (link_key) DO NOTHING
           RETURNING id`,
          link.id,
          link.accountId,
          link.linkKey,
          link.provider,
          link.issuer,
          link.subject,
          link.tenantId,
          link.source,
          ms(link.createdAt),
          insertOptions.exclusive ? 1 : 0,
        );
        if (row) return "inserted";
        const taken = await one(
          "SELECT id FROM identkit_oidc_links WHERE link_key = ?1",
          link.linkKey,
        );
        return taken ? "link_taken" : "account_has_link";
      },
      async findByKey(linkKey) {
        const r = await one(
          `SELECT ${OIDC_LINK_COLUMNS} FROM identkit_oidc_links WHERE link_key = ?1`,
          linkKey,
        );
        return r ? toOidcLink(r) : null;
      },
      async listByAccount(accountId) {
        const rows = await all(
          `SELECT ${OIDC_LINK_COLUMNS} FROM identkit_oidc_links
           WHERE account_id = ?1 ORDER BY created_at, id`,
          accountId,
        );
        return rows.map(toOidcLink);
      },
      async delete(id, accountId) {
        const row = await one(
          "DELETE FROM identkit_oidc_links WHERE id = ?1 AND account_id = ?2 RETURNING id",
          id,
          accountId,
        );
        return row !== null;
      },
    },

    apiTokens: {
      async insert(t, limit) {
        // Atomic: one INSERT ... SELECT. Its WHERE counts the active tokens of the account in
        // the same statement, so concurrent inserts never exceed the limit, and the unique
        // digest makes a second insert of a digest a no-op. The read after a miss only names
        // the reason.
        const row = await one(
          `INSERT INTO identkit_api_tokens (${API_TOKEN_COLUMNS})
           SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12
           WHERE (
             SELECT count(*) FROM identkit_api_tokens
             WHERE account_id = ?2 AND revoked_at IS NULL AND expires_at > ?13
           ) < ?14
           ON CONFLICT (digest) DO NOTHING
           RETURNING id`,
          t.id,
          t.accountId,
          t.name,
          JSON.stringify(t.scopes),
          t.digest,
          t.digestAlgorithm,
          t.source,
          ms(t.createdAt),
          ms(t.expiresAt),
          msOrNull(t.lastUsedAt),
          msOrNull(t.revokedAt),
          t.revokeReason,
          ms(limit.at),
          limit.maxActive,
        );
        if (row) return "inserted";
        const taken = await one("SELECT id FROM identkit_api_tokens WHERE digest = ?1", t.digest);
        return taken ? "digest_taken" : "limit_reached";
      },
      async findByDigests(digests) {
        if (digests.length === 0) return [];
        // One query: the token and the status of its account.
        const placeholders = digests.map((_, i) => `?${i + 1}`).join(", ");
        const columns = API_TOKEN_COLUMNS.split(", ")
          .map((c) => `t.${c}`)
          .join(", ");
        const rows = await all(
          `SELECT ${columns}, a.status AS account_status
           FROM identkit_api_tokens t JOIN identkit_accounts a ON a.id = t.account_id
           WHERE t.digest IN (${placeholders})`,
          ...digests,
        );
        return rows.map((r) => ({
          record: toApiToken(r),
          accountStatus: oneOf(r["account_status"], ["active", "disabled"]),
        }));
      },
      async listByAccount(accountId) {
        const rows = await all(
          `SELECT ${API_TOKEN_COLUMNS} FROM identkit_api_tokens
           WHERE account_id = ?1 AND revoked_at IS NULL ORDER BY created_at, id`,
          accountId,
        );
        return rows.map(toApiToken);
      },
      async markUsed(id, at, notAfter) {
        // Atomic: one UPDATE that matches only while the last use is old enough.
        const row = await one(
          `UPDATE identkit_api_tokens SET last_used_at = ?2
           WHERE id = ?1 AND revoked_at IS NULL AND (last_used_at IS NULL OR last_used_at <= ?3)
           RETURNING id`,
          id,
          ms(at),
          ms(notAfter),
        );
        return row !== null;
      },
      async revoke(id, accountId, at, reason) {
        // Atomic: one UPDATE that matches only a token that is not revoked yet.
        const row = await one(
          `UPDATE identkit_api_tokens SET revoked_at = ?3, revoke_reason = ?4
           WHERE id = ?1 AND account_id = ?2 AND revoked_at IS NULL
           RETURNING id`,
          id,
          accountId,
          ms(at),
          reason,
        );
        return row !== null;
      },
      async revokeAllForAccount(accountId, at, reason) {
        // Atomic: one UPDATE. It runs wholly before or wholly after a concurrent insert.
        const rows = await all(
          `UPDATE identkit_api_tokens SET revoked_at = ?2, revoke_reason = ?3
           WHERE account_id = ?1 AND revoked_at IS NULL
           RETURNING id`,
          accountId,
          ms(at),
          reason,
        );
        return rows.map((r) => text(r["id"]));
      },
      async delete(id, accountId) {
        const row = await one(
          "DELETE FROM identkit_api_tokens WHERE id = ?1 AND account_id = ?2 RETURNING id",
          id,
          accountId,
        );
        return row !== null;
      },
    },

    agents: {
      async insert(a, limit) {
        // Atomic: one INSERT ... SELECT. Its WHERE checks the account status, the creating
        // session (?9, if any) and counts the live agents of the account in the same statement,
        // so concurrent inserts never exceed the limit and a revoke of the session runs wholly
        // before or after it. The primary key and the unique digest make a second insert a
        // no-op. The reads after a miss only name the reason.
        const sessionLive = `EXISTS (SELECT 1 FROM identkit_sessions
               WHERE id = ?9 AND account_id = ?2 AND revoked_at IS NULL
                 AND absolute_expires_at > ?15)`;
        const row = await one(
          `INSERT INTO identkit_agents (${AGENT_COLUMNS})
           SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14
           WHERE (SELECT status FROM identkit_accounts WHERE id = ?2) = 'active'
             AND (?9 IS NULL OR ${sessionLive})
             AND (
               SELECT count(*) FROM identkit_agents
               WHERE account_id = ?2 AND revoked_at IS NULL AND expires_at > ?15
             ) < ?16
           ON CONFLICT DO NOTHING
           RETURNING id`,
          a.id,
          a.accountId,
          a.name,
          JSON.stringify(a.scopes),
          a.ref,
          a.digest,
          a.digestAlgorithm,
          a.source,
          a.createdBySessionId,
          ms(a.createdAt),
          ms(a.expiresAt),
          msOrNull(a.lastUsedAt),
          msOrNull(a.revokedAt),
          a.revokeReason,
          ms(limit.at),
          limit.maxActive,
        );
        if (row) return "inserted";
        const account = await one(
          "SELECT status FROM identkit_accounts WHERE id = ?1",
          a.accountId,
        );
        if (account?.["status"] !== "active") return "account_inactive";
        if (await one("SELECT id FROM identkit_agents WHERE id = ?1", a.id)) return "id_taken";
        const taken = await one("SELECT id FROM identkit_agents WHERE token_digest = ?1", a.digest);
        if (taken) return "digest_taken";
        if (a.createdBySessionId !== null) {
          const source = await one(
            `SELECT id FROM identkit_sessions
             WHERE id = ?1 AND account_id = ?2 AND revoked_at IS NULL
               AND absolute_expires_at > ?3`,
            a.createdBySessionId,
            a.accountId,
            ms(limit.at),
          );
          if (!source) return "session_ended";
        }
        return "limit_reached";
      },
      async findByDigests(digests) {
        if (digests.length === 0) return [];
        // One query: the agent and the status of its account.
        const placeholders = digests.map((_, i) => `?${i + 1}`).join(", ");
        const columns = AGENT_COLUMNS.split(", ")
          .map((c) => `g.${c}`)
          .join(", ");
        const rows = await all(
          `SELECT ${columns}, a.status AS account_status
           FROM identkit_agents g JOIN identkit_accounts a ON a.id = g.account_id
           WHERE g.token_digest IN (${placeholders})`,
          ...digests,
        );
        return rows.map((r) => ({
          record: toAgent(r),
          accountStatus: oneOf(r["account_status"], ACCOUNT_STATUSES),
        }));
      },
      async findById(id) {
        const row = await one(`SELECT ${AGENT_COLUMNS} FROM identkit_agents WHERE id = ?1`, id);
        return row ? toAgent(row) : null;
      },
      async listByAccount(accountId, { at, includeEnded, limit }) {
        const rows = await all(
          `SELECT ${AGENT_COLUMNS} FROM identkit_agents
           WHERE account_id = ?1 AND (?2 = 1 OR (revoked_at IS NULL AND expires_at > ?3))
           ORDER BY created_at, id LIMIT ?4`,
          accountId,
          includeEnded ? 1 : 0,
          ms(at),
          limit,
        );
        return rows.map(toAgent);
      },
      async markUsed(id, at, notAfter) {
        // Atomic: one UPDATE that matches only while the last use is old enough.
        const row = await one(
          `UPDATE identkit_agents SET last_used_at = ?2
           WHERE id = ?1 AND revoked_at IS NULL AND (last_used_at IS NULL OR last_used_at <= ?3)
           RETURNING id`,
          id,
          ms(at),
          ms(notAfter),
        );
        return row !== null;
      },
      async replaceDigest(id, accountId, oldDigest, next) {
        // Compare-and-set in one UPDATE: of concurrent calls with one old digest, one matches.
        const row = await one(
          `UPDATE identkit_agents SET token_digest = ?4, digest_algorithm = ?5
           WHERE id = ?1 AND account_id = ?2 AND token_digest = ?3 AND revoked_at IS NULL
           RETURNING id`,
          id,
          accountId,
          oldDigest,
          next.digest,
          next.digestAlgorithm,
        );
        return row !== null;
      },
      async revoke(id, accountId, at, reason) {
        // Atomic: one UPDATE that matches only an agent that is not revoked yet.
        const row = await one(
          `UPDATE identkit_agents SET revoked_at = ?3, revoke_reason = ?4
           WHERE id = ?1 AND account_id = ?2 AND revoked_at IS NULL
           RETURNING id`,
          id,
          accountId,
          ms(at),
          reason,
        );
        return row !== null;
      },
      async revokeAllForAccount(accountId, at, reason) {
        // Atomic: one UPDATE. It runs wholly before or wholly after a concurrent insert.
        const rows = await all(
          `UPDATE identkit_agents SET revoked_at = ?2, revoke_reason = ?3
           WHERE account_id = ?1 AND revoked_at IS NULL
           RETURNING id`,
          accountId,
          ms(at),
          reason,
        );
        return rows.map((r) => text(r["id"]));
      },
      async delete(id, accountId) {
        const row = await one(
          "DELETE FROM identkit_agents WHERE id = ?1 AND account_id = ?2 RETURNING id",
          id,
          accountId,
        );
        return row !== null;
      },
      async purge({ before, limit }) {
        // Bounded: one DELETE of at most `limit` ids that match the rule.
        const rows = await all(
          `DELETE FROM identkit_agents WHERE id IN (
             SELECT id FROM identkit_agents
             WHERE revoked_at <= ?1 OR expires_at <= ?1 LIMIT ?2
           )
           RETURNING id`,
          ms(before),
          limit,
        );
        return rows.length;
      },
    },

    invitations: {
      async insert(i, at) {
        // Atomic: one batch, which D1 runs as one transaction. The update ends the expired
        // unended invitation of the same address and ref, which holds the slot of the partial
        // unique index; the insert then writes nothing only while an open one holds the slot.
        const [replaced, inserted] = await db.batch([
          db
            .prepare(
              `UPDATE identkit_invitations SET ended_at = ?3, end_reason = 'replaced'
               WHERE address_digest = ?1 AND coalesce(ref, '') = ?2
                 AND accepted_at IS NULL AND ended_at IS NULL AND expires_at <= ?3
               RETURNING id`,
            )
            .bind(i.addressDigest, i.ref ?? "", ms(at)),
          db
            .prepare(
              `INSERT INTO identkit_invitations (${INVITATION_COLUMNS})
               VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
               ON CONFLICT DO NOTHING
               RETURNING id`,
            )
            .bind(
              i.id,
              i.email,
              i.addressDigest,
              i.displayName,
              i.ref,
              i.tokenDigest,
              ms(i.createdAt),
              ms(i.expiresAt),
              ms(i.lastSentAt),
              msOrNull(i.acceptedAt),
              i.acceptedAccountId,
              msOrNull(i.endedAt),
              i.endReason,
            ),
        ]);
        if (batchRows(inserted).length === 0) return { status: "already_open" };
        const [row] = batchRows(replaced);
        return { status: "inserted", replacedId: row ? text(row["id"]) : null };
      },
      async findById(id) {
        const r = await one(
          `SELECT ${INVITATION_COLUMNS} FROM identkit_invitations WHERE id = ?1`,
          id,
        );
        return r ? toInvitation(r) : null;
      },
      async listOpenByAddress(addressDigest, at) {
        const rows = await all(
          `SELECT ${INVITATION_COLUMNS} FROM identkit_invitations
           WHERE address_digest = ?1 AND ${openInvitation("?2")}
           ORDER BY created_at, id`,
          addressDigest,
          ms(at),
        );
        return rows.map(toInvitation);
      },
      async list({ ref, addressDigest, at, includeEnded, limit }) {
        const rows = await all(
          `SELECT ${INVITATION_COLUMNS} FROM identkit_invitations
           WHERE (?1 IS NULL OR ref = ?1) AND (?2 IS NULL OR address_digest = ?2)
             AND (?3 = 1 OR (${openInvitation("?4")}))
           ORDER BY created_at, id
           LIMIT ?5`,
          ref,
          addressDigest,
          includeEnded ? 1 : 0,
          ms(at),
          limit,
        );
        return rows.map(toInvitation);
      },
      async replaceToken(id, oldDigest, next) {
        // Atomic: one UPDATE that matches only the unended invitation with the old digest.
        const row = await one(
          `UPDATE identkit_invitations
           SET token_digest = ?3, expires_at = ?4, last_sent_at = ?5
           WHERE id = ?1 AND token_digest = ?2 AND accepted_at IS NULL AND ended_at IS NULL
           RETURNING id`,
          id,
          oldDigest,
          next.tokenDigest,
          ms(next.expiresAt),
          ms(next.lastSentAt),
        );
        return row !== null;
      },
      async accept(id, tokenDigest, accountId, at) {
        // Atomic: one UPDATE whose WHERE also reads the account status, so a disable runs
        // wholly before it (no match) or after it.
        const row = await one(
          `UPDATE identkit_invitations SET accepted_at = ?4, accepted_account_id = ?3
           WHERE id = ?1 AND token_digest = ?2 AND ${openInvitation("?4")}
             AND EXISTS (SELECT 1 FROM identkit_accounts WHERE id = ?3 AND status = 'active')
           RETURNING id`,
          id,
          tokenDigest,
          accountId,
          ms(at),
        );
        return row !== null;
      },
      async insertInvitedAccount(a, at, required) {
        // Atomic: one batch, which D1 runs as one transaction. The account insert and the
        // accept carry the same invitation guard, and the accept also needs the new account
        // row, so it changes nothing when the insert wrote nothing (a taken address returns no
        // row; it does not abort the batch). A concurrent end runs wholly before or after it.
        const guard = required
          ? `EXISTS (SELECT 1 FROM identkit_invitations WHERE email = ?2 AND id = ?10
               AND token_digest = ?11 AND ${openInvitation("?9")})`
          : `EXISTS (SELECT 1 FROM identkit_invitations WHERE email = ?2
               AND ${openInvitation("?9")})`;
        const values = [
          ...accountValues(a),
          ms(at),
          ...(required ? [required.id, required.tokenDigest] : []),
        ];
        const [inserted, accepted] = await db.batch([
          db
            .prepare(
              `INSERT INTO identkit_accounts (${ACCOUNT_INSERT_COLUMNS})
               SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8 WHERE ${guard}
               ON CONFLICT (email) DO NOTHING
               RETURNING id`,
            )
            .bind(...values),
          ...(required
            ? [
                db
                  .prepare(
                    `UPDATE identkit_invitations SET accepted_at = ?9, accepted_account_id = ?1
                     WHERE id = ?10 AND ${guard}
                       AND EXISTS (SELECT 1 FROM identkit_accounts WHERE id = ?1)
                     RETURNING ${INVITATION_COLUMNS}`,
                  )
                  .bind(...values),
              ]
            : []),
        ]);
        if (batchRows(inserted).length === 1) {
          if (!required) return { status: "inserted", invitation: null };
          const [row] = batchRows(accepted);
          if (!row) throw new Error("invited account inserted without its accept");
          return { status: "inserted", invitation: toInvitation(row) };
        }
        // The read after a miss only names the reason, in the order of the guards.
        const reason = await one(
          `SELECT ${guard} AS invited,
             EXISTS (SELECT 1 FROM identkit_accounts WHERE email = ?2) AS taken`,
          ...values,
        );
        if (reason?.["invited"] === 1 && reason["taken"] === 1) return { status: "email_taken" };
        return { status: required ? "unavailable" : "not_invited" };
      },
      async end(id, at, reason) {
        const row = await one(
          `UPDATE identkit_invitations SET ended_at = ?2, end_reason = ?3
           WHERE id = ?1 AND accepted_at IS NULL AND ended_at IS NULL
           RETURNING id`,
          id,
          ms(at),
          reason,
        );
        return row !== null;
      },
      async purge({ before, limit }) {
        // Bounded: one DELETE of at most `limit` invitations that match the rule.
        const rows = await all(
          `DELETE FROM identkit_invitations WHERE id IN (
             SELECT id FROM identkit_invitations
             WHERE accepted_at <= ?1 OR ended_at <= ?1 OR expires_at <= ?1
             LIMIT ?2
           )
           RETURNING id`,
          ms(before),
          limit,
        );
        return rows.length;
      },
    },
    windowCounts: {
      async reserve(keys) {
        // One upsert per key, in order, and no further key after a refusal. Each upsert is one
        // atomic statement whose WHERE sees the count of the call before, so no count passes
        // its max. A newer window replaces the stored one; an older one counts in the stored
        // window. Not one batch: a batch would count the later keys also after a refusal.
        for (const { key, windowStart, max } of keys) {
          const row = await one(
            `INSERT INTO identkit_window_counts (key, window_start, count)
             VALUES (?1, ?2, 1)
             ON CONFLICT (key) DO UPDATE SET
               window_start = MAX(window_start, excluded.window_start),
               count = CASE WHEN excluded.window_start > window_start THEN 1 ELSE count + 1 END
             WHERE excluded.window_start > window_start OR count < ?3
             RETURNING count`,
            key,
            ms(windowStart),
            max,
          );
          if (row === null) return { limitReached: key };
        }
        return "reserved";
      },
      async get(key) {
        const row = await one(
          "SELECT window_start, count FROM identkit_window_counts WHERE key = ?1",
          key,
        );
        return row
          ? { windowStart: date(row["window_start"]), count: integer(row["count"]) }
          : null;
      },
      async reset(key) {
        await run("DELETE FROM identkit_window_counts WHERE key = ?1", key);
      },
      async purge({ before, limit }) {
        // Bounded: one DELETE of at most `limit` keys that match the rule.
        const rows = await all(
          `DELETE FROM identkit_window_counts WHERE key IN (
             SELECT key FROM identkit_window_counts WHERE window_start < ?1 LIMIT ?2
           )
           RETURNING key`,
          ms(before),
          limit,
        );
        return rows.length;
      },
    },

    oauth: {
      async insertClient(c) {
        // Atomic: one INSERT that a tombstone of the id refuses; the primary key makes a second
        // insert of an id a no-op. The read after a miss only names the reason.
        const row = await one(
          `INSERT INTO identkit_oauth_clients (${OAUTH_CLIENT_COLUMNS})
           SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10
           WHERE NOT EXISTS (SELECT 1 FROM identkit_oauth_import_tombstones
                             WHERE kind = 'client' AND id = ?1)
           ON CONFLICT (id) DO NOTHING
           RETURNING id`,
          c.id,
          c.secretDigest,
          c.secretDigestAlgorithm,
          c.authMethod,
          JSON.stringify(c.grantTypes),
          JSON.stringify(c.redirectUris),
          c.name,
          c.source,
          ms(c.createdAt),
          msOrNull(c.lastUsedAt),
        );
        if (row) return "inserted";
        if (await one("SELECT id FROM identkit_oauth_clients WHERE id = ?1", c.id)) {
          return "id_taken";
        }
        const tombstone = await one(
          "SELECT id FROM identkit_oauth_import_tombstones WHERE kind = 'client' AND id = ?1",
          c.id,
        );
        return tombstone ? "revoked" : "id_taken";
      },
      async findClient(id) {
        const r = await one(
          `SELECT ${OAUTH_CLIENT_COLUMNS} FROM identkit_oauth_clients WHERE id = ?1`,
          id,
        );
        return r ? toOAuthClient(r) : null;
      },
      async markClientUsed(id, at, notAfter) {
        // Atomic: one UPDATE that matches only while the last use is old enough.
        const row = await one(
          `UPDATE identkit_oauth_clients SET last_used_at = ?2
           WHERE id = ?1 AND (last_used_at IS NULL OR last_used_at <= ?3)
           RETURNING id`,
          id,
          ms(at),
          ms(notAfter),
        );
        return row !== null;
      },
      async upgradeClientSecret(id, oldDigest, newDigest) {
        // Atomic: compare-and-set in one UPDATE on the expected digest.
        const row = await one(
          `UPDATE identkit_oauth_clients
           SET secret_digest = ?3, secret_digest_algorithm = 'hmac-sha256'
           WHERE id = ?1 AND secret_digest = ?2
           RETURNING id`,
          id,
          oldDigest,
          newDigest,
        );
        return row !== null;
      },
      async deleteClient(id, at) {
        // One batch, so no grant can come between the two deletes, and the tombstones go with
        // them. The foreign keys remove the grants' access tokens and the client's codes.
        const [, , grants, client] = await db.batch([
          db.prepare(tombstoneGrants("client_id = ?1", "?2")).bind(id, ms(at)),
          db.prepare(tombstoneClients("c.id = ?1", "?2")).bind(id, ms(at)),
          db
            .prepare(
              `DELETE FROM identkit_oauth_grants WHERE client_id = ?1
               RETURNING ${OAUTH_GRANT_COLUMNS}`,
            )
            .bind(id),
          db.prepare("DELETE FROM identkit_oauth_clients WHERE id = ?1 RETURNING id").bind(id),
        ]);
        return batchRows(client).length === 1 ? batchRows(grants).map(toOAuthGrant) : null;
      },
      async reserveRegistration({ keys, windowStart }) {
        // One upsert per key, in order, and no further key after a refusal. Each upsert is one
        // atomic statement whose WHERE sees the count of the call before, so no count passes
        // its max. Not one batch: a batch would count the later keys also after a refusal.
        for (const { key, max } of keys) {
          const row = await one(
            `INSERT INTO identkit_oauth_registration_counts (key, window_start, count)
             VALUES (?1, ?2, 1)
             ON CONFLICT (key, window_start)
             DO UPDATE SET count = count + 1 WHERE count < ?3
             RETURNING count`,
            key,
            ms(windowStart),
            max,
          );
          if (row === null) return { limitReached: key };
        }
        return "reserved";
      },
      async insertCode(code) {
        await run(
          `INSERT INTO identkit_oauth_codes (${OAUTH_CODE_COLUMNS})
           VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)`,
          code.digest,
          code.clientId,
          code.accountId,
          code.redirectUri,
          code.redirectUriExplicit ? 1 : 0,
          code.codeChallenge,
          code.resource,
          JSON.stringify(code.scopes),
          ms(code.createdAt),
          ms(code.expiresAt),
        );
      },
      async consumeCode(digest) {
        // Atomic: one DELETE ... RETURNING. Only the call that deletes the row gets it.
        const r = await one(
          `DELETE FROM identkit_oauth_codes WHERE digest = ?1 RETURNING ${OAUTH_CODE_COLUMNS}`,
          digest,
        );
        return r ? toOAuthCode(r) : null;
      },
      async endGrantByCode(codeDigest, at) {
        // Atomic: one batch, the tombstone and the DELETE ... RETURNING.
        const [, deleted] = await db.batch([
          db.prepare(tombstoneGrants("code_digest = ?1", "?2")).bind(codeDigest, ms(at)),
          db
            .prepare(
              `DELETE FROM identkit_oauth_grants WHERE code_digest = ?1
               RETURNING ${OAUTH_GRANT_COLUMNS}`,
            )
            .bind(codeDigest),
        ]);
        const [r] = batchRows(deleted);
        return r ? toOAuthGrant(r) : null;
      },
      async insertGrant(grant, firstAccessToken, limit) {
        // Atomic: one batch, which D1 runs as one transaction. Both writes carry the same
        // guard: the account is active and holds fewer than max live grants of other clients.
        // The delete changes no grant of another client, so the insert reads the same guard
        // state. The access token insert follows only a grant that exists. The read after a
        // miss only names the reason.
        const guard = `(SELECT status FROM identkit_accounts WHERE id = ?1) = 'active'
          AND (SELECT count(*) FROM identkit_oauth_grants
               WHERE account_id = ?1 AND client_id <> ?2 AND expires_at > ?3) < ?4`;
        const guardValues = [grant.accountId, grant.clientId, ms(limit.at), limit.maxOtherGrants];
        const [, deleted, inserted] = await db.batch([
          db
            .prepare(tombstoneGrants(`account_id = ?1 AND client_id = ?2 AND ${guard}`, "?3"))
            .bind(...guardValues),
          db
            .prepare(
              `DELETE FROM identkit_oauth_grants
               WHERE account_id = ?1 AND client_id = ?2 AND ${guard}
               RETURNING ${OAUTH_GRANT_COLUMNS}`,
            )
            .bind(...guardValues),
          db
            .prepare(
              `INSERT INTO identkit_oauth_grants (${OAUTH_GRANT_COLUMNS})
               SELECT ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20
               WHERE ${guard}
               RETURNING id`,
            )
            .bind(...guardValues, ...oauthGrantValues(grant)),
          db
            .prepare(
              `INSERT INTO identkit_oauth_access_tokens (${OAUTH_ACCESS_TOKEN_COLUMNS})
               SELECT ?1, ?2, ?3, ?4, ?5, ?6
               WHERE EXISTS (SELECT 1 FROM identkit_oauth_grants WHERE id = ?2)`,
            )
            .bind(...oauthAccessTokenValues(firstAccessToken)),
        ]);
        if (batchRows(inserted).length === 1) {
          const [replaced] = batchRows(deleted);
          return { status: "inserted", replaced: replaced ? toOAuthGrant(replaced) : null };
        }
        const account = await one(
          "SELECT status FROM identkit_accounts WHERE id = ?1",
          grant.accountId,
        );
        return account?.["status"] === "active"
          ? { status: "limit_reached" }
          : { status: "account_inactive" };
      },
      async importGrant(grant, limit) {
        // Atomic: one INSERT ... SELECT with the guard of `insertGrant`, which also requires
        // that the account holds no grant of this client and that no tombstone names the id; a
        // unique key makes it a no-op. The reads after a miss only name the reason.
        const row = await one(
          `INSERT INTO identkit_oauth_grants (${OAUTH_GRANT_COLUMNS})
           SELECT ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20
           WHERE (SELECT status FROM identkit_accounts WHERE id = ?1) = 'active'
             AND NOT EXISTS (SELECT 1 FROM identkit_oauth_grants
                             WHERE account_id = ?1 AND client_id = ?2)
             AND (SELECT count(*) FROM identkit_oauth_grants
                  WHERE account_id = ?1 AND client_id <> ?2 AND expires_at > ?3) < ?4
             AND NOT EXISTS (SELECT 1 FROM identkit_oauth_import_tombstones
                             WHERE kind = 'grant' AND id = ?5)
           ON CONFLICT DO NOTHING
           RETURNING id`,
          grant.accountId,
          grant.clientId,
          ms(limit.at),
          limit.maxOtherGrants,
          ...oauthGrantValues(grant),
        );
        if (row) return "inserted";
        if (await one("SELECT id FROM identkit_oauth_grants WHERE id = ?1", grant.id)) {
          return "id_taken";
        }
        const tombstone = await one(
          "SELECT id FROM identkit_oauth_import_tombstones WHERE kind = 'grant' AND id = ?1",
          grant.id,
        );
        if (tombstone) return "revoked";
        const account = await one(
          "SELECT status FROM identkit_accounts WHERE id = ?1",
          grant.accountId,
        );
        if (account?.["status"] !== "active") return "account_inactive";
        const taken = await one(
          "SELECT id FROM identkit_oauth_grants WHERE account_id = ?1 AND client_id = ?2",
          grant.accountId,
          grant.clientId,
        );
        return taken ? "account_client_taken" : "limit_reached";
      },
      async findGrantByRefreshRef(refDigest) {
        // One query: the grant and the status of its account.
        const r = await one(
          `SELECT ${OAUTH_GRANT_COLUMNS_G}, a.status AS account_status
           FROM identkit_oauth_grants g JOIN identkit_accounts a ON a.id = g.account_id
           WHERE g.refresh_ref_digest = ?1`,
          refDigest,
        );
        return r
          ? {
              grant: toOAuthGrant(r),
              accountStatus: oneOf(r["account_status"], ACCOUNT_STATUSES),
            }
          : null;
      },
      async findGrant(id) {
        const r = await one(
          `SELECT ${OAUTH_GRANT_COLUMNS_G}, a.status AS account_status
           FROM identkit_oauth_grants g JOIN identkit_accounts a ON a.id = g.account_id
           WHERE g.id = ?1`,
          id,
        );
        return r
          ? {
              grant: toOAuthGrant(r),
              accountStatus: oneOf(r["account_status"], ACCOUNT_STATUSES),
            }
          : null;
      },
      async rotateGrant(id, expectedGeneration, u, accessToken, pruneBefore) {
        // Atomic: one batch. (1) is the compare-and-set on the generation. (2) inserts the
        // access token only if (1) matched: the new refresh digest is random, so only this
        // rotation can have written it. The rotation won if (2) returned a row. (3) prunes.
        const [, insertedToken] = await db.batch([
          db
            .prepare(
              `UPDATE identkit_oauth_grants
               SET generation = ?3, refresh_ref_digest = ?4, refresh_digest = ?5,
                 refresh_digest_algorithm = ?6, previous_refresh_digest = ?7, refreshed_at = ?8,
                 refresh_expires_at = ?9
               WHERE id = ?1 AND generation = ?2`,
            )
            .bind(
              id,
              expectedGeneration,
              u.generation,
              u.refreshRefDigest,
              u.refreshDigest,
              u.refreshDigestAlgorithm,
              u.previousRefreshDigest,
              ms(u.refreshedAt),
              ms(u.refreshExpiresAt),
            ),
          db
            .prepare(
              `INSERT INTO identkit_oauth_access_tokens (${OAUTH_ACCESS_TOKEN_COLUMNS})
               SELECT ?1, ?2, ?3, ?4, ?5, ?6
               WHERE EXISTS (SELECT 1 FROM identkit_oauth_grants
                             WHERE id = ?2 AND generation = ?7 AND refresh_digest = ?8)
               RETURNING digest`,
            )
            .bind(...oauthAccessTokenValues(accessToken), u.generation, u.refreshDigest),
          db
            .prepare(
              `DELETE FROM identkit_oauth_access_tokens WHERE grant_id = ?1 AND expires_at <= ?2`,
            )
            .bind(id, ms(pruneBefore)),
        ]);
        return batchRows(insertedToken).length === 1;
      },
      async findAccessToken(digest) {
        // One query: the token, its grant and the status of the grant's account.
        const r = await one(
          `SELECT ${OAUTH_GRANT_COLUMNS_G}, t.digest AS token_digest,
             t.generation AS token_generation, t.scopes AS token_scopes,
             t.created_at AS token_created_at, t.expires_at AS token_expires_at,
             a.status AS account_status
           FROM identkit_oauth_access_tokens t
           JOIN identkit_oauth_grants g ON g.id = t.grant_id
           JOIN identkit_accounts a ON a.id = g.account_id
           WHERE t.digest = ?1`,
          digest,
        );
        if (!r) return null;
        const grant = toOAuthGrant(r);
        return {
          token: {
            digest: text(r["token_digest"]),
            grantId: grant.id,
            generation: integer(r["token_generation"]),
            scopes: stringList(r["token_scopes"]),
            createdAt: date(r["token_created_at"]),
            expiresAt: date(r["token_expires_at"]),
          },
          grant,
          accountStatus: oneOf(r["account_status"], ACCOUNT_STATUSES),
        };
      },
      async deleteGrant(id, match, at) {
        // Atomic: one batch, the tombstone and the DELETE ... RETURNING, scoped to the client or
        // the account.
        const column = "clientId" in match ? "client_id" : "account_id";
        const owner = "clientId" in match ? match.clientId : match.accountId;
        const [, deleted] = await db.batch([
          db.prepare(tombstoneGrants(`id = ?1 AND ${column} = ?2`, "?3")).bind(id, owner, ms(at)),
          db
            .prepare(
              `DELETE FROM identkit_oauth_grants WHERE id = ?1 AND ${column} = ?2
               RETURNING ${OAUTH_GRANT_COLUMNS}`,
            )
            .bind(id, owner),
        ]);
        const [r] = batchRows(deleted);
        return r ? toOAuthGrant(r) : null;
      },
      async deleteGrantsForAccount(accountId, at) {
        // One batch: the tombstones, the grants (their access tokens go by foreign key) and the
        // codes.
        const [, grants] = await db.batch([
          db.prepare(tombstoneGrants("account_id = ?1", "?2")).bind(accountId, ms(at)),
          db
            .prepare(
              `DELETE FROM identkit_oauth_grants WHERE account_id = ?1
               RETURNING ${OAUTH_GRANT_COLUMNS}`,
            )
            .bind(accountId),
          db.prepare("DELETE FROM identkit_oauth_codes WHERE account_id = ?1").bind(accountId),
        ]);
        return batchRows(grants).map(toOAuthGrant);
      },
      async listGrants(accountId, at) {
        const rows = await all(
          `SELECT ${OAUTH_GRANT_COLUMNS} FROM identkit_oauth_grants
           WHERE account_id = ?1 AND expires_at > ?2 ORDER BY created_at, id`,
          accountId,
          ms(at),
        );
        return rows.map(toOAuthGrant);
      },
      async purge({ at, unusedBefore, idleBefore, windowBefore }) {
        // One batch, which D1 runs as one transaction. A client delete checks in its own WHERE
        // that the client holds no live grant and no live code, so a grant created before the
        // batch keeps its client, and a grant insert after it fails on the missing client. Each
        // delete of grants or clients follows the tombstone insert with the same WHERE.
        const free = `NOT EXISTS (SELECT 1 FROM identkit_oauth_grants g
                                  WHERE g.client_id = c.id AND g.expires_at > ?1)
          AND NOT EXISTS (SELECT 1 FROM identkit_oauth_codes o
                          WHERE o.client_id = c.id AND o.expires_at > ?1)`;
        const unusedRule = `c.last_used_at IS NULL AND c.created_at < ?2 AND ${free}`;
        const idleRule = `c.last_used_at IS NOT NULL AND c.last_used_at < ?2 AND ${free}`;
        const [, grants, codes, tokens, , unused, , idle, windows] = await db.batch([
          db.prepare(tombstoneGrants("expires_at <= ?1", "?1")).bind(ms(at)),
          db
            .prepare(
              `DELETE FROM identkit_oauth_grants WHERE expires_at <= ?1
               RETURNING ${OAUTH_GRANT_COLUMNS}`,
            )
            .bind(ms(at)),
          db
            .prepare("DELETE FROM identkit_oauth_codes WHERE expires_at <= ?1 RETURNING digest")
            .bind(ms(at)),
          db
            .prepare(
              "DELETE FROM identkit_oauth_access_tokens WHERE expires_at <= ?1 RETURNING digest",
            )
            .bind(ms(at)),
          db.prepare(tombstoneClients(unusedRule, "?1")).bind(ms(at), ms(unusedBefore)),
          db
            .prepare(`DELETE FROM identkit_oauth_clients AS c WHERE ${unusedRule} RETURNING id`)
            .bind(ms(at), ms(unusedBefore)),
          db.prepare(tombstoneClients(idleRule, "?1")).bind(ms(at), ms(idleBefore)),
          db
            .prepare(`DELETE FROM identkit_oauth_clients AS c WHERE ${idleRule} RETURNING id`)
            .bind(ms(at), ms(idleBefore)),
          db
            .prepare(
              `DELETE FROM identkit_oauth_registration_counts WHERE window_start < ?1
               RETURNING key`,
            )
            .bind(ms(windowBefore)),
        ]);
        return {
          clients: [
            ...batchRows(unused).map((r) => ({ id: text(r["id"]), reason: "unused" as const })),
            ...batchRows(idle).map((r) => ({ id: text(r["id"]), reason: "idle" as const })),
          ],
          grants: batchRows(grants).map(toOAuthGrant),
          codes: batchRows(codes).length,
          accessTokens: batchRows(tokens).length,
          registrationWindows: batchRows(windows).length,
        };
      },
      async findImportTombstone(kind, id) {
        const r = await one(
          "SELECT ended_at FROM identkit_oauth_import_tombstones WHERE kind = ?1 AND id = ?2",
          kind,
          id,
        );
        return r ? date(r["ended_at"]) : null;
      },
      async rollBackImport(kind, id, at) {
        if (kind === "grant") {
          // One DELETE, no tombstone. The foreign key removes the grant's access tokens.
          const r = await one(
            "DELETE FROM identkit_oauth_grants WHERE id = ?1 AND source = 'import' RETURNING id",
            id,
          );
          return r === null ? null : [];
        }
        // One batch, as in `deleteClient`: the client gets no tombstone, its grants do. Every
        // statement matches only while the client is an imported one. The foreign keys remove
        // the grants' access tokens and the client's codes.
        const imported =
          "EXISTS (SELECT 1 FROM identkit_oauth_clients WHERE id = ?1 AND source = 'import')";
        const [, grants, client] = await db.batch([
          db.prepare(tombstoneGrants(`client_id = ?1 AND ${imported}`, "?2")).bind(id, ms(at)),
          db
            .prepare(
              `DELETE FROM identkit_oauth_grants WHERE client_id = ?1 AND ${imported}
               RETURNING ${OAUTH_GRANT_COLUMNS}`,
            )
            .bind(id),
          db
            .prepare(
              "DELETE FROM identkit_oauth_clients WHERE id = ?1 AND source = 'import' RETURNING id",
            )
            .bind(id),
        ]);
        return batchRows(client).length === 1 ? batchRows(grants).map(toOAuthGrant) : null;
      },
    },
  };

  // Atomic: one UPDATE that matches only a verification in the expected state.
  async function finish(
    id: string,
    from: "pending" | "processing",
    u: Pick<
      VerificationRecord,
      "status" | "assuranceLevel" | "evidenceReference" | "failureReason" | "completedAt"
    >,
  ): Promise<boolean> {
    const row = await one(
      `UPDATE identkit_verifications
       SET status = ?3, assurance_level = ?4, evidence_reference = ?5, failure_reason = ?6,
         completed_at = ?7
       WHERE id = ?1 AND status = ?2
       RETURNING id`,
      id,
      from,
      u.status,
      u.assuranceLevel,
      u.evidenceReference,
      u.failureReason,
      msOrNull(u.completedAt),
    );
    return row !== null;
  }
}
