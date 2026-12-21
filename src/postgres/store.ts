import {
  sql,
  type ExpressionBuilder,
  type Kysely,
  type Selectable,
  type Transaction,
} from "kysely";
import { addSeconds } from "../clock.js";
import { knownAuthMethods } from "../storage/auth-methods.js";
import { summarizeRecoveryCodes } from "../storage/recovery-code-summary.js";
import { applyThrottle } from "../storage/throttle-logic.js";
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
  OAuthImportTombstoneKind,
  OidcLinkRecord,
  OtpFlowRecord,
  SessionRecord,
  TotpFactorRecord,
  VerificationRecord,
} from "../storage/types.js";
import type { IdentkitDatabase } from "./schema.js";

type Row<T extends keyof IdentkitDatabase> = Selectable<IdentkitDatabase[T]>;

const UNIQUE_VIOLATION = "23505";
/** Ids per statement in `oauth.purge` and in a tombstone insert. */
const PURGE_CHUNK = 1000;
/** serialization_failure and deadlock_detected. */
const LOST_RACE = new Set(["40001", "40P01"]);

function sqlState(error: unknown): unknown {
  return typeof error === "object" && error !== null && "code" in error
    ? Reflect.get(error, "code")
    : undefined;
}

function isUniqueViolation(error: unknown): boolean {
  return sqlState(error) === UNIQUE_VIOLATION;
}

function isLostRace(error: unknown): boolean {
  const code = sqlState(error);
  return typeof code === "string" && LOST_RACE.has(code);
}

/**
 * Locks the client row FOR KEY SHARE inside a grant insert or import, right after the account
 * lock and before any grant row is touched. The foreign key check of the grant insert takes the
 * same lock, but only at the insert: by then a replacing insert holds the row lock of the grant it
 * deleted, and `deleteClient` (client FOR UPDATE, then the client's grants) could wait on it in
 * a cycle. Throws, as the foreign key would, if the client does not exist.
 */
async function lockClientForGrant(
  trx: Transaction<IdentkitDatabase>,
  clientId: string,
): Promise<void> {
  const client = await trx
    .selectFrom("identkit_oauth_clients")
    .select("id")
    .where("id", "=", clientId)
    .forKeyShare()
    .executeTakeFirst();
  if (!client) throw new Error("oauth grant references a missing client");
}

/** An expression builder over `identkit_oauth_clients as c`. */
type ClientsAsC = ExpressionBuilder<
  IdentkitDatabase & { c: IdentkitDatabase["identkit_oauth_clients"] },
  "c"
>;

/**
 * The purge rule for a client: past its date rule (never used and created before
 * `unusedBefore`, or last used before `idleBefore`), and holding no live grant and no live code.
 */
function purgeable(eb: ClientsAsC, b: { at: Date; unusedBefore: Date; idleBefore: Date }) {
  return eb.and([
    eb.or([
      eb.and([eb("c.last_used_at", "is", null), eb("c.created_at", "<", b.unusedBefore)]),
      eb.and([eb("c.last_used_at", "is not", null), eb("c.last_used_at", "<", b.idleBefore)]),
    ]),
    eb.not(
      eb.exists(
        eb
          .selectFrom("identkit_oauth_grants as g")
          .select("g.id")
          .whereRef("g.client_id", "=", "c.id")
          .where("g.expires_at", ">", b.at),
      ),
    ),
    eb.not(
      eb.exists(
        eb
          .selectFrom("identkit_oauth_codes as o")
          .select("o.digest")
          .whereRef("o.client_id", "=", "c.id")
          .where("o.expires_at", ">", b.at),
      ),
    ),
  ]);
}

/** Thrown inside a transaction to roll back an insert that a tombstone refuses. */
class RefusedByTombstone extends Error {}

/**
 * Writes the import tombstones of the deleted rows whose source is `import`, in the transaction
 * of their delete.
 */
async function writeTombstones(
  trx: Transaction<IdentkitDatabase>,
  kind: OAuthImportTombstoneKind,
  deleted: readonly { id: string; source: string }[],
  at: Date,
): Promise<void> {
  const ids = deleted.filter((row) => row.source === "import").map((row) => row.id);
  for (let i = 0; i < ids.length; i += PURGE_CHUNK) {
    await trx
      .insertInto("identkit_oauth_import_tombstones")
      .values(ids.slice(i, i + PURGE_CHUNK).map((id) => ({ kind, id, ended_at: at })))
      .onConflict((oc) => oc.columns(["kind", "id"]).doNothing())
      .execute();
  }
}

/**
 * True if a tombstone names the id. Called after the insert of the id, in its READ COMMITTED
 * transaction: a new statement, so it sees a tombstone that a concurrent delete of the same id
 * committed while the insert waited on that row.
 */
async function hasTombstone(
  trx: Transaction<IdentkitDatabase>,
  kind: OAuthImportTombstoneKind,
  id: string,
): Promise<boolean> {
  const row = await trx
    .selectFrom("identkit_oauth_import_tombstones")
    .select("id")
    .where("kind", "=", kind)
    .where("id", "=", id)
    .executeTakeFirst();
  return row !== undefined;
}

/** Checks a value read from the database against the allowed set. */
function oneOf<const T extends string>(value: string, allowed: readonly T[]): T {
  const found = allowed.find((candidate) => candidate === value);
  if (found === undefined) throw new Error(`unexpected value in database: ${value}`);
  return found;
}

function oneOfOrNull<const T extends string>(
  value: string | null,
  allowed: readonly T[],
): T | null {
  return value === null ? null : oneOf(value, allowed);
}

const LEVELS = ["low", "substantial", "high"] as const;
const OIDC_PROVIDERS = ["microsoft", "google", "oidc"] as const;
const OIDC_LINK_SOURCES = ["sign_in", "import"] as const;
const STEP_UP_METHODS = ["email_otp", "passkey", "totp"] as const;
const API_TOKEN_ALGORITHMS = ["hmac-sha256", "sha256"] as const;
const API_TOKEN_SOURCES = ["created", "import"] as const;
const OAUTH_ALGORITHMS = ["hmac-sha256", "sha256"] as const;
const OAUTH_AUTH_METHODS = ["none", "client_secret_basic", "client_secret_post"] as const;
const OAUTH_CLIENT_SOURCES = ["dynamic", "import"] as const;
const OAUTH_GRANT_SOURCES = ["created", "import"] as const;
const ACCOUNT_STATUSES = ["active", "disabled"] as const;

const toAccount = (r: Row<"identkit_accounts">): AccountRecord => ({
  id: r.id,
  email: r.email,
  webauthnUserId: r.webauthn_user_id,
  status: oneOf(r.status, ["active", "disabled"]),
  createdAt: r.created_at,
  personKeyDigest: r.person_key_digest,
  assuranceLevel: oneOfOrNull(r.assurance_level, LEVELS),
  identityVerifiedAt: r.identity_verified_at,
});

/** The row of an account insert; `accounts.insert` and `insertInvitedAccount` share it. */
const accountRow = (a: AccountRecord) => ({
  id: a.id,
  email: a.email,
  webauthn_user_id: a.webauthnUserId,
  status: a.status,
  created_at: a.createdAt,
  person_key_digest: a.personKeyDigest,
  assurance_level: a.assuranceLevel,
  identity_verified_at: a.identityVerifiedAt,
});

const OTP_PURPOSES = ["sign_in", "step_up", "sign_in_link"] as const;

const toFlow = (r: Row<"identkit_otp_flows">): OtpFlowRecord => ({
  id: r.id,
  purpose: oneOf(r.purpose, OTP_PURPOSES),
  email: r.email,
  addressDigest: r.address_digest,
  sessionId: r.session_id,
  clientDigest: r.client_digest,
  codeDigest: r.code_digest,
  createdAt: r.created_at,
  expiresAt: r.expires_at,
  attempts: r.attempts,
  maxAttempts: r.max_attempts,
  consumedAt: r.consumed_at,
  supersededAt: r.superseded_at,
});

const SESSION_KINDS = ["interactive", "device"] as const;
const DEVICE_KEY_ALGORITHMS = ["ES256", "EdDSA"] as const;

function toDeviceBinding(r: Row<"identkit_sessions">): DeviceBindingRecord {
  if (r.device_id === null || r.chain_started_at === null) {
    throw new Error("unexpected value in database: device session without device id");
  }
  return {
    id: r.device_id,
    name: r.device_name,
    platform: r.device_platform,
    publicKey: r.device_public_key,
    keyAlgorithm: oneOfOrNull(r.device_key_algorithm, DEVICE_KEY_ALGORITHMS),
    chainStartedAt: r.chain_started_at,
    previousTokenDigest: r.previous_token_digest,
    tokenUsedAt: r.token_used_at,
    refreshedAt: r.refreshed_at,
  };
}

const toSession = (r: Row<"identkit_sessions">): SessionRecord => ({
  ...toSessionBase(r),
  kind: oneOf(r.kind, SESSION_KINDS),
  device: r.kind === "device" ? toDeviceBinding(r) : null,
});

const toSessionBase = (r: Row<"identkit_sessions">): SessionRecord => ({
  id: r.id,
  accountId: r.account_id,
  tokenDigest: r.token_digest,
  state: oneOf(r.state, ["pending_second_factor", "complete"]),
  // Unknown methods, written by a later release, are dropped: fewer methods, never more rights.
  authMethods: knownAuthMethods(r.auth_methods),
  createdAt: r.created_at,
  lastSeenAt: r.last_seen_at,
  absoluteExpiresAt: r.absolute_expires_at,
  stepUp:
    r.step_up_method && r.step_up_at
      ? { method: oneOf(r.step_up_method, STEP_UP_METHODS), at: r.step_up_at }
      : null,
  revokedAt: r.revoked_at,
  revokeReason: r.revoke_reason,
});

const toCredential = (r: Row<"identkit_credentials">): CredentialRecord => ({
  id: r.id,
  accountId: r.account_id,
  publicKey: new Uint8Array(r.public_key),
  counter: Number(r.counter),
  transports: r.transports,
  deviceType: oneOf(r.device_type, ["singleDevice", "multiDevice"]),
  backedUp: r.backed_up,
  createdAt: r.created_at,
  lastUsedAt: r.last_used_at,
  activatedAt: r.activated_at,
});

const toChallenge = (r: Row<"identkit_challenges">): ChallengeRecord => ({
  id: r.id,
  challengeDigest: r.challenge_digest,
  purpose: oneOf(r.purpose, [
    "registration",
    "sign_in",
    "second_factor",
    "step_up",
    "approval",
    "approval_code",
    "device_proof",
  ]),
  accountId: r.account_id,
  sessionId: r.session_id,
  enrollmentTokenDigest: r.enrollment_token_digest,
  payloadHash: r.payload_hash,
  nonce: r.nonce,
  createdAt: r.created_at,
  expiresAt: r.expires_at,
});

function toDigits(value: number): 6 | 8 {
  if (value === 6 || value === 8) return value;
  throw new Error(`unexpected value in database: ${value}`);
}

const toTotpFactor = (r: Row<"identkit_totp_factors">): TotpFactorRecord => ({
  id: r.id,
  accountId: r.account_id,
  sealedSecret: r.sealed_secret,
  algorithm: oneOf(r.algorithm, ["SHA1", "SHA256", "SHA512"]),
  digits: toDigits(r.digits),
  createdAt: r.created_at,
  enrolmentSessionId: r.enrolment_session_id,
  activatedAt: r.activated_at,
  lastUsedStep: r.last_used_step === null ? null : Number(r.last_used_step),
  lastUsedAt: r.last_used_at,
});

const toEnrollmentToken = (r: Row<"identkit_enrollment_tokens">): EnrollmentTokenRecord => ({
  tokenDigest: r.token_digest,
  accountId: r.account_id,
  createdAt: r.created_at,
  expiresAt: r.expires_at,
  consumedAt: r.consumed_at,
  revokedAt: r.revoked_at,
});

const toVerification = (r: Row<"identkit_verifications">): VerificationRecord => ({
  id: r.id,
  accountId: r.account_id,
  vendorReference: r.vendor_reference,
  status: oneOf(r.status, ["pending", "processing", "verified", "failed", "expired", "conflict"]),
  assuranceLevel: oneOfOrNull(r.assurance_level, LEVELS),
  evidenceReference: r.evidence_reference,
  failureReason: r.failure_reason,
  createdAt: r.created_at,
  expiresAt: r.expires_at,
  completedAt: r.completed_at,
});

const toOidcLink = (r: Row<"identkit_oidc_links">): OidcLinkRecord => ({
  id: r.id,
  accountId: r.account_id,
  linkKey: r.link_key,
  provider: oneOf(r.provider, OIDC_PROVIDERS),
  issuer: r.issuer,
  subject: r.subject,
  tenantId: r.tenant_id,
  source: oneOf(r.source, OIDC_LINK_SOURCES),
  createdAt: r.created_at,
});

const toApiToken = (r: Row<"identkit_api_tokens">): ApiTokenRecord => ({
  id: r.id,
  accountId: r.account_id,
  name: r.name,
  scopes: [...r.scopes],
  digest: r.digest,
  digestAlgorithm: oneOf(r.digest_algorithm, API_TOKEN_ALGORITHMS),
  source: oneOf(r.source, API_TOKEN_SOURCES),
  createdAt: r.created_at,
  expiresAt: r.expires_at,
  lastUsedAt: r.last_used_at,
  revokedAt: r.revoked_at,
  revokeReason: r.revoke_reason,
});

const AGENT_ALGORITHMS = ["hmac-sha256", "sha256"] as const;
const INVITATION_END_REASONS = ["revoked", "account_disabled", "replaced"] as const;

const toInvitation = (r: Row<"identkit_invitations">): InvitationRecord => ({
  id: r.id,
  email: r.email,
  addressDigest: r.address_digest,
  displayName: r.display_name,
  ref: r.ref,
  tokenDigest: r.token_digest,
  createdAt: r.created_at,
  expiresAt: r.expires_at,
  lastSentAt: r.last_sent_at,
  acceptedAt: r.accepted_at,
  acceptedAccountId: r.accepted_account_id,
  endedAt: r.ended_at,
  endReason: oneOfOrNull(r.end_reason, INVITATION_END_REASONS),
});

/** Thrown inside a transaction to roll back an invited-account insert whose accept failed. */
class InvitationNotOpen extends Error {}

const AGENT_SOURCES = ["created", "import"] as const;

const toAgent = (r: Row<"identkit_agents">): AgentRecord => ({
  id: r.id,
  accountId: r.account_id,
  name: r.name,
  scopes: [...r.scopes],
  ref: r.ref,
  digest: r.token_digest,
  digestAlgorithm: oneOf(r.digest_algorithm, AGENT_ALGORITHMS),
  source: oneOf(r.source, AGENT_SOURCES),
  createdBySessionId: r.created_by_session_id,
  createdAt: r.created_at,
  expiresAt: r.expires_at,
  lastUsedAt: r.last_used_at,
  revokedAt: r.revoked_at,
  revokeReason: r.revoke_reason,
});

const toOAuthClient = (r: Row<"identkit_oauth_clients">): OAuthClientRecord => ({
  id: r.id,
  secretDigest: r.secret_digest,
  secretDigestAlgorithm: oneOfOrNull(r.secret_digest_algorithm, OAUTH_ALGORITHMS),
  authMethod: oneOf(r.auth_method, OAUTH_AUTH_METHODS),
  grantTypes: [...r.grant_types],
  redirectUris: [...r.redirect_uris],
  name: r.name,
  source: oneOf(r.source, OAUTH_CLIENT_SOURCES),
  createdAt: r.created_at,
  lastUsedAt: r.last_used_at,
});

const toOAuthGrant = (r: Row<"identkit_oauth_grants">): OAuthGrantRecord => ({
  id: r.id,
  accountId: r.account_id,
  clientId: r.client_id,
  scopes: [...r.scopes],
  resource: r.resource,
  createdAt: r.created_at,
  expiresAt: r.expires_at,
  generation: r.generation,
  refreshRefDigest: r.refresh_ref_digest,
  refreshDigest: r.refresh_digest,
  refreshDigestAlgorithm: oneOfOrNull(r.refresh_digest_algorithm, OAUTH_ALGORITHMS),
  previousRefreshDigest: r.previous_refresh_digest,
  refreshedAt: r.refreshed_at,
  refreshExpiresAt: r.refresh_expires_at,
  codeDigest: r.code_digest,
  source: oneOf(r.source, OAUTH_GRANT_SOURCES),
});

const toOAuthCode = (r: Row<"identkit_oauth_codes">): OAuthCodeRecord => ({
  digest: r.digest,
  clientId: r.client_id,
  accountId: r.account_id,
  redirectUri: r.redirect_uri,
  redirectUriExplicit: r.redirect_uri_explicit,
  codeChallenge: r.code_challenge,
  resource: r.resource,
  scopes: [...r.scopes],
  createdAt: r.created_at,
  expiresAt: r.expires_at,
});

const oauthGrantRow = (g: OAuthGrantRecord) => ({
  id: g.id,
  account_id: g.accountId,
  client_id: g.clientId,
  scopes: g.scopes,
  resource: g.resource,
  created_at: g.createdAt,
  expires_at: g.expiresAt,
  generation: g.generation,
  refresh_ref_digest: g.refreshRefDigest,
  refresh_digest: g.refreshDigest,
  refresh_digest_algorithm: g.refreshDigestAlgorithm,
  previous_refresh_digest: g.previousRefreshDigest,
  refreshed_at: g.refreshedAt,
  refresh_expires_at: g.refreshExpiresAt,
  code_digest: g.codeDigest,
  source: g.source,
});

const oauthAccessTokenRow = (t: OAuthAccessTokenRecord) => ({
  digest: t.digest,
  grant_id: t.grantId,
  generation: t.generation,
  scopes: t.scopes,
  created_at: t.createdAt,
  expires_at: t.expiresAt,
});

/**
 * Deletes the client with its grants and codes, and returns the grants, or null. Imported grants
 * get their tombstones. The client gets one too, unless this rolls back its import (`rollBack`):
 * then it matches only an imported client and writes no tombstone for it.
 */
async function endClient(
  db: Kysely<IdentkitDatabase>,
  id: string,
  at: Date,
  rollBack: boolean,
): Promise<OAuthGrantRecord[] | null> {
  return db
    .transaction()
    .setIsolationLevel("read committed")
    .execute(async (trx) => {
      // The row lock first: a concurrent grant insert or import takes a key share lock on the
      // client before it touches any grant row, so it waits here, then fails on the deleted
      // client. Without this lock, the client delete could cascade a grant committed after the
      // grant delete below. Both sides lock the client before any grant row, so they never wait
      // on each other in a cycle (a replacing insert holds the row lock of the grant it deletes).
      let lock = trx
        .selectFrom("identkit_oauth_clients")
        .select(["id", "source"])
        .where("id", "=", id);
      if (rollBack) lock = lock.where("source", "=", "import");
      const client = await lock.forUpdate().executeTakeFirst();
      if (!client) return null;
      const grants = await trx
        .deleteFrom("identkit_oauth_grants")
        .where("client_id", "=", id)
        .returningAll()
        .execute();
      // The foreign keys remove the grants' access tokens and the client's codes.
      await trx.deleteFrom("identkit_oauth_clients").where("id", "=", id).execute();
      await writeTombstones(trx, "grant", grants, at);
      if (!rollBack) await writeTombstones(trx, "client", [client], at);
      return grants.map(toOAuthGrant);
    });
}

/**
 * PostgreSQL store. Pass a Kysely instance with a PostgreSQL dialect; apply the migrations
 * first (`migrateIdentkit` or the files in `migrations/`). Each guarded method is one
 * conditional statement or one transaction with a row lock.
 */
export function createPostgresStore(db: Kysely<IdentkitDatabase>): IdentkitStore {
  return {
    accounts: {
      async insert(a) {
        const row = await db
          .insertInto("identkit_accounts")
          .values(accountRow(a))
          .onConflict((oc) => oc.column("email").doNothing())
          .returning("id")
          .executeTakeFirst();
        return row ? "inserted" : "email_taken";
      },
      async findById(id) {
        const r = await db
          .selectFrom("identkit_accounts")
          .selectAll()
          .where("id", "=", id)
          .executeTakeFirst();
        return r ? toAccount(r) : null;
      },
      async findByEmail(email) {
        const r = await db
          .selectFrom("identkit_accounts")
          .selectAll()
          .where("email", "=", email)
          .executeTakeFirst();
        return r ? toAccount(r) : null;
      },
      async setStatus(id, status) {
        await db.updateTable("identkit_accounts").set({ status }).where("id", "=", id).execute();
      },
      async linkPerson(id, digest, level, at) {
        try {
          const updated = await db
            .updateTable("identkit_accounts")
            .set({ person_key_digest: digest, assurance_level: level, identity_verified_at: at })
            .where("id", "=", id)
            .where("person_key_digest", "is", null)
            .returning("id")
            .executeTakeFirst();
          if (updated) return "linked";
        } catch (error) {
          if (isUniqueViolation(error)) return "person_linked_elsewhere";
          throw error;
        }
        const account = await db
          .selectFrom("identkit_accounts")
          .select("person_key_digest")
          .where("id", "=", id)
          .executeTakeFirst();
        if (!account) throw new Error("account not found");
        return account.person_key_digest === digest ? "already_linked" : "account_has_other_person";
      },
    },

    otp: {
      async claimSendSlot(gateKey, at, cooldownSeconds) {
        const claimed = await sql<{ last_sent_at: Date }>`
          INSERT INTO identkit_otp_send_gates (gate_key, last_sent_at)
          VALUES (${gateKey}, ${at})
          ON CONFLICT (gate_key) DO UPDATE SET last_sent_at = EXCLUDED.last_sent_at
          WHERE identkit_otp_send_gates.last_sent_at <= ${addSeconds(at, -cooldownSeconds)}
          RETURNING last_sent_at`.execute(db);
        if (claimed.rows.length > 0) {
          return { claimed: true, nextAllowedAt: addSeconds(at, cooldownSeconds) };
        }
        const row = await db
          .selectFrom("identkit_otp_send_gates")
          .select("last_sent_at")
          .where("gate_key", "=", gateKey)
          .executeTakeFirstOrThrow();
        return { claimed: false, nextAllowedAt: addSeconds(row.last_sent_at, cooldownSeconds) };
      },
      async supersedeOpen({ addressDigest, purpose, clientDigest }, at) {
        // The open-flow index finds the few open flows of the address; the client filters them.
        await db
          .updateTable("identkit_otp_flows")
          .set({ superseded_at: at })
          .where("address_digest", "=", addressDigest)
          .where("purpose", "=", purpose)
          .where("client_digest", clientDigest === null ? "is" : "=", clientDigest)
          .where("consumed_at", "is", null)
          .where("superseded_at", "is", null)
          .execute();
      },
      async insert(f) {
        await db
          .insertInto("identkit_otp_flows")
          .values({
            id: f.id,
            purpose: f.purpose,
            email: f.email,
            address_digest: f.addressDigest,
            session_id: f.sessionId,
            client_digest: f.clientDigest,
            code_digest: f.codeDigest,
            created_at: f.createdAt,
            expires_at: f.expiresAt,
            attempts: f.attempts,
            max_attempts: f.maxAttempts,
            consumed_at: f.consumedAt,
            superseded_at: f.supersededAt,
          })
          .execute();
      },
      async findById(id) {
        const r = await db
          .selectFrom("identkit_otp_flows")
          .selectAll()
          .where("id", "=", id)
          .executeTakeFirst();
        return r ? toFlow(r) : null;
      },
      async reserveAttempt(id, at) {
        const reserved = await db
          .updateTable("identkit_otp_flows")
          .set((eb) => ({ attempts: eb("attempts", "+", 1) }))
          .where("id", "=", id)
          .where("consumed_at", "is", null)
          .where("superseded_at", "is", null)
          .where("expires_at", ">", at)
          .where((eb) => eb("attempts", "<", eb.ref("max_attempts")))
          .returning("attempts")
          .executeTakeFirst();
        if (reserved) return { status: "reserved", attempts: reserved.attempts };
        const flow = await db
          .selectFrom("identkit_otp_flows")
          .selectAll()
          .where("id", "=", id)
          .executeTakeFirst();
        if (
          flow &&
          flow.consumed_at === null &&
          flow.superseded_at === null &&
          flow.expires_at.getTime() > at.getTime() &&
          flow.attempts >= flow.max_attempts
        ) {
          return { status: "exhausted" };
        }
        return { status: "unavailable" };
      },
      async consume(id, at) {
        const row = await db
          .updateTable("identkit_otp_flows")
          .set({ consumed_at: at })
          .where("id", "=", id)
          .where("consumed_at", "is", null)
          .where("superseded_at", "is", null)
          .where("expires_at", ">", at)
          .returning("id")
          .executeTakeFirst();
        return row !== undefined;
      },
      async purge({ before, limit }) {
        // Bounded: the ids first, then one DELETE that checks the rule again.
        const flows = await db
          .deleteFrom("identkit_otp_flows")
          .where("id", "in", (eb) =>
            eb
              .selectFrom("identkit_otp_flows")
              .select("id")
              .where("expires_at", "<", before)
              .limit(limit),
          )
          .where("expires_at", "<", before)
          .executeTakeFirst();
        const gates = await db
          .deleteFrom("identkit_otp_send_gates")
          .where("gate_key", "in", (eb) =>
            eb
              .selectFrom("identkit_otp_send_gates")
              .select("gate_key")
              .where("last_sent_at", "<", before)
              .limit(limit),
          )
          .where("last_sent_at", "<", before)
          .executeTakeFirst();
        return { flows: Number(flows.numDeletedRows), sendGates: Number(gates.numDeletedRows) };
      },
    },

    throttle: {
      async reserve(key, at, rule) {
        return db.transaction().execute(async (trx) => {
          // The no-op update makes the upsert return the row and hold its lock until commit,
          // also when a concurrent reset deleted it in between. The read, the decision and the
          // write below all run under that lock, so parallel attempts count one after another.
          const row = await trx
            .insertInto("identkit_throttles")
            .values({
              key,
              window_start: at,
              attempts: 0,
              locked_until: null,
              lock_count: 0,
              consecutive_failures: 0,
            })
            .onConflict((oc) =>
              oc.column("key").doUpdateSet((eb) => ({ key: eb.ref("excluded.key") })),
            )
            .returningAll()
            .executeTakeFirstOrThrow();
          const { next, result } = applyThrottle(
            {
              windowStart: row.window_start,
              attempts: row.attempts,
              lockedUntil: row.locked_until,
              lockCount: row.lock_count,
              consecutiveFailures: row.consecutive_failures,
            },
            at,
            rule,
          );
          await trx
            .updateTable("identkit_throttles")
            .set({
              window_start: next.windowStart,
              attempts: next.attempts,
              locked_until: next.lockedUntil,
              lock_count: next.lockCount,
              consecutive_failures: next.consecutiveFailures,
            })
            .where("key", "=", key)
            .execute();
          return result;
        });
      },
      async peek(key, at) {
        const row = await db
          .selectFrom("identkit_throttles")
          .select("locked_until")
          .where("key", "=", key)
          .executeTakeFirst();
        return row?.locked_until && at.getTime() < row.locked_until.getTime()
          ? row.locked_until
          : null;
      },
      async reset(key) {
        await db.deleteFrom("identkit_throttles").where("key", "=", key).execute();
      },
      async resetPrefix(prefix) {
        // starts_with compares characters; a range or LIKE on the key would follow the
        // database collation or need an escape. An unlock is rare, so a scan is fine.
        await sql`DELETE FROM identkit_throttles WHERE starts_with(key, ${prefix})`.execute(db);
      },
      async purge({ prefix, before, limit }) {
        // Bounded: the keys first, then one DELETE that checks the rule again, so a row that
        // locked in between stays.
        const result = await db
          .deleteFrom("identkit_throttles")
          .where("key", "in", (eb) =>
            eb
              .selectFrom("identkit_throttles")
              .select("key")
              .where(sql<boolean>`starts_with(key, ${prefix})`)
              .where("window_start", "<", before)
              .where((w) => w.or([w("locked_until", "is", null), w("locked_until", "<", before)]))
              .limit(limit),
          )
          .where("window_start", "<", before)
          .where((w) => w.or([w("locked_until", "is", null), w("locked_until", "<", before)]))
          .executeTakeFirst();
        return Number(result.numDeletedRows);
      },
    },

    sessions: {
      async insert(s) {
        await db
          .insertInto("identkit_sessions")
          .values({
            id: s.id,
            account_id: s.accountId,
            token_digest: s.tokenDigest,
            state: s.state,
            auth_methods: s.authMethods,
            created_at: s.createdAt,
            last_seen_at: s.lastSeenAt,
            absolute_expires_at: s.absoluteExpiresAt,
            step_up_method: s.stepUp?.method ?? null,
            step_up_at: s.stepUp?.at ?? null,
            revoked_at: s.revokedAt,
            revoke_reason: s.revokeReason,
          })
          .execute();
      },
      async findByTokenDigest(digest) {
        const r = await db
          .selectFrom("identkit_sessions")
          .selectAll()
          .where("token_digest", "=", digest)
          .executeTakeFirst();
        return r ? toSession(r) : null;
      },
      async findById(id) {
        const r = await db
          .selectFrom("identkit_sessions")
          .selectAll()
          .where("id", "=", id)
          .executeTakeFirst();
        return r ? toSession(r) : null;
      },
      async touch(id, at) {
        await db
          .updateTable("identkit_sessions")
          .set({ last_seen_at: at })
          .where("id", "=", id)
          .where("revoked_at", "is", null)
          .where("last_seen_at", "<", at)
          .execute();
      },
      async rotate(id, oldDigest, newDigest, u) {
        const row = await db
          .updateTable("identkit_sessions")
          .set({
            token_digest: newDigest,
            state: u.state,
            auth_methods: u.authMethods,
            step_up_method: u.stepUp?.method ?? null,
            step_up_at: u.stepUp?.at ?? null,
            last_seen_at: u.lastSeenAt,
            absolute_expires_at: u.absoluteExpiresAt,
          })
          .where("id", "=", id)
          .where("token_digest", "=", oldDigest)
          .where("revoked_at", "is", null)
          .returning("id")
          .executeTakeFirst();
        return row !== undefined;
      },
      async revoke(id, at, reason) {
        const row = await db
          .updateTable("identkit_sessions")
          .set({ revoked_at: at, revoke_reason: reason })
          .where("id", "=", id)
          .where("revoked_at", "is", null)
          .returning("id")
          .executeTakeFirst();
        return row !== undefined;
      },
      async revokeAllForAccount(accountId, at, reason, exceptId, options) {
        let query = db
          .updateTable("identkit_sessions")
          .set({ revoked_at: at, revoke_reason: reason })
          .where("account_id", "=", accountId)
          .where("revoked_at", "is", null);
        if (exceptId !== undefined) query = query.where("id", "!=", exceptId);
        const kinds = options?.kinds;
        if (kinds !== undefined) {
          if (kinds.length === 0) return [];
          query = query.where("kind", "in", [...kinds]);
        }
        const rows = await query.returning("id").execute();
        return rows.map((r) => r.id);
      },
    },

    deviceSessions: {
      async insert(s, options) {
        const device = s.device;
        if (s.kind !== "device" || !device) {
          throw new Error("deviceSessions.insert needs a device session");
        }
        // Live as the contract defines it: not revoked, not past the end, not idle.
        const live = (eb: ExpressionBuilder<IdentkitDatabase, "identkit_sessions">) =>
          eb.and([
            eb("kind", "=", "device"),
            eb("revoked_at", "is", null),
            eb("absolute_expires_at", ">", options.at),
            ...(options.idleSince === null ? [] : [eb("last_seen_at", ">", options.idleSince)]),
          ]);
        try {
          // READ COMMITTED whatever the database default, for the reason given at `oidcLinks`.
          return await db
            .transaction()
            .setIsolationLevel("read committed")
            .execute(async (trx) => {
              // The account row lock serializes device session inserts for one account, so the
              // count, the replacement and the insert cannot interleave with another one's.
              // FOR NO KEY UPDATE, as at `apiTokens.insert`.
              const account = await trx
                .selectFrom("identkit_accounts")
                .select("status")
                .where("id", "=", s.accountId)
                .forNoKeyUpdate()
                .executeTakeFirst();
              if (!account || account.status !== "active") {
                return { status: "account_inactive" } as const;
              }
              const { others } = await trx
                .selectFrom("identkit_sessions")
                .select((eb) => eb.fn.countAll<string>().as("others"))
                .where("account_id", "=", s.accountId)
                .where("device_id", "!=", device.id)
                .where(live)
                .executeTakeFirstOrThrow();
              if (Number(others) >= options.maxLive) return { status: "limit_reached" } as const;
              if (options.exclusiveDeviceId) {
                // Inserts for one device id under different accounts hold different account
                // locks; this transaction lock on the device id serializes them.
                await sql`SELECT pg_advisory_xact_lock(hashtextextended(${`identkit_device:${device.id}`}, 0))`.execute(
                  trx,
                );
                const taken = await trx
                  .selectFrom("identkit_sessions")
                  .select("id")
                  .where("device_id", "=", device.id)
                  .where("account_id", "!=", s.accountId)
                  .where(live)
                  .executeTakeFirst();
                if (taken) return { status: "device_taken" } as const;
              }
              const sameId = await trx
                .selectFrom("identkit_sessions")
                .select("id")
                .where("id", "=", s.id)
                .executeTakeFirst();
              if (sameId) return { status: "id_taken" } as const;
              const source = options.source;
              if (source) {
                // The source row lock (by the revoke, or FOR NO KEY UPDATE) is held to the
                // commit: a concurrent revoke of the source either committed before (this
                // read sees it) or waits and then finds the new device row in its own pass.
                const sourceLive = source.revokeReason
                  ? await trx
                      .updateTable("identkit_sessions")
                      .set({ revoked_at: options.at, revoke_reason: source.revokeReason })
                      .where("id", "=", source.sessionId)
                      .where("revoked_at", "is", null)
                      .returning("id")
                      .executeTakeFirst()
                  : await trx
                      .selectFrom("identkit_sessions")
                      .select("id")
                      .where("id", "=", source.sessionId)
                      .where("revoked_at", "is", null)
                      .forNoKeyUpdate()
                      .executeTakeFirst();
                if (!sourceLive) return { status: "source_revoked" } as const;
              }
              const replaced = await trx
                .updateTable("identkit_sessions")
                .set({ revoked_at: options.at, revoke_reason: "replaced" })
                .where("account_id", "=", s.accountId)
                .where("device_id", "=", device.id)
                .where("kind", "=", "device")
                .where("revoked_at", "is", null)
                .returning("id")
                .execute();
              await trx
                .insertInto("identkit_sessions")
                .values({
                  id: s.id,
                  account_id: s.accountId,
                  token_digest: s.tokenDigest,
                  state: s.state,
                  auth_methods: s.authMethods,
                  created_at: s.createdAt,
                  last_seen_at: s.lastSeenAt,
                  absolute_expires_at: s.absoluteExpiresAt,
                  step_up_method: s.stepUp?.method ?? null,
                  step_up_at: s.stepUp?.at ?? null,
                  revoked_at: s.revokedAt,
                  revoke_reason: s.revokeReason,
                  kind: "device",
                  device_id: device.id,
                  device_name: device.name,
                  device_platform: device.platform,
                  device_public_key: device.publicKey,
                  device_key_algorithm: device.keyAlgorithm,
                  chain_started_at: device.chainStartedAt,
                  previous_token_digest: device.previousTokenDigest,
                  token_used_at: device.tokenUsedAt,
                  refreshed_at: device.refreshedAt,
                })
                .execute();
              return { status: "inserted", replaced: replaced.map((r) => r.id) } as const;
            });
        } catch (error) {
          // An insert of the same id by a concurrent transaction (of another account) that
          // committed first. The transaction rolled back, so the replacement did not happen.
          if (isUniqueViolation(error)) {
            const sameId = await db
              .selectFrom("identkit_sessions")
              .select("id")
              .where("id", "=", s.id)
              .executeTakeFirst();
            if (sameId) return { status: "id_taken" };
          }
          throw error;
        }
      },
      async findByAnyDigest(digest) {
        const rows = await db
          .selectFrom("identkit_sessions")
          .selectAll()
          // Each term is an indexed lookup: the unique token digest, the previous digest index,
          // and the primary key of the retired digest table.
          .where((eb) =>
            eb.or([
              eb("token_digest", "=", digest),
              eb("previous_token_digest", "=", digest),
              eb(
                "id",
                "=",
                eb
                  .selectFrom("identkit_device_retired_digests")
                  .select("session_id")
                  .where("digest", "=", digest),
              ),
            ]),
          )
          .execute();
        const current = rows.find((r) => r.token_digest === digest);
        if (current) return { record: toSession(current), matched: "current" };
        const previous = rows.find((r) => r.previous_token_digest === digest);
        if (previous) return { record: toSession(previous), matched: "previous" };
        const [retired] = rows;
        return retired ? { record: toSession(retired), matched: "retired" } : null;
      },
      async listLive(accountId, at, limit, idleSince) {
        let query = db
          .selectFrom("identkit_sessions")
          .selectAll()
          .where("account_id", "=", accountId)
          .where("kind", "=", "device")
          .where("revoked_at", "is", null)
          .where("absolute_expires_at", ">", at);
        if (idleSince !== null) query = query.where("last_seen_at", ">", idleSince);
        const rows = await query.orderBy("created_at").orderBy("id").limit(limit).execute();
        return rows.map(toSession);
      },
      async markSeen(id, tokenDigest, at, notAfter) {
        // Atomic: one UPDATE that matches only the live session with this token.
        const row = await db
          .updateTable("identkit_sessions")
          .set((eb) => ({
            token_used_at: eb.fn.coalesce("token_used_at", eb.val(at)),
            last_seen_at: eb
              .case()
              .when("last_seen_at", "<=", notAfter)
              .then(at)
              .else(eb.ref("last_seen_at"))
              .end(),
          }))
          .where("id", "=", id)
          .where("token_digest", "=", tokenDigest)
          .where("kind", "=", "device")
          .where("revoked_at", "is", null)
          .returning("id")
          .executeTakeFirst();
        return row !== undefined;
      },
      async refresh(id, read, u) {
        // Atomic: one statement. The UPDATE matches only the live session whose digests are
        // still the ones read; the INSERT of the retired digest runs only on its returned row.
        const lostResponse = read.matched === "previous";
        const retired = lostResponse ? read.tokenDigest : read.previousTokenDigest;
        let update = db
          .updateTable("identkit_sessions")
          .set({
            token_digest: u.tokenDigest,
            previous_token_digest: u.previousTokenDigest,
            absolute_expires_at: u.absoluteExpiresAt,
            last_seen_at: u.lastSeenAt,
            refreshed_at: u.refreshedAt,
            token_used_at: null,
          })
          .where("id", "=", id)
          .where("kind", "=", "device")
          .where("revoked_at", "is", null)
          .where("token_digest", "=", read.tokenDigest)
          .where("previous_token_digest", "is not distinct from", read.previousTokenDigest);
        if (lostResponse) update = update.where("token_used_at", "is", null);
        if (retired === null) {
          return (await update.returning("id").executeTakeFirst()) !== undefined;
        }
        const row = await db
          .with("won", () => update.returning("id"))
          .insertInto("identkit_device_retired_digests")
          .columns(["digest", "session_id", "retired_at"])
          .expression((eb) =>
            eb.selectFrom("won").select((s) => [
              // Explicit types: a bare parameter in a select list has none.
              s.cast<string>(s.val(retired), "text").as("digest"),
              "won.id",
              s.cast<Date>(s.val(u.refreshedAt), "timestamptz").as("retired_at"),
            ]),
          )
          .returning("session_id")
          .executeTakeFirst();
        return row !== undefined;
      },
    },

    credentials: {
      async insert(c) {
        const row = await db
          .insertInto("identkit_credentials")
          .values({
            id: c.id,
            account_id: c.accountId,
            public_key: Buffer.from(c.publicKey),
            counter: c.counter,
            transports: c.transports,
            device_type: c.deviceType,
            backed_up: c.backedUp,
            created_at: c.createdAt,
            last_used_at: c.lastUsedAt,
            activated_at: c.activatedAt,
          })
          .onConflict((oc) => oc.column("id").doNothing())
          .returning("id")
          .executeTakeFirst();
        return row ? "inserted" : "duplicate";
      },
      async activate(id, accountId, publicKey, at) {
        const row = await db
          .updateTable("identkit_credentials")
          .set((eb) => ({ activated_at: eb.fn.coalesce("activated_at", eb.val(at)) }))
          .where("id", "=", id)
          .where("account_id", "=", accountId)
          .where("public_key", "=", Buffer.from(publicKey))
          .returning("id")
          .executeTakeFirst();
        return row !== undefined;
      },
      async findById(id) {
        const r = await db
          .selectFrom("identkit_credentials")
          .selectAll()
          .where("id", "=", id)
          .where("activated_at", "is not", null)
          .executeTakeFirst();
        return r ? toCredential(r) : null;
      },
      async listByAccount(accountId) {
        const rows = await db
          .selectFrom("identkit_credentials")
          .selectAll()
          .where("account_id", "=", accountId)
          .where("activated_at", "is not", null)
          .orderBy("created_at")
          .execute();
        return rows.map(toCredential);
      },
      async updateCounter(id, expected, next, usedAt) {
        const row = await db
          .updateTable("identkit_credentials")
          .set({ counter: next, last_used_at: usedAt })
          .where("id", "=", id)
          .where("counter", "=", expected)
          .where("activated_at", "is not", null)
          .returning("id")
          .executeTakeFirst();
        return row !== undefined;
      },
      async delete(id, accountId, publicKey) {
        let query = db
          .deleteFrom("identkit_credentials")
          .where("id", "=", id)
          .where("account_id", "=", accountId);
        if (publicKey) query = query.where("public_key", "=", Buffer.from(publicKey));
        const row = await query.returning("id").executeTakeFirst();
        return row !== undefined;
      },
    },

    challenges: {
      async insert(c) {
        await db
          .insertInto("identkit_challenges")
          .values({
            id: c.id,
            challenge_digest: c.challengeDigest,
            purpose: c.purpose,
            account_id: c.accountId,
            session_id: c.sessionId,
            enrollment_token_digest: c.enrollmentTokenDigest,
            payload_hash: c.payloadHash,
            nonce: c.nonce,
            created_at: c.createdAt,
            expires_at: c.expiresAt,
          })
          .execute();
      },
      async consumeByDigest(digest, purpose) {
        const consume = () =>
          db
            .deleteFrom("identkit_challenges")
            .where("challenge_digest", "=", digest)
            .where("purpose", "=", purpose)
            .returningAll()
            .executeTakeFirst();
        /** The deleted row, null if none, or "lost" after a serialization failure or deadlock. */
        const attempt = async () => {
          try {
            return (await consume()) ?? null;
          } catch (error) {
            if (isLostRace(error)) return "lost" as const;
            throw error;
          }
        };
        // Under a REPEATABLE READ or SERIALIZABLE default. Once more with a new snapshot: it finds
        // no row if a concurrent consume or purge deleted it, else it takes the row. A second
        // loss answers null: the challenge then stays until it expires.
        let r = await attempt();
        if (r === "lost") r = await attempt();
        return r === "lost" || r === null ? null : toChallenge(r);
      },
      async purge({ before, limit }) {
        // Bounded: the ids first, then one DELETE that checks the rule again. READ COMMITTED,
        // so a row that a concurrent consume deleted is skipped, also under another default.
        const result = await db
          .transaction()
          .setIsolationLevel("read committed")
          .execute((trx) =>
            trx
              .deleteFrom("identkit_challenges")
              .where("id", "in", (eb) =>
                eb
                  .selectFrom("identkit_challenges")
                  .select("id")
                  .where("expires_at", "<", before)
                  .limit(limit),
              )
              .where("expires_at", "<", before)
              .executeTakeFirst(),
          );
        return Number(result.numDeletedRows);
      },
    },

    totp: {
      async insert(f) {
        await db
          .insertInto("identkit_totp_factors")
          .values({
            id: f.id,
            account_id: f.accountId,
            sealed_secret: f.sealedSecret,
            algorithm: f.algorithm,
            digits: f.digits,
            created_at: f.createdAt,
            enrolment_session_id: f.enrolmentSessionId,
            activated_at: f.activatedAt,
            last_used_step: f.lastUsedStep,
            last_used_at: f.lastUsedAt,
          })
          .execute();
      },
      async findPending(id) {
        const r = await db
          .selectFrom("identkit_totp_factors")
          .selectAll()
          .where("id", "=", id)
          .where("activated_at", "is", null)
          .executeTakeFirst();
        return r ? toTotpFactor(r) : null;
      },
      async findActive(accountId) {
        const r = await db
          .selectFrom("identkit_totp_factors")
          .selectAll()
          .where("account_id", "=", accountId)
          .where("activated_at", "is not", null)
          .executeTakeFirst();
        return r ? toTotpFactor(r) : null;
      },
      async activate(id, accountId, step, at) {
        try {
          // The unique partial index on active factors refuses a second active factor.
          const row = await db
            .updateTable("identkit_totp_factors")
            .set({ activated_at: at, last_used_step: step, last_used_at: at })
            .where("id", "=", id)
            .where("account_id", "=", accountId)
            .where("activated_at", "is", null)
            .returning("id")
            .executeTakeFirst();
          return row !== undefined;
        } catch (error) {
          if (isUniqueViolation(error)) return false;
          throw error;
        }
      },
      async recordStep(id, accountId, step, at) {
        const row = await db
          .updateTable("identkit_totp_factors")
          .set({ last_used_step: step, last_used_at: at })
          .where("id", "=", id)
          .where("account_id", "=", accountId)
          .where("activated_at", "is not", null)
          .where((eb) => eb.or([eb("last_used_step", "is", null), eb("last_used_step", "<", step)]))
          .returning("id")
          .executeTakeFirst();
        return row !== undefined;
      },
      async delete(id, accountId) {
        const row = await db
          .deleteFrom("identkit_totp_factors")
          .where("id", "=", id)
          .where("account_id", "=", accountId)
          .returning("id")
          .executeTakeFirst();
        return row !== undefined;
      },
      async deleteAllForAccount(accountId) {
        const rows = await db
          .deleteFrom("identkit_totp_factors")
          .where("account_id", "=", accountId)
          .returning("id")
          .execute();
        return rows.length;
      },
      async replaceSealedSecret(id, expected, next) {
        const row = await db
          .updateTable("identkit_totp_factors")
          .set({ sealed_secret: next })
          .where("id", "=", id)
          .where("sealed_secret", "=", expected)
          .returning("id")
          .executeTakeFirst();
        return row !== undefined;
      },
      async purgePending({ createdBefore, limit }) {
        // Bounded: the ids first, then one DELETE that checks the rule again. READ COMMITTED
        // whatever the database default, so a factor that a concurrent activation reached first
        // is skipped and stays.
        const result = await db
          .transaction()
          .setIsolationLevel("read committed")
          .execute((trx) =>
            trx
              .deleteFrom("identkit_totp_factors")
              .where("id", "in", (eb) =>
                eb
                  .selectFrom("identkit_totp_factors")
                  .select("id")
                  .where("activated_at", "is", null)
                  .where("created_at", "<", createdBefore)
                  .limit(limit),
              )
              .where("activated_at", "is", null)
              .executeTakeFirst(),
          );
        return Number(result.numDeletedRows);
      },
    },

    enrollment: {
      async issue(t) {
        // READ COMMITTED whatever the database default, for the reason given at `oidcLinks`:
        // two concurrent issues could both leave a token.
        await db
          .transaction()
          .setIsolationLevel("read committed")
          .execute(async (trx) => {
            // The account row lock serializes concurrent issues, so at most one token stays.
            await trx
              .selectFrom("identkit_accounts")
              .select("id")
              .where("id", "=", t.accountId)
              .forUpdate()
              .executeTakeFirst();
            await trx
              .updateTable("identkit_enrollment_tokens")
              .set({ revoked_at: t.createdAt })
              .where("account_id", "=", t.accountId)
              .where("revoked_at", "is", null)
              .execute();
            await trx
              .insertInto("identkit_enrollment_tokens")
              .values({
                token_digest: t.tokenDigest,
                account_id: t.accountId,
                created_at: t.createdAt,
                expires_at: t.expiresAt,
                consumed_at: t.consumedAt,
                revoked_at: t.revokedAt,
              })
              .execute();
          });
      },
      async findByDigest(digest) {
        const r = await db
          .selectFrom("identkit_enrollment_tokens")
          .selectAll()
          .where("token_digest", "=", digest)
          .executeTakeFirst();
        return r ? toEnrollmentToken(r) : null;
      },
      async consume(digest, at) {
        const r = await db
          .updateTable("identkit_enrollment_tokens")
          .set({ consumed_at: at })
          .where("token_digest", "=", digest)
          .where("consumed_at", "is", null)
          .where("revoked_at", "is", null)
          .where("expires_at", ">", at)
          .returningAll()
          .executeTakeFirst();
        return r ? toEnrollmentToken(r) : null;
      },
      async revokeAllForAccount(accountId, at) {
        // READ COMMITTED whatever the database default, for the reason given at `oidcLinks`:
        // the revocation could miss a token that a concurrent issue committed.
        return db
          .transaction()
          .setIsolationLevel("read committed")
          .execute(async (trx) => {
            // The same lock as `issue`: a revocation and an issue run one after the other.
            await trx
              .selectFrom("identkit_accounts")
              .select("id")
              .where("id", "=", accountId)
              .forUpdate()
              .executeTakeFirst();
            const rows = await trx
              .updateTable("identkit_enrollment_tokens")
              .set({ revoked_at: at })
              .where("account_id", "=", accountId)
              .where("revoked_at", "is", null)
              .returning("token_digest")
              .execute();
            return rows.length;
          });
      },
    },

    recoveryCodes: {
      async replaceSet(accountId, codes) {
        // READ COMMITTED whatever the database default, for the reason given at `oidcLinks`:
        // two concurrent calls could both leave a set.
        return db
          .transaction()
          .setIsolationLevel("read committed")
          .execute(async (trx) => {
            // The account row lock serializes concurrent calls: without it, two deletes see no
            // uncommitted insert of the other, and both sets stay.
            await trx
              .selectFrom("identkit_accounts")
              .select("id")
              .where("id", "=", accountId)
              .forUpdate()
              .executeTakeFirst();
            const deleted = await trx
              .deleteFrom("identkit_recovery_codes")
              .where("account_id", "=", accountId)
              .returning("id")
              .execute();
            if (codes.length > 0) {
              await trx
                .insertInto("identkit_recovery_codes")
                .values(
                  codes.map((code) => ({
                    id: code.id,
                    account_id: code.accountId,
                    set_id: code.setId,
                    code_digest: code.codeDigest,
                    created_at: code.createdAt,
                    used_at: code.usedAt,
                  })),
                )
                .execute();
            }
            return deleted.length;
          });
      },
      async consume(accountId, codeDigest, at) {
        // One conditional statement: of concurrent calls for one code, one updates the row.
        const r = await db
          .updateTable("identkit_recovery_codes")
          .set({ used_at: at })
          .where("account_id", "=", accountId)
          .where("code_digest", "=", codeDigest)
          .where("used_at", "is", null)
          .returning(["id", "set_id"])
          .executeTakeFirst();
        return r ? { id: r.id, setId: r.set_id } : null;
      },
      async summary(accountId) {
        const rows = await db
          .selectFrom("identkit_recovery_codes")
          .select(["set_id", "created_at", "used_at"])
          .where("account_id", "=", accountId)
          .execute();
        return summarizeRecoveryCodes(
          rows.map((r) => ({ setId: r.set_id, createdAt: r.created_at, usedAt: r.used_at })),
        );
      },
      async deleteAllForAccount(accountId) {
        const rows = await db
          .deleteFrom("identkit_recovery_codes")
          .where("account_id", "=", accountId)
          .returning("id")
          .execute();
        return rows.length;
      },
      async deleteSet(accountId, setId) {
        const rows = await db
          .deleteFrom("identkit_recovery_codes")
          .where("account_id", "=", accountId)
          .where("set_id", "=", setId)
          .returning("id")
          .execute();
        return rows.length;
      },
    },

    verifications: {
      async insert(v) {
        await db
          .insertInto("identkit_verifications")
          .values({
            id: v.id,
            account_id: v.accountId,
            vendor_reference: v.vendorReference,
            status: v.status,
            assurance_level: v.assuranceLevel,
            evidence_reference: v.evidenceReference,
            failure_reason: v.failureReason,
            created_at: v.createdAt,
            expires_at: v.expiresAt,
            completed_at: v.completedAt,
          })
          .execute();
      },
      async findById(id) {
        const r = await db
          .selectFrom("identkit_verifications")
          .selectAll()
          .where("id", "=", id)
          .executeTakeFirst();
        return r ? toVerification(r) : null;
      },
      async findByVendorReference(reference) {
        const r = await db
          .selectFrom("identkit_verifications")
          .selectAll()
          .where("vendor_reference", "=", reference)
          .executeTakeFirst();
        return r ? toVerification(r) : null;
      },
      async setVendorReference(id, reference) {
        await db
          .updateTable("identkit_verifications")
          .set({ vendor_reference: reference })
          .where("id", "=", id)
          .execute();
      },
      async claim(id) {
        const row = await db
          .updateTable("identkit_verifications")
          .set({ status: "processing" })
          .where("id", "=", id)
          .where("status", "=", "pending")
          .returning("id")
          .executeTakeFirst();
        return row !== undefined;
      },
      async finalize(id, u) {
        const row = await db
          .updateTable("identkit_verifications")
          .set({
            status: u.status,
            assurance_level: u.assuranceLevel,
            evidence_reference: u.evidenceReference,
            failure_reason: u.failureReason,
            completed_at: u.completedAt,
          })
          .where("id", "=", id)
          .where("status", "=", "processing")
          .returning("id")
          .executeTakeFirst();
        return row !== undefined;
      },
      async complete(id, u) {
        const row = await db
          .updateTable("identkit_verifications")
          .set({
            status: u.status,
            assurance_level: u.assuranceLevel,
            evidence_reference: u.evidenceReference,
            failure_reason: u.failureReason,
            completed_at: u.completedAt,
          })
          .where("id", "=", id)
          .where("status", "=", "pending")
          .returning("id")
          .executeTakeFirst();
        return row !== undefined;
      },
    },
    oidcLinks: {
      async insert(link, options) {
        // READ COMMITTED whatever the database default: each statement after the account row
        // lock then sees a link that the transaction holding the lock before committed. Under
        // REPEATABLE READ the snapshot would date from before that commit, and two exclusive
        // inserts for one account could both pass the check below.
        return db
          .transaction()
          .setIsolationLevel("read committed")
          .execute(async (trx) => {
            // The account row lock serializes exclusive inserts for one account, so at most one
            // link stays. The unique link key refuses a subject that is linked already.
            await trx
              .selectFrom("identkit_accounts")
              .select("id")
              .where("id", "=", link.accountId)
              .forUpdate()
              .executeTakeFirst();
            const taken = await trx
              .selectFrom("identkit_oidc_links")
              .select("id")
              .where("link_key", "=", link.linkKey)
              .executeTakeFirst();
            if (taken) return "link_taken";
            if (options.exclusive) {
              const existing = await trx
                .selectFrom("identkit_oidc_links")
                .select("id")
                .where("account_id", "=", link.accountId)
                .executeTakeFirst();
              if (existing) return "account_has_link";
            }
            const row = await trx
              .insertInto("identkit_oidc_links")
              .values({
                id: link.id,
                account_id: link.accountId,
                link_key: link.linkKey,
                provider: link.provider,
                issuer: link.issuer,
                subject: link.subject,
                tenant_id: link.tenantId,
                source: link.source,
                created_at: link.createdAt,
              })
              .onConflict((oc) => oc.column("link_key").doNothing())
              .returning("id")
              .executeTakeFirst();
            return row ? "inserted" : "link_taken";
          });
      },
      async findByKey(linkKey) {
        const r = await db
          .selectFrom("identkit_oidc_links")
          .selectAll()
          .where("link_key", "=", linkKey)
          .executeTakeFirst();
        return r ? toOidcLink(r) : null;
      },
      async listByAccount(accountId) {
        const rows = await db
          .selectFrom("identkit_oidc_links")
          .selectAll()
          .where("account_id", "=", accountId)
          .orderBy("created_at")
          .orderBy("id")
          .execute();
        return rows.map(toOidcLink);
      },
      async delete(id, accountId) {
        const row = await db
          .deleteFrom("identkit_oidc_links")
          .where("id", "=", id)
          .where("account_id", "=", accountId)
          .returning("id")
          .executeTakeFirst();
        return row !== undefined;
      },
    },
    apiTokens: {
      async insert(t, limit) {
        // READ COMMITTED whatever the database default, for the reason given at `oidcLinks`:
        // the count after the account row lock must see the tokens that the transaction holding
        // the lock before committed.
        return db
          .transaction()
          .setIsolationLevel("read committed")
          .execute(async (trx) => {
            // The account row lock serializes inserts for one account, so the count and the
            // insert below cannot interleave with another insert's. FOR NO KEY UPDATE conflicts
            // with itself, so it serializes token inserts as FOR UPDATE would, but not with the
            // FOR KEY SHARE locks of foreign key checks, so inserts of sessions for the same
            // account do not wait for it.
            await trx
              .selectFrom("identkit_accounts")
              .select("id")
              .where("id", "=", t.accountId)
              .forNoKeyUpdate()
              .executeTakeFirst();
            const taken = await trx
              .selectFrom("identkit_api_tokens")
              .select("id")
              .where("digest", "=", t.digest)
              .executeTakeFirst();
            if (taken) return "digest_taken";
            const { active } = await trx
              .selectFrom("identkit_api_tokens")
              .select((eb) => eb.fn.countAll<string>().as("active"))
              .where("account_id", "=", t.accountId)
              .where("revoked_at", "is", null)
              .where("expires_at", ">", limit.at)
              .executeTakeFirstOrThrow();
            if (Number(active) >= limit.maxActive) return "limit_reached";
            const row = await trx
              .insertInto("identkit_api_tokens")
              .values({
                id: t.id,
                account_id: t.accountId,
                name: t.name,
                scopes: t.scopes,
                digest: t.digest,
                digest_algorithm: t.digestAlgorithm,
                source: t.source,
                created_at: t.createdAt,
                expires_at: t.expiresAt,
                last_used_at: t.lastUsedAt,
                revoked_at: t.revokedAt,
                revoke_reason: t.revokeReason,
              })
              .onConflict((oc) => oc.column("digest").doNothing())
              .returning("id")
              .executeTakeFirst();
            return row ? "inserted" : "digest_taken";
          });
      },
      async findByDigests(digests) {
        if (digests.length === 0) return [];
        // One query: the token and the status of its account.
        const rows = await db
          .selectFrom("identkit_api_tokens as t")
          .innerJoin("identkit_accounts as a", "a.id", "t.account_id")
          .selectAll("t")
          .select("a.status as account_status")
          .where("t.digest", "in", [...digests])
          .execute();
        return rows.map((r) => ({
          record: toApiToken(r),
          accountStatus: oneOf(r.account_status, ["active", "disabled"]),
        }));
      },
      async listByAccount(accountId) {
        const rows = await db
          .selectFrom("identkit_api_tokens")
          .selectAll()
          .where("account_id", "=", accountId)
          .where("revoked_at", "is", null)
          .orderBy("created_at")
          .orderBy("id")
          .execute();
        return rows.map(toApiToken);
      },
      async markUsed(id, at, notAfter) {
        try {
          const row = await db
            .updateTable("identkit_api_tokens")
            .set({ last_used_at: at })
            .where("id", "=", id)
            .where("revoked_at", "is", null)
            .where((eb) =>
              eb.or([eb("last_used_at", "is", null), eb("last_used_at", "<=", notAfter)]),
            )
            .returning("id")
            .executeTakeFirst();
          return row !== undefined;
        } catch (error) {
          // Under REPEATABLE READ or SERIALIZABLE, a concurrent verify that wrote first makes
          // this UPDATE fail instead of match no row. Losing that race is the intended outcome:
          // no write and no event, and the request still succeeds.
          if (isLostRace(error)) return false;
          throw error;
        }
      },
      async revoke(id, accountId, at, reason) {
        const row = await db
          .updateTable("identkit_api_tokens")
          .set({ revoked_at: at, revoke_reason: reason })
          .where("id", "=", id)
          .where("account_id", "=", accountId)
          .where("revoked_at", "is", null)
          .returning("id")
          .executeTakeFirst();
        return row !== undefined;
      },
      async revokeAllForAccount(accountId, at, reason) {
        const rows = await db
          .updateTable("identkit_api_tokens")
          .set({ revoked_at: at, revoke_reason: reason })
          .where("account_id", "=", accountId)
          .where("revoked_at", "is", null)
          .returning("id")
          .execute();
        return rows.map((r) => r.id);
      },
      async delete(id, accountId) {
        const row = await db
          .deleteFrom("identkit_api_tokens")
          .where("id", "=", id)
          .where("account_id", "=", accountId)
          .returning("id")
          .executeTakeFirst();
        return row !== undefined;
      },
    },
    agents: {
      async insert(a, limit) {
        // READ COMMITTED whatever the database default, for the reason given at `oidcLinks`.
        return db
          .transaction()
          .setIsolationLevel("read committed")
          .execute(async (trx) => {
            // The account row lock serializes agent inserts for one account, so the count and
            // the insert cannot interleave with another insert's (FOR NO KEY UPDATE, as at
            // `apiTokens.insert`). It also holds the status: a disable waits for the commit.
            const account = await trx
              .selectFrom("identkit_accounts")
              .select("status")
              .where("id", "=", a.accountId)
              .forNoKeyUpdate()
              .executeTakeFirst();
            if (!account || account.status !== "active") return "account_inactive";
            const sameId = await trx
              .selectFrom("identkit_agents")
              .select("id")
              .where("id", "=", a.id)
              .executeTakeFirst();
            if (sameId) return "id_taken";
            const sameDigest = await trx
              .selectFrom("identkit_agents")
              .select("id")
              .where("token_digest", "=", a.digest)
              .executeTakeFirst();
            if (sameDigest) return "digest_taken";
            const sessionId = a.createdBySessionId;
            if (sessionId !== null) {
              // The session row lock is held to the commit, as at `deviceSessions.insert`: a
              // concurrent revoke of the session either committed before (this read sees it)
              // or waits, and a later `revokeAllForAccount` then finds the new agent.
              const source = await trx
                .selectFrom("identkit_sessions")
                .select("id")
                .where("id", "=", sessionId)
                .where("account_id", "=", a.accountId)
                .where("revoked_at", "is", null)
                .where("absolute_expires_at", ">", limit.at)
                .forNoKeyUpdate()
                .executeTakeFirst();
              if (!source) return "session_ended";
            }
            const { live } = await trx
              .selectFrom("identkit_agents")
              .select((eb) => eb.fn.countAll<string>().as("live"))
              .where("account_id", "=", a.accountId)
              .where("revoked_at", "is", null)
              .where("expires_at", ">", limit.at)
              .executeTakeFirstOrThrow();
            if (Number(live) >= limit.maxActive) return "limit_reached";
            // An insert of the same id or digest under another account holds another lock:
            // the unique constraints decide, and the loser answers by what it lost on.
            const row = await trx
              .insertInto("identkit_agents")
              .values({
                id: a.id,
                account_id: a.accountId,
                name: a.name,
                scopes: a.scopes,
                ref: a.ref,
                token_digest: a.digest,
                digest_algorithm: a.digestAlgorithm,
                source: a.source,
                created_by_session_id: a.createdBySessionId,
                created_at: a.createdAt,
                expires_at: a.expiresAt,
                last_used_at: a.lastUsedAt,
                revoked_at: a.revokedAt,
                revoke_reason: a.revokeReason,
              })
              .onConflict((oc) => oc.doNothing())
              .returning("id")
              .executeTakeFirst();
            if (row) return "inserted";
            const taken = await trx
              .selectFrom("identkit_agents")
              .select("id")
              .where("id", "=", a.id)
              .executeTakeFirst();
            return taken ? "id_taken" : "digest_taken";
          });
      },
      async findByDigests(digests) {
        if (digests.length === 0) return [];
        // One query: the agent and the status of its account.
        const rows = await db
          .selectFrom("identkit_agents as g")
          .innerJoin("identkit_accounts as a", "a.id", "g.account_id")
          .selectAll("g")
          .select("a.status as account_status")
          .where("g.token_digest", "in", [...digests])
          .execute();
        return rows.map((r) => ({
          record: toAgent(r),
          accountStatus: oneOf(r.account_status, ACCOUNT_STATUSES),
        }));
      },
      async findById(id) {
        const row = await db
          .selectFrom("identkit_agents")
          .selectAll()
          .where("id", "=", id)
          .executeTakeFirst();
        return row ? toAgent(row) : null;
      },
      async listByAccount(accountId, { at, includeEnded, limit }) {
        let query = db
          .selectFrom("identkit_agents")
          .selectAll()
          .where("account_id", "=", accountId);
        if (!includeEnded) {
          query = query.where("revoked_at", "is", null).where("expires_at", ">", at);
        }
        const rows = await query.orderBy("created_at").orderBy("id").limit(limit).execute();
        return rows.map(toAgent);
      },
      async markUsed(id, at, notAfter) {
        try {
          const row = await db
            .updateTable("identkit_agents")
            .set({ last_used_at: at })
            .where("id", "=", id)
            .where("revoked_at", "is", null)
            .where((eb) =>
              eb.or([eb("last_used_at", "is", null), eb("last_used_at", "<=", notAfter)]),
            )
            .returning("id")
            .executeTakeFirst();
          return row !== undefined;
        } catch (error) {
          // As at `apiTokens.markUsed`: losing a race under a stricter isolation level is the
          // intended outcome, no write and no event.
          if (isLostRace(error)) return false;
          throw error;
        }
      },
      async replaceDigest(id, accountId, oldDigest, next) {
        // Compare-and-set in one UPDATE: of concurrent calls with one old digest, the first
        // changes the row and the others match nothing after their wait on the row lock.
        try {
          const row = await db
            .updateTable("identkit_agents")
            .set({ token_digest: next.digest, digest_algorithm: next.digestAlgorithm })
            .where("id", "=", id)
            .where("account_id", "=", accountId)
            .where("token_digest", "=", oldDigest)
            .where("revoked_at", "is", null)
            .returning("id")
            .executeTakeFirst();
          return row !== undefined;
        } catch (error) {
          // Under REPEATABLE READ or SERIALIZABLE as the database default, a loser gets a
          // serialization failure instead of no match: that is the lost compare-and-set, so it
          // answers false (`conflict`), as at `markUsed` and `oauth.rotateGrant`.
          if (isLostRace(error)) return false;
          throw error;
        }
      },
      async revoke(id, accountId, at, reason) {
        const row = await db
          .updateTable("identkit_agents")
          .set({ revoked_at: at, revoke_reason: reason })
          .where("id", "=", id)
          .where("account_id", "=", accountId)
          .where("revoked_at", "is", null)
          .returning("id")
          .executeTakeFirst();
        return row !== undefined;
      },
      async revokeAllForAccount(accountId, at, reason) {
        const rows = await db
          .updateTable("identkit_agents")
          .set({ revoked_at: at, revoke_reason: reason })
          .where("account_id", "=", accountId)
          .where("revoked_at", "is", null)
          .returning("id")
          .execute();
        return rows.map((r) => r.id);
      },
      async delete(id, accountId) {
        const row = await db
          .deleteFrom("identkit_agents")
          .where("id", "=", id)
          .where("account_id", "=", accountId)
          .returning("id")
          .executeTakeFirst();
        return row !== undefined;
      },
      async purge({ before, limit }) {
        // Bounded: the ids first, then one DELETE that checks the rule again.
        const ended = (eb: ExpressionBuilder<IdentkitDatabase, "identkit_agents">) =>
          eb.or([eb("revoked_at", "<=", before), eb("expires_at", "<=", before)]);
        const result = await db
          .deleteFrom("identkit_agents")
          .where("id", "in", (eb) =>
            eb.selectFrom("identkit_agents").select("id").where(ended).limit(limit),
          )
          .where(ended)
          .executeTakeFirst();
        return Number(result.numDeletedRows);
      },
    },
    invitations: {
      async insert(i, at) {
        // One transaction. The update ends the expired unended invitation of the same address
        // and ref, which holds the slot of the partial unique index. The insert then fails with
        // a unique violation only while an open one holds the slot, also one that a concurrent
        // insert committed while this one waited on the index.
        try {
          return await db.transaction().execute(async (trx) => {
            const replaced = await trx
              .updateTable("identkit_invitations")
              .set({ ended_at: at, end_reason: "replaced" })
              .where("address_digest", "=", i.addressDigest)
              .where(sql<string>`coalesce(ref, '')`, "=", i.ref ?? "")
              .where("accepted_at", "is", null)
              .where("ended_at", "is", null)
              .where("expires_at", "<=", at)
              .returning("id")
              .executeTakeFirst();
            await trx
              .insertInto("identkit_invitations")
              .values({
                id: i.id,
                email: i.email,
                address_digest: i.addressDigest,
                display_name: i.displayName,
                ref: i.ref,
                token_digest: i.tokenDigest,
                created_at: i.createdAt,
                expires_at: i.expiresAt,
                last_sent_at: i.lastSentAt,
                accepted_at: i.acceptedAt,
                accepted_account_id: i.acceptedAccountId,
                ended_at: i.endedAt,
                end_reason: i.endReason,
              })
              .execute();
            return { status: "inserted" as const, replacedId: replaced?.id ?? null };
          });
        } catch (error) {
          if (isUniqueViolation(error)) return { status: "already_open" };
          throw error;
        }
      },
      async findById(id) {
        const r = await db
          .selectFrom("identkit_invitations")
          .selectAll()
          .where("id", "=", id)
          .executeTakeFirst();
        return r ? toInvitation(r) : null;
      },
      async listOpenByAddress(addressDigest, at) {
        const rows = await db
          .selectFrom("identkit_invitations")
          .selectAll()
          .where("address_digest", "=", addressDigest)
          .where("accepted_at", "is", null)
          .where("ended_at", "is", null)
          .where("expires_at", ">", at)
          .orderBy("created_at")
          .orderBy("id")
          .execute();
        return rows.map(toInvitation);
      },
      async list({ ref, addressDigest, at, includeEnded, limit }) {
        let query = db.selectFrom("identkit_invitations").selectAll();
        if (ref !== null) query = query.where("ref", "=", ref);
        if (addressDigest !== null) query = query.where("address_digest", "=", addressDigest);
        if (!includeEnded) {
          query = query
            .where("accepted_at", "is", null)
            .where("ended_at", "is", null)
            .where("expires_at", ">", at);
        }
        const rows = await query.orderBy("created_at").orderBy("id").limit(limit).execute();
        return rows.map(toInvitation);
      },
      async replaceToken(id, oldDigest, next) {
        // Atomic: one UPDATE that matches only the unended invitation with the old digest.
        const row = await db
          .updateTable("identkit_invitations")
          .set({
            token_digest: next.tokenDigest,
            expires_at: next.expiresAt,
            last_sent_at: next.lastSentAt,
          })
          .where("id", "=", id)
          .where("token_digest", "=", oldDigest)
          .where("accepted_at", "is", null)
          .where("ended_at", "is", null)
          .returning("id")
          .executeTakeFirst();
        return row !== undefined;
      },
      async accept(id, tokenDigest, accountId, at) {
        // One transaction. The account row is read FOR SHARE, so a concurrent disable either
        // committed before (the read finds no active account) or waits for this commit.
        return db.transaction().execute(async (trx) => {
          const account = await trx
            .selectFrom("identkit_accounts")
            .select("id")
            .where("id", "=", accountId)
            .where("status", "=", "active")
            .forShare()
            .executeTakeFirst();
          if (!account) return false;
          const row = await trx
            .updateTable("identkit_invitations")
            .set({ accepted_at: at, accepted_account_id: accountId })
            .where("id", "=", id)
            .where("token_digest", "=", tokenDigest)
            .where("accepted_at", "is", null)
            .where("ended_at", "is", null)
            .where("expires_at", ">", at)
            .returning("id")
            .executeTakeFirst();
          return row !== undefined;
        });
      },
      async insertInvitedAccount(a, at, required) {
        // One transaction. The guard read locks what the insert relies on: the required
        // invitation FOR UPDATE, or the open invitations of the address FOR SHARE. A concurrent
        // end of one of them either committed before (the guard fails) or waits for the commit.
        try {
          return await db.transaction().execute(async (trx) => {
            const open = trx
              .selectFrom("identkit_invitations")
              .select("id")
              .where("accepted_at", "is", null)
              .where("ended_at", "is", null)
              .where("expires_at", ">", at)
              .where("email", "=", a.email);
            if (required) {
              const row = await open
                .where("id", "=", required.id)
                .where("token_digest", "=", required.tokenDigest)
                .forUpdate()
                .executeTakeFirst();
              if (!row) return { status: "unavailable" as const };
            } else {
              const rows = await open.forShare().execute();
              if (rows.length === 0) return { status: "not_invited" as const };
            }
            const inserted = await trx
              .insertInto("identkit_accounts")
              .values(accountRow(a))
              .onConflict((oc) => oc.column("email").doNothing())
              .returning("id")
              .executeTakeFirst();
            if (!inserted) return { status: "email_taken" as const };
            if (!required) return { status: "inserted" as const, invitation: null };
            const accepted = await trx
              .updateTable("identkit_invitations")
              .set({ accepted_at: at, accepted_account_id: a.id })
              .where("id", "=", required.id)
              .where("token_digest", "=", required.tokenDigest)
              .where("accepted_at", "is", null)
              .where("ended_at", "is", null)
              .returningAll()
              .executeTakeFirst();
            // The row is locked since the guard read, so this matches; if not, roll back.
            if (!accepted) throw new InvitationNotOpen();
            return { status: "inserted" as const, invitation: toInvitation(accepted) };
          });
        } catch (error) {
          if (error instanceof InvitationNotOpen) return { status: "unavailable" };
          throw error;
        }
      },
      async end(id, at, reason) {
        const row = await db
          .updateTable("identkit_invitations")
          .set({ ended_at: at, end_reason: reason })
          .where("id", "=", id)
          .where("accepted_at", "is", null)
          .where("ended_at", "is", null)
          .returning("id")
          .executeTakeFirst();
        return row !== undefined;
      },
      async purge({ before, limit }) {
        // Bounded: the ids first, then one DELETE that checks the rule again.
        const done = (eb: ExpressionBuilder<IdentkitDatabase, "identkit_invitations">) =>
          eb.or([
            eb("accepted_at", "<=", before),
            eb("ended_at", "<=", before),
            eb("expires_at", "<=", before),
          ]);
        const result = await db
          .deleteFrom("identkit_invitations")
          .where("id", "in", (eb) =>
            eb.selectFrom("identkit_invitations").select("id").where(done).limit(limit),
          )
          .where(done)
          .executeTakeFirst();
        return Number(result.numDeletedRows);
      },
    },
    windowCounts: {
      async reserve(keys) {
        // One upsert per key, in order. Each is atomic: the row lock of ON CONFLICT DO UPDATE
        // makes the WHERE see the count of the call before, so the count never passes max. A
        // newer window replaces the stored one; an older one counts in the stored window.
        for (const { key, windowStart, max } of keys) {
          const { rows } = await sql<{ count: number }>`
            INSERT INTO identkit_window_counts AS c (key, window_start, count)
            VALUES (${key}, ${windowStart}, 1)
            ON CONFLICT (key) DO UPDATE SET
              window_start = GREATEST(c.window_start, EXCLUDED.window_start),
              count = CASE WHEN EXCLUDED.window_start > c.window_start THEN 1 ELSE c.count + 1 END
            WHERE EXCLUDED.window_start > c.window_start OR c.count < ${max}
            RETURNING c.count`.execute(db);
          if (rows.length === 0) return { limitReached: key };
        }
        return "reserved";
      },
      async get(key) {
        const row = await db
          .selectFrom("identkit_window_counts")
          .select(["window_start", "count"])
          .where("key", "=", key)
          .executeTakeFirst();
        return row ? { windowStart: row.window_start, count: row.count } : null;
      },
      async reset(key) {
        await db.deleteFrom("identkit_window_counts").where("key", "=", key).execute();
      },
      async purge({ before, limit }) {
        // Bounded: the keys first, then one DELETE that checks the rule again.
        const result = await db
          .deleteFrom("identkit_window_counts")
          .where("key", "in", (eb) =>
            eb
              .selectFrom("identkit_window_counts")
              .select("key")
              .where("window_start", "<", before)
              .limit(limit),
          )
          .where("window_start", "<", before)
          .executeTakeFirst();
        return Number(result.numDeletedRows);
      },
    },
    oauth: {
      async insertClient(c) {
        try {
          // The primary key makes a second insert of an id a no-op. Then the tombstone, in the
          // same transaction (see `hasTombstone`): a refused insert is rolled back.
          return await db
            .transaction()
            .setIsolationLevel("read committed")
            .execute(async (trx) => {
              const row = await trx
                .insertInto("identkit_oauth_clients")
                .values({
                  id: c.id,
                  secret_digest: c.secretDigest,
                  secret_digest_algorithm: c.secretDigestAlgorithm,
                  auth_method: c.authMethod,
                  grant_types: c.grantTypes,
                  redirect_uris: c.redirectUris,
                  name: c.name,
                  source: c.source,
                  created_at: c.createdAt,
                  last_used_at: c.lastUsedAt,
                })
                .onConflict((oc) => oc.column("id").doNothing())
                .returning("id")
                .executeTakeFirst();
              if (!row) return "id_taken" as const;
              if (await hasTombstone(trx, "client", c.id)) throw new RefusedByTombstone();
              return "inserted" as const;
            });
        } catch (error) {
          if (error instanceof RefusedByTombstone) return "revoked";
          throw error;
        }
      },
      async findClient(id) {
        const r = await db
          .selectFrom("identkit_oauth_clients")
          .selectAll()
          .where("id", "=", id)
          .executeTakeFirst();
        return r ? toOAuthClient(r) : null;
      },
      async markClientUsed(id, at, notAfter) {
        try {
          // Atomic: one UPDATE that matches only while the last use is old enough.
          const row = await db
            .updateTable("identkit_oauth_clients")
            .set({ last_used_at: at })
            .where("id", "=", id)
            .where((eb) =>
              eb.or([eb("last_used_at", "is", null), eb("last_used_at", "<=", notAfter)]),
            )
            .returning("id")
            .executeTakeFirst();
          return row !== undefined;
        } catch (error) {
          // A concurrent write under REPEATABLE READ: that call wrote, so this one need not.
          if (isLostRace(error)) return false;
          throw error;
        }
      },
      async upgradeClientSecret(id, oldDigest, newDigest) {
        // Atomic: compare-and-set in one UPDATE on the expected digest.
        const row = await db
          .updateTable("identkit_oauth_clients")
          .set({ secret_digest: newDigest, secret_digest_algorithm: "hmac-sha256" })
          .where("id", "=", id)
          .where("secret_digest", "=", oldDigest)
          .returning("id")
          .executeTakeFirst();
        return row !== undefined;
      },
      async deleteClient(id, at) {
        return endClient(db, id, at, false);
      },
      async reserveRegistration({ keys, windowStart }) {
        // One upsert per key, in order. Each is atomic: the row lock of ON CONFLICT DO UPDATE
        // makes the WHERE see the count of the call before, so the count never passes max.
        for (const { key, max } of keys) {
          const { rows } = await sql<{ count: number }>`
            INSERT INTO identkit_oauth_registration_counts AS c (key, window_start, count)
            VALUES (${key}, ${windowStart}, 1)
            ON CONFLICT (key, window_start)
            DO UPDATE SET count = c.count + 1 WHERE c.count < ${max}
            RETURNING c.count`.execute(db);
          if (rows.length === 0) return { limitReached: key };
        }
        return "reserved";
      },
      async insertCode(code) {
        await db
          .insertInto("identkit_oauth_codes")
          .values({
            digest: code.digest,
            client_id: code.clientId,
            account_id: code.accountId,
            redirect_uri: code.redirectUri,
            redirect_uri_explicit: code.redirectUriExplicit,
            code_challenge: code.codeChallenge,
            resource: code.resource,
            scopes: code.scopes,
            created_at: code.createdAt,
            expires_at: code.expiresAt,
          })
          .execute();
      },
      async consumeCode(digest) {
        // Atomic: one DELETE ... RETURNING. Only the call that deletes the row gets it.
        const r = await db
          .deleteFrom("identkit_oauth_codes")
          .where("digest", "=", digest)
          .returningAll()
          .executeTakeFirst();
        return r ? toOAuthCode(r) : null;
      },
      async endGrantByCode(codeDigest, at) {
        // Atomic: one DELETE ... RETURNING, and the tombstone in the same transaction.
        return db
          .transaction()
          .setIsolationLevel("read committed")
          .execute(async (trx) => {
            const r = await trx
              .deleteFrom("identkit_oauth_grants")
              .where("code_digest", "=", codeDigest)
              .returningAll()
              .executeTakeFirst();
            if (!r) return null;
            await writeTombstones(trx, "grant", [r], at);
            return toOAuthGrant(r);
          });
      },
      async insertGrant(grant, firstAccessToken, limit) {
        // READ COMMITTED whatever the database default, for the reason given at `oidcLinks`.
        return db
          .transaction()
          .setIsolationLevel("read committed")
          .execute(async (trx) => {
            // The account row lock serializes grant inserts and imports for one account, so
            // the count and the insert cannot interleave with another one's. FOR NO KEY UPDATE,
            // as at `apiTokens.insert`, so foreign key checks of other rows do not wait. Then
            // the client row, before any grant row (see `lockClientForGrant`).
            const account = await trx
              .selectFrom("identkit_accounts")
              .select("status")
              .where("id", "=", grant.accountId)
              .forNoKeyUpdate()
              .executeTakeFirst();
            if (!account || account.status !== "active") {
              return { status: "account_inactive" } as const;
            }
            await lockClientForGrant(trx, grant.clientId);
            const { live } = await trx
              .selectFrom("identkit_oauth_grants")
              .select((eb) => eb.fn.countAll<string>().as("live"))
              .where("account_id", "=", grant.accountId)
              .where("client_id", "<>", grant.clientId)
              .where("expires_at", ">", limit.at)
              .executeTakeFirstOrThrow();
            if (Number(live) >= limit.maxOtherGrants) return { status: "limit_reached" } as const;
            const replaced = await trx
              .deleteFrom("identkit_oauth_grants")
              .where("account_id", "=", grant.accountId)
              .where("client_id", "=", grant.clientId)
              .returningAll()
              .executeTakeFirst();
            if (replaced) await writeTombstones(trx, "grant", [replaced], limit.at);
            await trx.insertInto("identkit_oauth_grants").values(oauthGrantRow(grant)).execute();
            await trx
              .insertInto("identkit_oauth_access_tokens")
              .values(oauthAccessTokenRow(firstAccessToken))
              .execute();
            return {
              status: "inserted",
              replaced: replaced ? toOAuthGrant(replaced) : null,
            } as const;
          });
      },
      async importGrant(grant, limit) {
        try {
          return await db
            .transaction()
            .setIsolationLevel("read committed")
            .execute(async (trx) => {
              // The same account and client row locks as `insertGrant`.
              const account = await trx
                .selectFrom("identkit_accounts")
                .select("status")
                .where("id", "=", grant.accountId)
                .forNoKeyUpdate()
                .executeTakeFirst();
              if (account) await lockClientForGrant(trx, grant.clientId);
              const sameId = await trx
                .selectFrom("identkit_oauth_grants")
                .select("id")
                .where("id", "=", grant.id)
                .executeTakeFirst();
              if (sameId) return "id_taken";
              if (!account || account.status !== "active") return "account_inactive";
              const taken = await trx
                .selectFrom("identkit_oauth_grants")
                .select("id")
                .where("account_id", "=", grant.accountId)
                .where("client_id", "=", grant.clientId)
                .executeTakeFirst();
              if (taken) return "account_client_taken";
              const { live } = await trx
                .selectFrom("identkit_oauth_grants")
                .select((eb) => eb.fn.countAll<string>().as("live"))
                .where("account_id", "=", grant.accountId)
                .where("client_id", "<>", grant.clientId)
                .where("expires_at", ">", limit.at)
                .executeTakeFirstOrThrow();
              if (Number(live) >= limit.maxOtherGrants) return "limit_reached";
              const row = await trx
                .insertInto("identkit_oauth_grants")
                .values(oauthGrantRow(grant))
                .onConflict((oc) => oc.column("id").doNothing())
                .returning("id")
                .executeTakeFirst();
              if (!row) return "id_taken";
              // After the insert, in the same transaction (see `hasTombstone`).
              if (await hasTombstone(trx, "grant", grant.id)) throw new RefusedByTombstone();
              return "inserted";
            });
        } catch (error) {
          if (error instanceof RefusedByTombstone) return "revoked";
          throw error;
        }
      },
      async findGrantByRefreshRef(refDigest) {
        // One query: the grant and the status of its account.
        const r = await db
          .selectFrom("identkit_oauth_grants as g")
          .innerJoin("identkit_accounts as a", "a.id", "g.account_id")
          .selectAll("g")
          .select("a.status as account_status")
          .where("g.refresh_ref_digest", "=", refDigest)
          .executeTakeFirst();
        return r
          ? { grant: toOAuthGrant(r), accountStatus: oneOf(r.account_status, ACCOUNT_STATUSES) }
          : null;
      },
      async findGrant(id) {
        const r = await db
          .selectFrom("identkit_oauth_grants as g")
          .innerJoin("identkit_accounts as a", "a.id", "g.account_id")
          .selectAll("g")
          .select("a.status as account_status")
          .where("g.id", "=", id)
          .executeTakeFirst();
        return r
          ? { grant: toOAuthGrant(r), accountStatus: oneOf(r.account_status, ACCOUNT_STATUSES) }
          : null;
      },
      async rotateGrant(id, expectedGeneration, u, accessToken, pruneBefore) {
        try {
          return await db
            .transaction()
            .setIsolationLevel("read committed")
            .execute(async (trx) => {
              // Compare-and-set on the generation. Under READ COMMITTED a concurrent rotation
              // that committed first makes this UPDATE match no row after its wait.
              const row = await trx
                .updateTable("identkit_oauth_grants")
                .set({
                  generation: u.generation,
                  refresh_ref_digest: u.refreshRefDigest,
                  refresh_digest: u.refreshDigest,
                  refresh_digest_algorithm: u.refreshDigestAlgorithm,
                  previous_refresh_digest: u.previousRefreshDigest,
                  refreshed_at: u.refreshedAt,
                  refresh_expires_at: u.refreshExpiresAt,
                })
                .where("id", "=", id)
                .where("generation", "=", expectedGeneration)
                .returning("id")
                .executeTakeFirst();
              if (!row) return false;
              await trx
                .insertInto("identkit_oauth_access_tokens")
                .values(oauthAccessTokenRow(accessToken))
                .execute();
              await trx
                .deleteFrom("identkit_oauth_access_tokens")
                .where("grant_id", "=", id)
                .where("expires_at", "<=", pruneBefore)
                .execute();
              return true;
            });
        } catch (error) {
          // A serialization failure means a concurrent rotation won.
          if (isLostRace(error)) return false;
          throw error;
        }
      },
      async findAccessToken(digest) {
        // One query: the token, its grant and the status of the grant's account.
        const r = await db
          .selectFrom("identkit_oauth_access_tokens as t")
          .innerJoin("identkit_oauth_grants as g", "g.id", "t.grant_id")
          .innerJoin("identkit_accounts as a", "a.id", "g.account_id")
          .selectAll("g")
          .select([
            "t.digest as token_digest",
            "t.generation as token_generation",
            "t.scopes as token_scopes",
            "t.created_at as token_created_at",
            "t.expires_at as token_expires_at",
            "a.status as account_status",
          ])
          .where("t.digest", "=", digest)
          .executeTakeFirst();
        if (!r) return null;
        return {
          token: {
            digest: r.token_digest,
            grantId: r.id,
            generation: r.token_generation,
            scopes: [...r.token_scopes],
            createdAt: r.token_created_at,
            expiresAt: r.token_expires_at,
          },
          grant: toOAuthGrant(r),
          accountStatus: oneOf(r.account_status, ACCOUNT_STATUSES),
        };
      },
      async deleteGrant(id, match, at) {
        // Atomic: one DELETE ... RETURNING, scoped to the client or the account, and the
        // tombstone in the same transaction.
        return db
          .transaction()
          .setIsolationLevel("read committed")
          .execute(async (trx) => {
            let query = trx.deleteFrom("identkit_oauth_grants").where("id", "=", id);
            query =
              "clientId" in match
                ? query.where("client_id", "=", match.clientId)
                : query.where("account_id", "=", match.accountId);
            const r = await query.returningAll().executeTakeFirst();
            if (!r) return null;
            await writeTombstones(trx, "grant", [r], at);
            return toOAuthGrant(r);
          });
      },
      async deleteGrantsForAccount(accountId, at) {
        // One transaction: if the code delete failed after a committed grant delete, the ended
        // grants would never be returned, and a retry would find none to record.
        return db
          .transaction()
          .setIsolationLevel("read committed")
          .execute(async (trx) => {
            const rows = await trx
              .deleteFrom("identkit_oauth_grants")
              .where("account_id", "=", accountId)
              .returningAll()
              .execute();
            await trx
              .deleteFrom("identkit_oauth_codes")
              .where("account_id", "=", accountId)
              .execute();
            await writeTombstones(trx, "grant", rows, at);
            return rows.map(toOAuthGrant);
          });
      },
      async listGrants(accountId, at) {
        const rows = await db
          .selectFrom("identkit_oauth_grants")
          .selectAll()
          .where("account_id", "=", accountId)
          .where("expires_at", ">", at)
          .orderBy("created_at")
          .orderBy("id")
          .execute();
        return rows.map(toOAuthGrant);
      },
      async purge({ at, unusedBefore, idleBefore, windowBefore }) {
        // The expired grants with their tombstones in one transaction. The other expired rows
        // each on their own: they need no shared invariant, and each statement is idempotent.
        const grants = await db
          .transaction()
          .setIsolationLevel("read committed")
          .execute(async (trx) => {
            const rows = await trx
              .deleteFrom("identkit_oauth_grants")
              .where("expires_at", "<=", at)
              .returningAll()
              .execute();
            await writeTombstones(trx, "grant", rows, at);
            return rows;
          });
        const codes = await db
          .deleteFrom("identkit_oauth_codes")
          .where("expires_at", "<=", at)
          .executeTakeFirst();
        const tokens = await db
          .deleteFrom("identkit_oauth_access_tokens")
          .where("expires_at", "<=", at)
          .executeTakeFirst();
        // The clients in one READ COMMITTED transaction. First the candidates FOR UPDATE: only
        // clients past their date rule (never used and old, or used long ago) that hold no live
        // grant and no live code, in id order. So a busy client is never locked, and two
        // overlapping purges lock in the same order and never wait on each other in a cycle.
        // A grant insert or import holds a key share lock on its client until it commits, so
        // this waits for it, and one that starts later waits here and then fails on the deleted
        // client. The delete is a second statement, so its snapshot sees every grant committed
        // during the wait, and its NOT EXISTS keeps that client. A single DELETE would not: after
        // its wait it re-checks only the client row, which the grant insert did not change. A
        // grant that the client delete cascades is past its expiry (no live grant is left), so
        // it gets no tombstone; its import answers `expired` anyway.
        const deleted = await db
          .transaction()
          .setIsolationLevel("read committed")
          .execute(async (trx) => {
            const candidates = await trx
              .selectFrom("identkit_oauth_clients as c")
              .select("c.id")
              .where((eb) => purgeable(eb, { at, unusedBefore, idleBefore }))
              .orderBy("c.id")
              .forUpdate()
              .execute();
            const removed: { id: string; reason: "unused" | "idle" }[] = [];
            // In chunks, to stay far below the parameter limit of one statement.
            for (let i = 0; i < candidates.length; i += PURGE_CHUNK) {
              const rows = await trx
                .deleteFrom("identkit_oauth_clients as c")
                .where(
                  "c.id",
                  "in",
                  candidates.slice(i, i + PURGE_CHUNK).map((r) => r.id),
                )
                .where((eb) => purgeable(eb, { at, unusedBefore, idleBefore }))
                .returning(["c.id", "c.source", "c.last_used_at"])
                .execute();
              await writeTombstones(trx, "client", rows, at);
              for (const row of rows) {
                removed.push({ id: row.id, reason: row.last_used_at === null ? "unused" : "idle" });
              }
            }
            return removed;
          });
        const windows = await db
          .deleteFrom("identkit_oauth_registration_counts")
          .where("window_start", "<", windowBefore)
          .executeTakeFirst();
        return {
          clients: deleted,
          grants: grants.map(toOAuthGrant),
          codes: Number(codes.numDeletedRows),
          accessTokens: Number(tokens.numDeletedRows),
          registrationWindows: Number(windows.numDeletedRows),
        };
      },
      async findImportTombstone(kind, id) {
        const row = await db
          .selectFrom("identkit_oauth_import_tombstones")
          .select("ended_at")
          .where("kind", "=", kind)
          .where("id", "=", id)
          .executeTakeFirst();
        return row ? row.ended_at : null;
      },
      async rollBackImport(kind, id, at) {
        // A client goes as in `deleteClient`, with the same lock order, and only its grants
        // get tombstones. A grant goes in one DELETE, without a tombstone.
        if (kind === "client") return endClient(db, id, at, true);
        const row = await db
          .deleteFrom("identkit_oauth_grants")
          .where("id", "=", id)
          .where("source", "=", "import")
          .returning("id")
          .executeTakeFirst();
        return row === undefined ? null : [];
      },
    },
  };
}
