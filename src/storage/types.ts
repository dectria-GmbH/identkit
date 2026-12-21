import type { AuthMethod, StepUpMethod } from "../config.js";
import type { TotpAlgorithm, TotpDigits } from "../totp-core.js";

export type AccountStatus = "active" | "disabled";
export type AssuranceLevel = "low" | "substantial" | "high";

export interface AccountRecord {
  id: string;
  /** Normalized e-mail address. Unique: one address belongs to at most one account. */
  email: string;
  /** Random WebAuthn user handle (base64url). Not derived from the id or the address. */
  webauthnUserId: string;
  status: AccountStatus;
  createdAt: Date;
  /** Keyed hash of the verified person key. Unique: one person has at most one account. */
  personKeyDigest: string | null;
  assuranceLevel: AssuranceLevel | null;
  identityVerifiedAt: Date | null;
}

/** `sign_in_link`: a single-use sign-in link; its digest is of a 256-bit token, not a code. */
export type OtpPurpose = "sign_in" | "step_up" | "sign_in_link";

export interface OtpFlowRecord {
  id: string;
  purpose: OtpPurpose;
  email: string;
  addressDigest: string;
  /** Session the code belongs to. Set for `step_up`, null for `sign_in`. */
  sessionId: string | null;
  /**
   * Keyed hash of the `clientKey` that requested a sign-in code or link. Null for `step_up`, and
   * for a flow that a release before 0.6.0 wrote.
   */
  clientDigest: string | null;
  codeDigest: string;
  createdAt: Date;
  expiresAt: Date;
  attempts: number;
  maxAttempts: number;
  consumedAt: Date | null;
  supersededAt: Date | null;
}

/**
 * Why an invitation ended without an accept. `revoked`: by `invitations.revoke`.
 * `account_disabled`: an accept found the address's account disabled. `replaced`: a new
 * invitation for the same address and `ref` replaced it after it expired.
 */
export type InvitationEndReason = "revoked" | "account_disabled" | "replaced";

/**
 * An invitation to an address. Open: not accepted, not ended, and `expiresAt` after now. The
 * store holds only the digest of its token.
 */
export interface InvitationRecord {
  id: string;
  /** Normalized address. Stored in plain text: identkit sends to it and creates the account. */
  email: string;
  addressDigest: string;
  displayName: string | null;
  /** The host's grouping key (for example a tenant id), 1 to 128 visible ASCII characters. */
  ref: string | null;
  tokenDigest: string;
  createdAt: Date;
  expiresAt: Date;
  /** When identkit last handed the mail to the sender, also if the sender then threw. */
  lastSentAt: Date;
  acceptedAt: Date | null;
  acceptedAccountId: string | null;
  endedAt: Date | null;
  endReason: InvitationEndReason | null;
}

/**
 * `inserted`: the account exists now; `invitation` is the invitation this step accepted, or null
 * if none was required. `email_taken`: an account holds the address. `unavailable`: the required
 * invitation is not open, expired, or has another digest. `not_invited`: no invitation was
 * required and the address has no open one.
 */
export type InsertInvitedAccountResult =
  | { status: "inserted"; invitation: InvitationRecord | null }
  | { status: "email_taken" }
  | { status: "unavailable" }
  | { status: "not_invited" };

export type ReserveAttemptResult =
  | { status: "reserved"; attempts: number }
  | { status: "exhausted" }
  | { status: "unavailable" };

export interface ThrottleResult {
  allowed: boolean;
  lockedUntil: Date | null;
  /** True if this call caused the lock. */
  lockedNow: boolean;
}

export interface ThrottleRule {
  /** Attempts per window. */
  maxFailures: number;
  windowSeconds: number;
  /** Attempts since the last reset, across windows. */
  maxConsecutiveFailures: number;
  lockSeconds: number;
  maxLockSeconds: number;
}

export type SessionState = "pending_second_factor" | "complete";

export interface StepUpRecord {
  method: StepUpMethod;
  at: Date;
}

/**
 * `interactive`: a browser or app session from a sign-in. `device`: a device session from
 * `devices.create`, with its own token prefix and a fixed absolute end.
 */
export type SessionKind = "interactive" | "device";

/** Algorithm of the public key that a device session is bound to. */
export type DeviceKeyAlgorithm = "ES256" | "EdDSA";

/** The device part of a device session. Null for an interactive session. */
export interface DeviceBindingRecord {
  /** The consumer's device id, 1 to 128 visible ASCII characters. */
  id: string;
  name: string | null;
  platform: string | null;
  /** The public JWK as JSON, or null if the session has no bound key. */
  publicKey: string | null;
  keyAlgorithm: DeviceKeyAlgorithm | null;
  /** When the first session of the refresh chain was created. Refreshes never pass its limit. */
  chainStartedAt: Date;
  /** Digest of the token before the current one, after a refresh; else null. */
  previousTokenDigest: string | null;
  /** When the current token was first used by `devices.validate`; null while it is unused. */
  tokenUsedAt: Date | null;
  refreshedAt: Date | null;
}

export interface SessionRecord {
  id: string;
  accountId: string;
  tokenDigest: string;
  state: SessionState;
  authMethods: AuthMethod[];
  createdAt: Date;
  lastSeenAt: Date;
  absoluteExpiresAt: Date;
  stepUp: StepUpRecord | null;
  revokedAt: Date | null;
  revokeReason: string | null;
  /** Missing reads as `interactive`, so a record of an earlier release keeps its meaning. */
  kind?: SessionKind;
  /** Set for a device session, else missing or null. */
  device?: DeviceBindingRecord | null;
}

/** The fields that a device session refresh writes. `tokenUsedAt` becomes null. */
export interface DeviceSessionRefresh {
  tokenDigest: string;
  previousTokenDigest: string;
  absoluteExpiresAt: Date;
  lastSeenAt: Date;
  refreshedAt: Date;
}

/**
 * `replaced`: the earlier sessions of the same account and device that the insert revoked.
 * `limit_reached`: the account holds `maxLive` or more live device sessions of other devices.
 * `account_inactive`: the account is missing or not active. `device_taken`: with
 * `exclusiveDeviceId`, another account holds a live session for the device id. `id_taken`: a
 * session with this id exists. `source_revoked`: the source session is revoked or missing.
 */
export type InsertDeviceSessionResult =
  | { status: "inserted"; replaced: string[] }
  | { status: "limit_reached" }
  | { status: "account_inactive" }
  | { status: "device_taken" }
  | { status: "id_taken" }
  | { status: "source_revoked" };

/**
 * A device session found by digest, and which of its digests matched. `retired`: a token that
 * the session gave up at a refresh (the token before the previous one, or the unused token that
 * a lost-response refresh replaced). The session keeps every retired digest for its life.
 */
export interface DeviceSessionLookup {
  record: SessionRecord;
  matched: "current" | "previous" | "retired";
}

/**
 * The digests of a device session as `refresh` read them, and which one the caller presented.
 * `previous`: a lost-response refresh.
 */
export interface DeviceSessionRefreshMatch {
  matched: "current" | "previous";
  tokenDigest: string;
  previousTokenDigest: string | null;
}

export interface SessionUpdate {
  state: SessionState;
  authMethods: AuthMethod[];
  stepUp: StepUpRecord | null;
  lastSeenAt: Date;
  absoluteExpiresAt: Date;
}

export interface CredentialRecord {
  /** Credential id (base64url). */
  id: string;
  accountId: string;
  /** COSE public key. */
  publicKey: Uint8Array;
  counter: number;
  transports: string[];
  deviceType: "singleDevice" | "multiDevice";
  backedUp: boolean;
  createdAt: Date;
  lastUsedAt: Date | null;
  /**
   * When the registration that created it completed. A credential with null here is still
   * being registered: the store hides it from every read, so it cannot be used yet.
   */
  activatedAt: Date | null;
}

/** `approval_code`: a pending approval that waits for a TOTP code, not a WebAuthn challenge. */
/** `device_proof`: a challenge that a device signs with its bound key to refresh its session. */
export type ChallengePurpose =
  | "registration"
  | "sign_in"
  | "second_factor"
  | "step_up"
  | "approval"
  | "approval_code"
  | "device_proof";

export interface ChallengeRecord {
  id: string;
  /** Keyed hash of the challenge string (base64url) that the client signs. */
  challengeDigest: string;
  purpose: ChallengePurpose;
  accountId: string | null;
  sessionId: string | null;
  enrollmentTokenDigest: string | null;
  /** For approvals: SHA-256 hex of the payload that the challenge commits to. */
  payloadHash: string | null;
  /** For approvals: random nonce (base64url) mixed into the challenge. */
  nonce: string | null;
  createdAt: Date;
  expiresAt: Date;
}

export interface TotpFactorRecord {
  id: string;
  accountId: string;
  /** The secret, sealed by the `SecretSealer` for this factor id and account. Never plain. */
  sealedSecret: string;
  algorithm: TotpAlgorithm;
  digits: TotpDigits;
  createdAt: Date;
  /** Session that started the enrolment. Only that session can confirm it. */
  enrolmentSessionId: string | null;
  /** Null until a first valid code confirmed the enrolment. The store hides pending factors. */
  activatedAt: Date | null;
  /** Latest accepted time step. A step at or below it is never accepted again. */
  lastUsedStep: number | null;
  lastUsedAt: Date | null;
}

export interface EnrollmentTokenRecord {
  tokenDigest: string;
  accountId: string;
  createdAt: Date;
  expiresAt: Date;
  consumedAt: Date | null;
  /** Set when a newer token or an administrative revocation replaced it. Never cleared. */
  revokedAt: Date | null;
}

/** One recovery code of an account. identkit stores only its keyed hash. */
export interface RecoveryCodeRecord {
  id: string;
  accountId: string;
  /** The set the code belongs to. `generate` replaces the whole set. */
  setId: string;
  /** Keyed hash of the account id and the normalized code. Unique. */
  codeDigest: string;
  createdAt: Date;
  /** Set when the code was redeemed. Never cleared. */
  usedAt: Date | null;
}

/** The recovery code set of an account, without digests. */
export interface RecoveryCodeSetSummary {
  setId: string;
  createdAt: Date;
  total: number;
  unused: number;
}

/** `processing`: the vendor reported success and identkit is linking the person. */
export type VerificationStatus =
  | "pending"
  | "processing"
  | "verified"
  | "failed"
  | "expired"
  | "conflict";

export interface VerificationRecord {
  id: string;
  accountId: string;
  vendorReference: string | null;
  status: VerificationStatus;
  assuranceLevel: AssuranceLevel | null;
  evidenceReference: string | null;
  failureReason: string | null;
  createdAt: Date;
  expiresAt: Date;
  completedAt: Date | null;
}

/** Kind of an external identity provider. It decides the shape of the link key. */
export type OidcProviderKind = "microsoft" | "google" | "oidc";

/** `sign_in`: bound at a first sign-in. `import`: recorded by `oidc.importLink`. */
export type OidcLinkSource = "sign_in" | "import";

/**
 * Link between an account and a subject at an external OpenID Connect provider. The link key
 * identifies the subject, never the e-mail address: Microsoft (tenant id, object id), Google
 * (subject), any other provider (issuer, subject).
 */
export interface OidcLinkRecord {
  id: string;
  accountId: string;
  /** Canonical, unique: a JSON array such as `["microsoft","<tid>","<oid>"]`. */
  linkKey: string;
  provider: OidcProviderKind;
  /** The issuer of the subject's ID tokens. For Microsoft the tenant's v2.0 issuer. */
  issuer: string;
  /** Microsoft: the object id (`oid`). Google and others: `sub`. */
  subject: string;
  /** Microsoft tenant id (`tid`); null for other providers. */
  tenantId: string | null;
  source: OidcLinkSource;
  createdAt: Date;
}

/**
 * `link_taken`: a link with this key exists (for this or another account). `account_has_link`:
 * the insert was exclusive and the account already has a link.
 */
export type InsertOidcLinkResult = "inserted" | "link_taken" | "account_has_link";

/**
 * How the stored digest of a personal API token was made. `hmac-sha256`: the keyed HMAC of the
 * `SecretHasher` (purpose `api-token`), for every token that identkit creates. `sha256`: an
 * unkeyed SHA-256 hex digest of the whole token, only for tokens imported from an earlier
 * system. It is weaker: whoever reads the table can test guesses offline without a key.
 */
export type ApiTokenDigestAlgorithm = "hmac-sha256" | "sha256";

/** `created`: by `apiTokens.create`. `import`: by `apiTokens.import`. */
export type ApiTokenSource = "created" | "import";

/** A personal API token. The store holds only its digest, never the token. */
export interface ApiTokenRecord {
  id: string;
  accountId: string;
  /** A label the owner chose, at most 64 characters. */
  name: string;
  /** Opaque scope strings, stored and returned as given. */
  scopes: string[];
  /** Lowercase hex digest of the whole token. Unique. */
  digest: string;
  digestAlgorithm: ApiTokenDigestAlgorithm;
  source: ApiTokenSource;
  createdAt: Date;
  expiresAt: Date;
  /** Updated at most once per `lastUsedIntervalSeconds`. */
  lastUsedAt: Date | null;
  revokedAt: Date | null;
  revokeReason: string | null;
}

/** A token found by digest, with the status of its account from the same read. */
export interface ApiTokenLookup {
  record: ApiTokenRecord;
  accountStatus: AccountStatus;
}

/**
 * `limit_reached`: the account has `maxActive` active tokens (not revoked, not expired) already.
 * `digest_taken`: a token with this digest exists, revoked or not, for any account.
 */
export type InsertApiTokenResult = "inserted" | "limit_reached" | "digest_taken";

/**
 * How the stored digest of an agent token was made: as for API tokens, `hmac-sha256` (purpose
 * `agent-token`) for every token identkit creates, `sha256` only for imported tokens.
 */
export type AgentDigestAlgorithm = "hmac-sha256" | "sha256";

/** `created`: by `agents.create`. `import`: by `agents.import`. */
export type AgentSource = "created" | "import";

/**
 * A delegated agent: an identity that acts for its account (the principal) with its own token.
 * The store holds only the token's digest. The id stays when the token rotates.
 */
export interface AgentRecord {
  id: string;
  /** The principal. */
  accountId: string;
  /** A label the principal chose, at most 64 characters. */
  name: string;
  /** Opaque scope strings, stored and returned as given. */
  scopes: string[];
  /** An opaque reference of the application (for example its grant id), or null. */
  ref: string | null;
  /** Lowercase hex digest of the whole current token. Unique. */
  digest: string;
  digestAlgorithm: AgentDigestAlgorithm;
  source: AgentSource;
  /** The session that created the agent; null for an import. */
  createdBySessionId: string | null;
  createdAt: Date;
  expiresAt: Date;
  /** Updated at most once per `lastUsedIntervalSeconds`. */
  lastUsedAt: Date | null;
  revokedAt: Date | null;
  revokeReason: string | null;
}

/** An agent found by digest, with the status of its account from the same read. */
export interface AgentLookup {
  record: AgentRecord;
  accountStatus: AccountStatus;
}

/**
 * `limit_reached`: the account has `maxActive` live agents (not revoked, `expiresAt` after `at`).
 * `account_inactive`: the account is missing or not active. `id_taken`: an agent with this id
 * exists. `digest_taken`: an agent with this digest exists. `session_ended`: the agent names a
 * `createdBySessionId`, and that session is missing, of another account, revoked, or its
 * `absoluteExpiresAt` is at or before `at`. Each leaves every row as it was.
 */
export type InsertAgentResult =
  | "inserted"
  | "limit_reached"
  | "account_inactive"
  | "id_taken"
  | "digest_taken"
  | "session_ended";

export type LinkPersonResult =
  | "linked"
  | "already_linked"
  | "person_linked_elsewhere"
  | "account_has_other_person";

/** How an OAuth client authenticates at the token and revocation endpoints (RFC 7591). */
export type OAuthClientAuthMethod = "none" | "client_secret_basic" | "client_secret_post";

/**
 * How a stored OAuth secret digest was made. `hmac-sha256`: the keyed HMAC of the
 * `SecretHasher`, for every secret that identkit issues. `sha256`: an unkeyed SHA-256 hex digest,
 * only for client secrets and refresh tokens imported from an earlier system.
 */
export type OAuthDigestAlgorithm = "hmac-sha256" | "sha256";

/** `dynamic`: by dynamic client registration (RFC 7591). `import`: by `oauth.importClient`. */
export type OAuthClientSource = "dynamic" | "import";

/** `created`: by a code exchange. `import`: by `oauth.importGrant`. */
export type OAuthGrantSource = "created" | "import";

/**
 * What an import tombstone names. Every built-in store keeps one for each imported grant and
 * each imported client that ended, so that a later import of the same id answers `revoked`.
 */
export type OAuthImportTombstoneKind = "grant" | "client";

/** A registered OAuth client. The store holds only the digest of its secret. */
export interface OAuthClientRecord {
  /** The public `client_id`. */
  id: string;
  /** Lowercase hex digest of the client secret; null for a public client. */
  secretDigest: string | null;
  secretDigestAlgorithm: OAuthDigestAlgorithm | null;
  authMethod: OAuthClientAuthMethod;
  /** As registered, for example `["authorization_code", "refresh_token"]`. */
  grantTypes: string[];
  /** Exact strings, as registered. */
  redirectUris: string[];
  /** The registered `client_name` after identkit removed unsafe characters, or null. */
  name: string | null;
  source: OAuthClientSource;
  createdAt: Date;
  /** Written at an approval (at most twice a day) and a refresh (at most once a day). */
  lastUsedAt: Date | null;
}

/**
 * The consent of one account for one client. At most one per (account, client). Ending it is a
 * delete: its access tokens go with it, and every token of it stops at once.
 */
export interface OAuthGrantRecord {
  id: string;
  accountId: string;
  clientId: string;
  /** Opaque scope strings, stored as granted. */
  scopes: string[];
  /** The resource (RFC 8707) that every token of the grant is for. */
  resource: string;
  createdAt: Date;
  /** Absolute end of the grant. */
  expiresAt: Date;
  /** Counts the refresh rotations; the first tokens have generation 1. */
  generation: number;
  /** Digest of the fixed part of the refresh token. Unique; null until the grant has one. */
  refreshRefDigest: string | null;
  /** Digest of the current refresh token; null if the client gets none. */
  refreshDigest: string | null;
  refreshDigestAlgorithm: OAuthDigestAlgorithm | null;
  /** Digest of the refresh token before the current one, for the race grace. */
  previousRefreshDigest: string | null;
  /** Time of the last rotation, or null. */
  refreshedAt: Date | null;
  refreshExpiresAt: Date | null;
  /** Digest of the authorization code that created the grant. Unique. */
  codeDigest: string | null;
  source: OAuthGrantSource;
}

/** One issued access token. The store holds only its digest. */
export interface OAuthAccessTokenRecord {
  /** Lowercase hex digest of the whole token. Unique. */
  digest: string;
  grantId: string;
  /** The grant generation that issued it. */
  generation: number;
  /** The token's own scopes: the grant's, or fewer. */
  scopes: string[];
  createdAt: Date;
  expiresAt: Date;
}

/** An authorization code in flight. Single use; the store holds only its digest. */
export interface OAuthCodeRecord {
  digest: string;
  clientId: string;
  accountId: string;
  /** The redirect URI of the authorization request, exactly. */
  redirectUri: string;
  /**
   * True if the authorization request named `redirect_uri`. Only then must the token request
   * name it too (RFC 6749 section 4.1.3); a token request that names it must match either way.
   */
  redirectUriExplicit: boolean;
  /** The S256 code challenge (RFC 7636). */
  codeChallenge: string;
  resource: string;
  scopes: string[];
  createdAt: Date;
  expiresAt: Date;
}

/** A grant with the status of its account, read in one query. */
export interface OAuthGrantLookup {
  grant: OAuthGrantRecord;
  accountStatus: AccountStatus;
}

/** An access token with its grant and the status of the grant's account, read in one query. */
export interface OAuthAccessTokenLookup {
  token: OAuthAccessTokenRecord;
  grant: OAuthGrantRecord;
  accountStatus: AccountStatus;
}

/** The fields that a refresh rotation writes. */
export interface OAuthGrantRotation {
  /** The new generation: the expected one plus one. */
  generation: number;
  refreshRefDigest: string;
  refreshDigest: string;
  refreshDigestAlgorithm: OAuthDigestAlgorithm;
  previousRefreshDigest: string | null;
  refreshedAt: Date;
  refreshExpiresAt: Date;
}

/**
 * `limit_reached`: the account holds `maxOtherGrants` or more live grants of other clients.
 * `account_inactive`: the account is missing or not active.
 */
export type InsertOAuthGrantResult =
  | { status: "inserted"; replaced: OAuthGrantRecord | null }
  | { status: "limit_reached" }
  | { status: "account_inactive" };

/**
 * `id_taken`: a grant with this id exists. `account_client_taken`: the account holds a grant of
 * this client. `revoked`: a tombstone names the id. Others as for `InsertOAuthGrantResult`.
 */
export type ImportOAuthGrantStoreResult =
  | "inserted"
  | "id_taken"
  | "account_client_taken"
  | "limit_reached"
  | "account_inactive"
  | "revoked";

/** What `oauth.purge` removed in the store. */
export interface OAuthPurgeStoreResult {
  clients: { id: string; reason: "unused" | "idle" }[];
  /** Grants past their `expiresAt`. */
  grants: OAuthGrantRecord[];
  codes: number;
  accessTokens: number;
  /**
   * Rows deleted from the registration counts of `reserveRegistration`.
   *
   * @deprecated Counts only rows that an earlier release wrote. Removed in 1.0.
   */
  registrationWindows: number;
}

/**
 * Storage port. Every method that guards a security rule is atomic on its own, so two
 * concurrent calls cannot both pass a single-use or limit check.
 */
export interface IdentkitStore {
  accounts: {
    insert(account: AccountRecord): Promise<"inserted" | "email_taken">;
    findById(id: string): Promise<AccountRecord | null>;
    findByEmail(email: string): Promise<AccountRecord | null>;
    setStatus(id: string, status: AccountStatus): Promise<void>;
    /** Links a person to an account. Fails if the person is linked to another account. */
    linkPerson(
      id: string,
      personKeyDigest: string,
      assuranceLevel: AssuranceLevel,
      at: Date,
    ): Promise<LinkPersonResult>;
  };
  otp: {
    /**
     * Atomically checks the send cooldown for `gateKey` and, if it elapsed, records `at`
     * as the last send. `claimed` is false while the cooldown runs.
     */
    claimSendSlot(
      gateKey: string,
      at: Date,
      cooldownSeconds: number,
    ): Promise<{ claimed: boolean; nextAllowedAt: Date }>;
    /**
     * Marks the open flows of the address, purpose and client as superseded. A null
     * `clientDigest` matches only flows without one (step-up, and flows written before 0.6.0).
     */
    supersedeOpen(
      scope: { addressDigest: string; purpose: OtpPurpose; clientDigest: string | null },
      at: Date,
    ): Promise<void>;
    insert(flow: OtpFlowRecord): Promise<void>;
    findById(id: string): Promise<OtpFlowRecord | null>;
    /**
     * Atomically counts one attempt if the flow is open (not consumed, not superseded,
     * not expired at `at`) and below its attempt limit.
     */
    reserveAttempt(id: string, at: Date): Promise<ReserveAttemptResult>;
    /** Atomically marks an open flow consumed. Returns false if it was not open. */
    consume(id: string, at: Date): Promise<boolean>;
    /**
     * Deletes at most `limit` flows that expired before `before`, and at most `limit` send
     * gates whose last send was before `before`. Returns how many of each.
     */
    purge(options: { before: Date; limit: number }): Promise<{ flows: number; sendGates: number }>;
  };
  throttle: {
    /**
     * Atomically counts one attempt for `key` under `rule`: both limits, the timed release and
     * the doubling lock. A custom store must call `applyThrottle` (exported by identkit) on the
     * stored state inside its own atomic section and save every field of the result; a store
     * that skips a field skips a limit. For a key without stored state, pass `null`. Returns
     * the `result` of `applyThrottle`.
     */
    reserve(key: string, at: Date, rule: ThrottleRule): Promise<ThrottleResult>;
    /** The stored `lockedUntil` while `at` is before it, else null. Writes nothing. */
    peek(key: string, at: Date): Promise<Date | null>;
    /**
     * Removes every field of the key: attempts, window, lock, lock count and consecutive count.
     * A reset that keeps the consecutive count or the lock count leaves a success or an unlock
     * incomplete.
     */
    reset(key: string): Promise<void>;
    /**
     * `reset` of every key that starts with `prefix`, compared character by character (no
     * collation, no pattern characters). identkit passes a prefix that ends with `:`.
     */
    resetPrefix(prefix: string): Promise<void>;
    /**
     * Deletes at most `limit` rows of keys that start with `prefix` (compared as in
     * `resetPrefix`) whose window started before `before` and that have no lock ending at or
     * after `before`. A running lock is never deleted. Returns how many.
     */
    purge(options: { prefix: string; before: Date; limit: number }): Promise<number>;
  };
  sessions: {
    insert(session: SessionRecord): Promise<void>;
    findByTokenDigest(digest: string): Promise<SessionRecord | null>;
    findById(id: string): Promise<SessionRecord | null>;
    touch(id: string, at: Date): Promise<void>;
    /**
     * Atomically replaces the token of a live session. Returns false if the session is
     * revoked or its token is no longer `oldDigest`.
     */
    rotate(
      id: string,
      oldDigest: string,
      newDigest: string,
      update: SessionUpdate,
    ): Promise<boolean>;
    /** Returns true if this call revoked the session. */
    revoke(id: string, at: Date, reason: string): Promise<boolean>;
    /**
     * Revokes all live sessions of the account except `exceptId`. Returns their ids. With
     * `options.kinds`, only sessions of those kinds (a row without a kind is `interactive`). A
     * store of an earlier release ignores the option and revokes every kind, which is the safe
     * direction; a store with `deviceSessions` must honour it.
     */
    revokeAllForAccount(
      accountId: string,
      at: Date,
      reason: string,
      exceptId?: string,
      options?: { kinds?: readonly SessionKind[] },
    ): Promise<string[]>;
  };
  credentials: {
    /** Inserts as given. An id that exists, active or not, is a duplicate. */
    insert(credential: CredentialRecord): Promise<"inserted" | "duplicate">;
    /**
     * Marks the pending credential with this id, account and public key active. Returns false
     * if it is gone or another registration's row now holds the id.
     */
    activate(id: string, accountId: string, publicKey: Uint8Array, at: Date): Promise<boolean>;
    /** Active credentials only. */
    findById(id: string): Promise<CredentialRecord | null>;
    /** Active credentials only. */
    listByAccount(accountId: string): Promise<CredentialRecord[]>;
    /** Compare-and-set of the signature counter of an active credential. */
    updateCounter(id: string, expected: number, next: number, usedAt: Date): Promise<boolean>;
    /** Deletes the credential of the account, pending or active; with `publicKey` only that row. */
    delete(id: string, accountId: string, publicKey?: Uint8Array): Promise<boolean>;
  };
  challenges: {
    insert(challenge: ChallengeRecord): Promise<void>;
    /**
     * Atomically removes and returns the challenge with this digest and purpose. A challenge
     * of another purpose stays, so one ceremony cannot destroy another one's challenge. A store
     * may answer null and keep the row after a lost database race; a later call can then still
     * consume it until it expires. It never returns one challenge twice.
     */
    consumeByDigest(digest: string, purpose: ChallengePurpose): Promise<ChallengeRecord | null>;
    /**
     * Deletes at most `limit` challenges of any purpose whose `expiresAt` is before `before`.
     * Returns how many it deleted. A purge that races with `consumeByDigest` of the same
     * challenge throws in neither call, and exactly one of them removes the row. Optional, so a
     * store written for an earlier release still fits the type; `passkeys.purge` throws
     * `NotConfiguredError("store.challenges.purge")` for a store without it. The built-in stores
     * implement it.
     */
    purge?(options: { before: Date; limit: number }): Promise<number>;
  };
  totp: {
    insert(factor: TotpFactorRecord): Promise<void>;
    /** A pending (not yet confirmed) factor by id. */
    findPending(id: string): Promise<TotpFactorRecord | null>;
    /** The active factor of the account. An account has at most one. */
    findActive(accountId: string): Promise<TotpFactorRecord | null>;
    /**
     * Atomically activates the pending factor and records `step` as its latest used step.
     * Returns false if it is gone, already active, or the account has another active factor.
     */
    activate(id: string, accountId: string, step: number, at: Date): Promise<boolean>;
    /**
     * Atomically records `step` as the latest used step of the active factor, only if it is
     * above the stored one. Returns false otherwise, so a time step is accepted once.
     */
    recordStep(id: string, accountId: string, step: number, at: Date): Promise<boolean>;
    /** Deletes the factor of the account, pending or active. */
    delete(id: string, accountId: string): Promise<boolean>;
    /**
     * Deletes every factor of the account, pending and active, and returns how many went.
     * A pending factor deleted here can no longer be activated.
     */
    deleteAllForAccount(accountId: string): Promise<number>;
    /** Compare-and-set of the sealed secret, for key rotation. */
    replaceSealedSecret(id: string, expected: string, next: string): Promise<boolean>;
    /**
     * Deletes at most `limit` pending factors (`activatedAt` null) whose `createdAt` is before
     * `createdBefore`, and returns how many it deleted. An active factor stays, also one that a
     * concurrent `activate` activated. Optional, so a store written for an earlier release
     * still fits the type; `totp.purge` throws `NotConfiguredError("store.totp.purgePending")`
     * for a store without it. The built-in stores implement it.
     */
    purgePending?(options: { createdBefore: Date; limit: number }): Promise<number>;
  };
  enrollment: {
    /**
     * Atomically revokes every earlier token of the account, also consumed ones, and inserts
     * this one. Two concurrent calls leave at most one token that is not revoked.
     */
    issue(token: EnrollmentTokenRecord): Promise<void>;
    findByDigest(digest: string): Promise<EnrollmentTokenRecord | null>;
    /** Atomically consumes an unexpired, unconsumed token that is not revoked. */
    consume(digest: string, at: Date): Promise<EnrollmentTokenRecord | null>;
    /**
     * Revokes every token of the account that is not revoked yet, also consumed ones, and
     * returns how many it revoked. Serialize it with `issue` for the same account (the
     * PostgreSQL store locks the account row); otherwise a token issued at the same moment
     * can stay usable.
     */
    revokeAllForAccount(accountId: string, at: Date): Promise<number>;
  };
  verifications: {
    insert(record: VerificationRecord): Promise<void>;
    findById(id: string): Promise<VerificationRecord | null>;
    findByVendorReference(reference: string): Promise<VerificationRecord | null>;
    setVendorReference(id: string, reference: string): Promise<void>;
    /** Moves a pending verification to `processing`. Returns false if it was not pending. */
    claim(id: string): Promise<boolean>;
    /** Moves a processing verification to a final state. Returns false if it was not processing. */
    finalize(
      id: string,
      update: Pick<
        VerificationRecord,
        "status" | "assuranceLevel" | "evidenceReference" | "failureReason" | "completedAt"
      >,
    ): Promise<boolean>;
    /** Moves a pending verification to a final state. Returns false if it was not pending. */
    complete(
      id: string,
      update: Pick<
        VerificationRecord,
        "status" | "assuranceLevel" | "evidenceReference" | "failureReason" | "completedAt"
      >,
    ): Promise<boolean>;
  };
  /**
   * Links to external OpenID Connect subjects. Optional, so a store written for an earlier
   * release still fits the type; `createIdentkit` throws `NotConfiguredError` if the `oidc`
   * option is set and the store has no `oidcLinks`. The built-in stores implement it.
   */
  oidcLinks?: {
    /**
     * Atomically inserts the link unless a link with its key exists (`link_taken`). With
     * `exclusive`, also unless the account has any link (`account_has_link`); two concurrent
     * exclusive inserts for one account leave at most one link.
     */
    insert(link: OidcLinkRecord, options: { exclusive: boolean }): Promise<InsertOidcLinkResult>;
    findByKey(linkKey: string): Promise<OidcLinkRecord | null>;
    /** The links of the account, oldest first. */
    listByAccount(accountId: string): Promise<OidcLinkRecord[]>;
    /** Deletes the link of the account. Returns false if there is none with this id. */
    delete(id: string, accountId: string): Promise<boolean>;
  };
  /**
   * Device sessions: rows of the session table with kind `device`. Optional, so a store written
   * for an earlier release still fits the type; `createIdentkit` throws `NotConfiguredError` if
   * the `devices` option is set and the store has no `deviceSessions`. The built-in stores
   * implement it. `sessions.findById`, `findByTokenDigest` and `revoke` return and revoke device
   * sessions too, with `kind` and `device`.
   */
  deviceSessions?: {
    /**
     * Atomically: if the account is active, and holds fewer than `options.maxLive` live device
     * sessions of other devices, and (with `exclusiveDeviceId`) no other account holds a live
     * session for the device id, revokes every unrevoked session of the account and device id
     * (reason `replaced`) and inserts the session. Live means not revoked, `absoluteExpiresAt`
     * after `at`, and, with `idleSince`, `lastSeenAt` after it. Concurrent inserts never exceed
     * the cap and never leave two unrevoked sessions for one account and device. `id_taken`
     * leaves every row as it was.
     *
     * With `source`, the same atomic step also needs the session `source.sessionId` to be
     * unrevoked (else `source_revoked`, and every row stays as it was), and with a
     * `source.revokeReason` it revokes that session. A concurrent revoke of the source either
     * runs before (the insert answers `source_revoked`) or after (and then sees the new row).
     */
    insert(
      session: SessionRecord,
      options: {
        maxLive: number;
        at: Date;
        idleSince: Date | null;
        exclusiveDeviceId: boolean;
        source?: { sessionId: string; revokeReason: string | null };
      },
    ): Promise<InsertDeviceSessionResult>;
    /**
     * One read: the device session whose current, previous or one of whose retired token
     * digests is `digest`.
     */
    findByAnyDigest(digest: string): Promise<DeviceSessionLookup | null>;
    /**
     * Live device sessions of the account (as at `insert`: with `idleSince`, `lastSeenAt` after
     * it), oldest first.
     */
    listLive(
      accountId: string,
      at: Date,
      limit: number,
      idleSince: Date | null,
    ): Promise<SessionRecord[]>;
    /**
     * Atomically, on the unrevoked device session `id` whose current token digest is
     * `tokenDigest`: sets `tokenUsedAt` to `at` if it is null, and `lastSeenAt` to `at` if it is
     * at most `notAfter`. Returns false if no such session exists (revoked, or the token
     * changed), so a caller can fail closed.
     */
    markSeen(id: string, tokenDigest: string, at: Date, notAfter: Date): Promise<boolean>;
    /**
     * Compare-and-set of a refresh, atomic: matches the unrevoked device session `id` whose
     * current and previous digests are still `read.tokenDigest` and `read.previousTokenDigest`
     * and, for `matched: "previous"` (a lost-response refresh), whose current token is unused.
     * Writes `update`, sets `tokenUsedAt` to null and retires one digest in the same step (at
     * `update.refreshedAt`): the previous one (if any) for `matched: "current"`, the current one
     * for `matched: "previous"`.
     * A retired digest stays findable by `findByAnyDigest` for the life of the session. Of
     * concurrent refreshes from one read exactly one returns true.
     */
    refresh(
      id: string,
      read: DeviceSessionRefreshMatch,
      update: DeviceSessionRefresh,
    ): Promise<boolean>;
  };
  /**
   * Delegated agents. Optional, so a store written for an earlier release still fits the type;
   * `createIdentkit` throws `NotConfiguredError` if the `agents` option is set and the store has
   * no `agents`. The built-in stores implement it. An account delete removes its agents.
   */
  agents?: {
    /**
     * Atomically inserts the agent if its account is active and holds fewer than
     * `limit.maxActive` live agents at `limit.at` (live: not revoked, `expiresAt` after `at`).
     * Concurrent inserts for one account never leave more than `limit.maxActive` live agents.
     * Every result but `inserted` leaves every row as it was.
     *
     * If `agent.createdBySessionId` is not null, the same atomic step also needs that session to
     * be of the agent's account, unrevoked, and with `absoluteExpiresAt` after `limit.at` (else
     * `session_ended`). A concurrent revoke of the session either runs before (the insert
     * answers `session_ended`) or after (and a later `revokeAllForAccount` sees the new agent).
     */
    insert(agent: AgentRecord, limit: { maxActive: number; at: Date }): Promise<InsertAgentResult>;
    /**
     * The agents whose digest is one of `digests`, revoked and expired ones included, each with
     * the status of its account, read in one query. identkit passes at most two digests.
     */
    findByDigests(digests: readonly string[]): Promise<AgentLookup[]>;
    findById(id: string): Promise<AgentRecord | null>;
    /**
     * The agents of the account, oldest first (by `createdAt`, then id), at most `limit`. Only
     * live ones (not revoked, `expiresAt` after `at`), or with `includeEnded` all of them.
     */
    listByAccount(
      accountId: string,
      options: { at: Date; includeEnded: boolean; limit: number },
    ): Promise<AgentRecord[]>;
    /**
     * Atomically sets `lastUsedAt` to `at` if the agent is not revoked and its `lastUsedAt` is
     * null or at most `notAfter`. Returns false otherwise, so of concurrent calls one writes.
     */
    markUsed(id: string, at: Date, notAfter: Date): Promise<boolean>;
    /**
     * Compare-and-set of the token: if the unrevoked agent `id` of the account has the digest
     * `oldDigest`, writes `next`. Of concurrent calls with one `oldDigest` exactly one returns
     * true.
     */
    replaceDigest(
      id: string,
      accountId: string,
      oldDigest: string,
      next: { digest: string; digestAlgorithm: AgentDigestAlgorithm },
    ): Promise<boolean>;
    /** Revokes the agent of the account. Returns true if this call revoked it. */
    revoke(id: string, accountId: string, at: Date, reason: string): Promise<boolean>;
    /** Revokes every agent of the account that is not revoked yet. Returns their ids. */
    revokeAllForAccount(accountId: string, at: Date, reason: string): Promise<string[]>;
    /** Deletes the agent of the account, for a rollback. Returns false if it is gone. */
    delete(id: string, accountId: string): Promise<boolean>;
    /**
     * Deletes at most `limit` ended agents: revoked at or before `before`, or expired at or
     * before it. Returns how many it deleted.
     */
    purge(options: { before: Date; limit: number }): Promise<number>;
  };
  /**
   * Personal API tokens. Optional, so a store written for an earlier release still fits the
   * type; `createIdentkit` throws `NotConfiguredError` if the `apiTokens` option is set and the
   * store has no `apiTokens`. The built-in stores implement it.
   */
  apiTokens?: {
    /**
     * Atomically inserts the token unless a token with its digest exists (`digest_taken`) or
     * the account has `limit.maxActive` or more active tokens at `limit.at` (`limit_reached`).
     * Active means not revoked and `expiresAt` after `limit.at`. Concurrent inserts for one
     * account never leave more than `limit.maxActive` active tokens.
     */
    insert(
      token: ApiTokenRecord,
      limit: { maxActive: number; at: Date },
    ): Promise<InsertApiTokenResult>;
    /**
     * The tokens whose digest is one of `digests`, revoked and expired ones included, each with
     * the status of its account, read in one query. identkit passes at most two digests.
     */
    findByDigests(digests: readonly string[]): Promise<ApiTokenLookup[]>;
    /** The tokens of the account that are not revoked, expired ones included, oldest first. */
    listByAccount(accountId: string): Promise<ApiTokenRecord[]>;
    /**
     * Atomically sets `lastUsedAt` to `at` if the token is not revoked and its `lastUsedAt` is
     * null or at most `notAfter`. Returns false otherwise, so of concurrent calls one writes.
     */
    markUsed(id: string, at: Date, notAfter: Date): Promise<boolean>;
    /** Revokes the token of the account. Returns true if this call revoked it. */
    revoke(id: string, accountId: string, at: Date, reason: string): Promise<boolean>;
    /** Revokes every token of the account that is not revoked yet. Returns their ids. */
    revokeAllForAccount(accountId: string, at: Date, reason: string): Promise<string[]>;
    /** Deletes the token of the account, for a rollback. Returns false if it is gone. */
    delete(id: string, accountId: string): Promise<boolean>;
  };
  /**
   * Recovery codes. Optional, so a store written for an earlier release still fits the type;
   * `createIdentkit` throws `NotConfiguredError("store.recoveryCodes")` if the `recoveryCodes`
   * option is set and the store has no `recoveryCodes`. The built-in stores implement it.
   */
  recoveryCodes?: {
    /**
     * Atomically deletes every code of the account and inserts `codes`, one set. Two concurrent
     * calls for one account leave the codes of exactly one call. A `consume` that runs at the
     * same time finds either the earlier set or the new one, never both. Returns how many
     * codes it deleted.
     */
    replaceSet(accountId: string, codes: RecoveryCodeRecord[]): Promise<number>;
    /**
     * Atomically sets `usedAt` to `at` on the unused code of the account with this digest.
     * Returns its id and set, or null. Of concurrent calls for one code, exactly one gets it.
     */
    consume(
      accountId: string,
      codeDigest: string,
      at: Date,
    ): Promise<{ id: string; setId: string } | null>;
    /** The account's set with its unused count, or null if it has no codes. */
    summary(accountId: string): Promise<RecoveryCodeSetSummary | null>;
    /** Deletes every code of the account. Returns how many it deleted. */
    deleteAllForAccount(accountId: string): Promise<number>;
    /** Deletes the codes of one set of the account and no other. Returns how many it deleted. */
    deleteSet(accountId: string, setId: string): Promise<number>;
  };
  /**
   * Invitations. Optional, so a store written for an earlier release still fits the type;
   * `createIdentkit` throws `NotConfiguredError("store.invitations")` if the `invitations` option
   * is set and the store has no `invitations`. The built-in stores implement it. Open means not
   * accepted, not ended, and `expiresAt` after the given time.
   */
  invitations?: {
    /**
     * Atomically inserts the invitation unless an open one exists for its address and `ref`
     * (`already_open`). An unended, unaccepted one that expired at or before `at` is ended with
     * reason `replaced` in the same step; `replacedId` is its id. At most one can exist.
     */
    insert(
      invitation: InvitationRecord,
      at: Date,
    ): Promise<{ status: "inserted"; replacedId: string | null } | { status: "already_open" }>;
    findById(id: string): Promise<InvitationRecord | null>;
    /** The open invitations of the address at `at`, any `ref`. One indexed read. */
    listOpenByAddress(addressDigest: string, at: Date): Promise<InvitationRecord[]>;
    /**
     * Oldest first (by `createdAt`, then id), at most `limit`. Only open ones at `at`, or with
     * `includeEnded` all of them. A null `ref` or `addressDigest` does not filter.
     */
    list(options: {
      ref: string | null;
      addressDigest: string | null;
      at: Date;
      includeEnded: boolean;
      limit: number;
    }): Promise<InvitationRecord[]>;
    /**
     * Compare-and-set of the token of an invitation that is not accepted or ended (an expired
     * one included): writes `next` only if the stored digest is `oldDigest`. Of concurrent calls
     * with one `oldDigest` exactly one returns true.
     */
    replaceToken(
      id: string,
      oldDigest: string,
      next: { tokenDigest: string; expiresAt: Date; lastSentAt: Date },
    ): Promise<boolean>;
    /**
     * Compare-and-set: marks the invitation accepted by the account if it is open at `at`, its
     * digest is `tokenDigest`, and the account exists with status `active`, all in one atomic
     * step. Of concurrent calls at most one returns true.
     */
    accept(id: string, tokenDigest: string, accountId: string, at: Date): Promise<boolean>;
    /**
     * Atomically inserts the account. With `required`: only if that invitation is open at `at`
     * with that digest and for the account's address, and marks it (only it) accepted by the
     * account. Without: only if an open invitation of the account's address exists; marks none.
     * Nothing is written unless the result is `inserted`. A concurrent `end` of the invitation
     * that the step relies on either commits before it (the step answers `unavailable` or
     * `not_invited`) or waits for it.
     */
    insertInvitedAccount(
      account: AccountRecord,
      at: Date,
      required: { id: string; tokenDigest: string } | null,
    ): Promise<InsertInvitedAccountResult>;
    /** Ends an invitation that is not accepted or ended. Returns true if this call ended it. */
    end(id: string, at: Date, reason: InvitationEndReason): Promise<boolean>;
    /**
     * Deletes at most `limit` invitations accepted, ended or expired at or before `before`.
     * Returns how many it deleted.
     */
    purge(options: { before: Date; limit: number }): Promise<number>;
  };
  /**
   * Fixed-window counters, one row per key: the send limits, the attempt budget of e-mail codes
   * and the OAuth registration limit. Required since 0.6.0; `createIdentkit` throws
   * `NotConfiguredError("store.windowCounts")` for a store without it.
   */
  windowCounts: {
    /**
     * For each key in order: if the stored window starts before `windowStart`, starts the window
     * at `windowStart` with count 1; else adds 1 if the count is below `max` (at least 1). Stops
     * at the first key that is at `max` and returns it; the keys before it keep their count. A
     * `windowStart` before the stored one (an instance with a slow clock) counts in the stored
     * window. No count ever passes its max, also under concurrent calls.
     */
    reserve(
      keys: readonly { key: string; windowStart: Date; max: number }[],
    ): Promise<"reserved" | { limitReached: string }>;
    /** The stored window and count of the key, or null. Writes nothing. */
    get(key: string): Promise<{ windowStart: Date; count: number } | null>;
    /** Deletes the row of the key. */
    reset(key: string): Promise<void>;
    /** Deletes at most `limit` rows whose window started before `before`. Returns how many. */
    purge(options: { before: Date; limit: number }): Promise<number>;
  };
  /**
   * The OAuth authorization server. Optional, so a store written for an earlier release still
   * fits the type; `createIdentkit` throws `NotConfiguredError` if the `oauth` option is set and
   * the store has no `oauth`. The built-in stores implement it. A grant delete removes its
   * access tokens; a client delete removes its grants and codes; an account delete removes its
   * grants and codes.
   *
   * Import tombstones: every call that deletes a grant or a client whose `source` is `import`
   * writes a tombstone of its kind and id, atomically with the delete, with the time `at` of the
   * call. Only `rollBackImport` deletes the rolled-back row itself without one. Inserts and
   * imports refuse an id that a tombstone names, so an ended imported grant or client never
   * comes back by a new import.
   */
  oauth?: {
    /**
     * Inserts the client unless a client with its id exists (`id_taken`) or a client tombstone
     * names the id (`revoked`). Against a concurrent delete that writes the tombstone, the insert
     * is either refused or deleted by it.
     */
    insertClient(client: OAuthClientRecord): Promise<"inserted" | "id_taken" | "revoked">;
    findClient(id: string): Promise<OAuthClientRecord | null>;
    /**
     * Atomically sets `lastUsedAt` to `at` if it is null or at most `notAfter`. Returns false
     * otherwise, so of concurrent calls one writes.
     */
    markClientUsed(id: string, at: Date, notAfter: Date): Promise<boolean>;
    /**
     * Compare-and-set of the client secret digest: replaces `oldDigest` with the keyed
     * `newDigest` (algorithm `hmac-sha256`). Returns false if the stored digest is not `oldDigest`.
     */
    upgradeClientSecret(id: string, oldDigest: string, newDigest: string): Promise<boolean>;
    /**
     * Atomically deletes the client, its grants and its codes. Returns the deleted grants, or
     * null if the client does not exist. A grant inserted concurrently is either returned or
     * refused (its client is gone); it is never deleted unreturned.
     */
    deleteClient(id: string, at: Date): Promise<OAuthGrantRecord[] | null>;
    /**
     * Counts one registration for each key in order, in the window that starts at
     * `windowStart`. Stops at the first key whose count is at `max` already and returns it;
     * the keys before it keep their count. No key ever exceeds its `max`, also under
     * concurrent calls.
     *
     * @deprecated identkit counts registrations in `windowCounts` and no longer calls this.
     * Removed in 1.0.
     */
    reserveRegistration(input: {
      keys: readonly { key: string; max: number }[];
      windowStart: Date;
    }): Promise<"reserved" | { limitReached: string }>;
    insertCode(code: OAuthCodeRecord): Promise<void>;
    /** Atomically removes and returns the code. Of concurrent calls exactly one gets it. */
    consumeCode(digest: string): Promise<OAuthCodeRecord | null>;
    /** Atomically deletes and returns the grant that the code created, or null. */
    endGrantByCode(codeDigest: string, at: Date): Promise<OAuthGrantRecord | null>;
    /**
     * Atomically: if the account is active and holds fewer than `limit.maxOtherGrants` live
     * grants (`expiresAt` after `limit.at`) of other clients, deletes the account's grant of
     * this client (returned as `replaced`), inserts the grant and its first access token.
     * Concurrent inserts for one account never exceed the limit. Throws if the client does not
     * exist. Against a concurrent `deleteClient`, one of the two waits for the other: the grant
     * is either returned by that delete or refused for its missing client.
     */
    insertGrant(
      grant: OAuthGrantRecord,
      firstAccessToken: OAuthAccessTokenRecord,
      limit: { maxOtherGrants: number; at: Date },
    ): Promise<InsertOAuthGrantResult>;
    /**
     * As `insertGrant`, without an access token, and it never replaces a grant. Refuses an id
     * that a grant tombstone names (`revoked`), also one written by a concurrent delete.
     */
    importGrant(
      grant: OAuthGrantRecord,
      limit: { maxOtherGrants: number; at: Date },
    ): Promise<ImportOAuthGrantStoreResult>;
    findGrantByRefreshRef(refDigest: string): Promise<OAuthGrantLookup | null>;
    findGrant(id: string): Promise<OAuthGrantLookup | null>;
    /**
     * Compare-and-set on the generation: if the grant still has `expectedGeneration`, writes
     * `update`, inserts `accessToken` and deletes the grant's access tokens that expire at or
     * before `pruneBefore`. Of concurrent rotations with one expected generation exactly one
     * returns true, and only its access token exists. `update.refreshDigest` is new for each
     * call (a fresh random token); the D1 store uses it to tell which rotation won.
     */
    rotateGrant(
      id: string,
      expectedGeneration: number,
      update: OAuthGrantRotation,
      accessToken: OAuthAccessTokenRecord,
      pruneBefore: Date,
    ): Promise<boolean>;
    findAccessToken(digest: string): Promise<OAuthAccessTokenLookup | null>;
    /**
     * Atomically deletes the grant if it belongs to the client or the account, and returns it.
     * A client can end only its own grants, an account only its own.
     */
    deleteGrant(
      id: string,
      match: { clientId: string } | { accountId: string },
      at: Date,
    ): Promise<OAuthGrantRecord | null>;
    /**
     * Deletes every grant and code of the account and returns the grants, atomically: a failure
     * deletes nothing, so a retry still returns every grant. Idempotent.
     */
    deleteGrantsForAccount(accountId: string, at: Date): Promise<OAuthGrantRecord[]>;
    /** The grants of the account with `expiresAt` after `at`, oldest first. */
    listGrants(accountId: string, at: Date): Promise<OAuthGrantRecord[]>;
    /**
     * Deletes grants, codes and access tokens that expire at or before `at`; clients never used
     * (`lastUsedAt` null) and created before `unusedBefore`; clients last used before
     * `idleBefore`; and registration windows that start before `windowBefore`. Never deletes a
     * client that holds a live grant or a live code, also not one whose grant a concurrent
     * insert or import commits: that grant either keeps the client or is refused.
     */
    purge(input: {
      at: Date;
      unusedBefore: Date;
      idleBefore: Date;
      windowBefore: Date;
    }): Promise<OAuthPurgeStoreResult>;
    /** The time of the tombstone of this kind and id, or null if there is none. */
    findImportTombstone(kind: OAuthImportTombstoneKind, id: string): Promise<Date | null>;
    /**
     * Deletes an imported grant or client whose import the audit sink refused, without a
     * tombstone for it: for the audit trail the import did not happen, so a retry may import it
     * again. Matches only a row whose `source` is `import`. A client delete takes its grants and
     * codes, and returns the grants; these did happen, so each imported one gets its tombstone
     * with the time `at`, atomically with the delete. Returns null if no such row exists, and
     * an empty list for a grant.
     */
    rollBackImport(
      kind: OAuthImportTombstoneKind,
      id: string,
      at: Date,
    ): Promise<OAuthGrantRecord[] | null>;
  };
}
