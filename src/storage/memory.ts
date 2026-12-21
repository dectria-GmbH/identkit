import { addSeconds } from "../clock.js";
import { knownAuthMethods } from "./auth-methods.js";
import { summarizeRecoveryCodes } from "./recovery-code-summary.js";
import { applyThrottle, type ThrottleState } from "./throttle-logic.js";
import type {
  AccountRecord,
  AgentRecord,
  ApiTokenRecord,
  ChallengeRecord,
  CredentialRecord,
  EnrollmentTokenRecord,
  IdentkitStore,
  InvitationRecord,
  OAuthAccessTokenRecord,
  OAuthClientRecord,
  OAuthCodeRecord,
  OAuthGrantRecord,
  OAuthImportTombstoneKind,
  OAuthPurgeStoreResult,
  OidcLinkRecord,
  OtpFlowRecord,
  RecoveryCodeRecord,
  SessionRecord,
  TotpFactorRecord,
  VerificationRecord,
} from "./types.js";

const copy = <T>(value: T): T => structuredClone(value);

/** As the database stores read it: methods this release does not know are dropped. */
const readSession = (session: SessionRecord): SessionRecord => ({
  ...copy(session),
  authMethods: knownAuthMethods(session.authMethods),
});

const sameBytes = (a: Uint8Array, b: Uint8Array) =>
  a.byteLength === b.byteLength && a.every((byte, i) => byte === b[i]);

function isFlowOpen(flow: OtpFlowRecord, at: Date): boolean {
  return (
    flow.consumedAt === null &&
    flow.supersededAt === null &&
    at.getTime() < flow.expiresAt.getTime()
  );
}

/** Not accepted and not ended; it may have expired. */
const isUnended = (invitation: InvitationRecord) =>
  invitation.acceptedAt === null && invitation.endedAt === null;

const isInvitationOpen = (invitation: InvitationRecord, at: Date) =>
  isUnended(invitation) && at.getTime() < invitation.expiresAt.getTime();

/** Oldest first, then by id: the order of `invitations.list`. */
const byCreation = (a: InvitationRecord, b: InvitationRecord) =>
  a.createdAt.getTime() - b.createdAt.getTime() || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);

/**
 * In-memory store for tests, demos and single-process prototypes. JavaScript runs each
 * method body without interruption, so every method is atomic. Data is lost on exit.
 */
/** The key of an import tombstone in the memory store. */
const tombstoneKey = (kind: OAuthImportTombstoneKind, id: string) => `${kind}\u0000${id}`;

export function createMemoryStore(): IdentkitStore {
  const accounts = new Map<string, AccountRecord>();
  const flows = new Map<string, OtpFlowRecord>();
  const sendGates = new Map<string, Date>();
  const throttles = new Map<string, ThrottleState>();
  const sessions = new Map<string, SessionRecord>();
  /** Retired device session token digests: digest to session id. */
  const retiredDigests = new Map<string, string>();
  const credentials = new Map<string, CredentialRecord>();
  const challenges = new Map<string, ChallengeRecord>();
  const enrollment = new Map<string, EnrollmentTokenRecord>();
  const totpFactors = new Map<string, TotpFactorRecord>();
  const verifications = new Map<string, VerificationRecord>();
  const oidcLinks = new Map<string, OidcLinkRecord>();
  const apiTokens = new Map<string, ApiTokenRecord>();
  const agents = new Map<string, AgentRecord>();
  const oauthClients = new Map<string, OAuthClientRecord>();
  const oauthGrants = new Map<string, OAuthGrantRecord>();
  const oauthAccessTokens = new Map<string, OAuthAccessTokenRecord>();
  const oauthCodes = new Map<string, OAuthCodeRecord>();
  /** Registration counts by key and window start (ms). */
  const registrationCounts = new Map<string, number>();
  /** Import tombstones by kind and id. */
  const importTombstones = new Map<string, Date>();
  /** Send limit counters by key. */
  const windowCounts = new Map<string, { windowStart: Date; count: number }>();
  const invitations = new Map<string, InvitationRecord>();
  /** Recovery codes by digest. */
  const recoveryCodes = new Map<string, RecoveryCodeRecord>();

  /**
   * Deletes the grant and its access tokens, as the foreign key cascade does. An imported grant
   * gets its tombstone, unless `at` is null (a rolled-back import).
   */
  function dropGrant(id: string, at: Date | null): OAuthGrantRecord | null {
    const grant = oauthGrants.get(id);
    if (!grant) return null;
    oauthGrants.delete(id);
    for (const [digest, token] of oauthAccessTokens) {
      if (token.grantId === id) oauthAccessTokens.delete(digest);
    }
    if (at !== null && grant.source === "import") {
      importTombstones.set(tombstoneKey("grant", id), at);
    }
    return grant;
  }

  /**
   * Deletes the client, its grants and its codes. Returns the grants, or null. Imported rows get
   * their tombstones; a rolled-back client (`clientTombstone` false) gets none, its grants do.
   */
  function dropClient(id: string, at: Date, clientTombstone = true): OAuthGrantRecord[] | null {
    const client = oauthClients.get(id);
    if (!client) return null;
    oauthClients.delete(id);
    if (clientTombstone && client.source === "import") {
      importTombstones.set(tombstoneKey("client", id), at);
    }
    const ended: OAuthGrantRecord[] = [];
    for (const grant of oauthGrants.values()) {
      if (grant.clientId !== id) continue;
      const dropped = dropGrant(grant.id, at);
      if (dropped) ended.push(dropped);
    }
    for (const [digest, code] of oauthCodes) {
      if (code.clientId === id) oauthCodes.delete(digest);
    }
    return ended;
  }

  /** Live grants of the account, other than those of `exceptClientId`. */
  function liveOtherGrants(accountId: string, exceptClientId: string, at: Date): number {
    let count = 0;
    for (const grant of oauthGrants.values()) {
      if (
        grant.accountId === accountId &&
        grant.clientId !== exceptClientId &&
        grant.expiresAt.getTime() > at.getTime()
      ) {
        count += 1;
      }
    }
    return count;
  }

  function findGrantBy(match: (grant: OAuthGrantRecord) => boolean) {
    for (const grant of oauthGrants.values()) {
      if (!match(grant)) continue;
      const account = accounts.get(grant.accountId);
      if (!account) return null;
      return { grant: copy(grant), accountStatus: account.status };
    }
    return null;
  }

  function deleteRecoveryCodes(accountId: string, setId?: string): number {
    let deleted = 0;
    for (const [digest, code] of recoveryCodes) {
      if (code.accountId === accountId && (setId === undefined || code.setId === setId)) {
        recoveryCodes.delete(digest);
        deleted += 1;
      }
    }
    return deleted;
  }

  function revokeEnrollment(accountId: string, at: Date): number {
    let revoked = 0;
    for (const token of enrollment.values()) {
      if (token.accountId === accountId && token.revokedAt === null) {
        token.revokedAt = at;
        revoked += 1;
      }
    }
    return revoked;
  }

  return {
    accounts: {
      insert(account) {
        for (const existing of accounts.values()) {
          if (existing.email === account.email) return Promise.resolve("email_taken");
        }
        accounts.set(account.id, copy(account));
        return Promise.resolve("inserted");
      },
      findById(id) {
        const found = accounts.get(id);
        return Promise.resolve(found ? copy(found) : null);
      },
      findByEmail(email) {
        for (const account of accounts.values()) {
          if (account.email === email) return Promise.resolve(copy(account));
        }
        return Promise.resolve(null);
      },
      setStatus(id, status) {
        const found = accounts.get(id);
        if (found) found.status = status;
        return Promise.resolve();
      },
      linkPerson(id, personKeyDigest, assuranceLevel, at) {
        for (const account of accounts.values()) {
          if (account.personKeyDigest === personKeyDigest) {
            return Promise.resolve(
              account.id === id ? "already_linked" : "person_linked_elsewhere",
            );
          }
        }
        const found = accounts.get(id);
        if (!found) throw new Error("account not found");
        if (found.personKeyDigest !== null) return Promise.resolve("account_has_other_person");
        found.personKeyDigest = personKeyDigest;
        found.assuranceLevel = assuranceLevel;
        found.identityVerifiedAt = at;
        return Promise.resolve("linked");
      },
    },
    otp: {
      claimSendSlot(gateKey, at, cooldownSeconds) {
        const last = sendGates.get(gateKey);
        if (last && at.getTime() < addSeconds(last, cooldownSeconds).getTime()) {
          return Promise.resolve({
            claimed: false,
            nextAllowedAt: addSeconds(last, cooldownSeconds),
          });
        }
        sendGates.set(gateKey, at);
        return Promise.resolve({ claimed: true, nextAllowedAt: addSeconds(at, cooldownSeconds) });
      },
      supersedeOpen({ addressDigest, purpose, clientDigest }, at) {
        for (const flow of flows.values()) {
          if (
            flow.addressDigest === addressDigest &&
            flow.purpose === purpose &&
            flow.clientDigest === clientDigest &&
            flow.consumedAt === null &&
            flow.supersededAt === null
          ) {
            flow.supersededAt = at;
          }
        }
        return Promise.resolve();
      },
      insert(flow) {
        flows.set(flow.id, copy(flow));
        return Promise.resolve();
      },
      findById(id) {
        const found = flows.get(id);
        return Promise.resolve(found ? copy(found) : null);
      },
      reserveAttempt(id, at) {
        const flow = flows.get(id);
        if (!flow || !isFlowOpen(flow, at)) return Promise.resolve({ status: "unavailable" });
        if (flow.attempts >= flow.maxAttempts) return Promise.resolve({ status: "exhausted" });
        flow.attempts += 1;
        return Promise.resolve({ status: "reserved", attempts: flow.attempts });
      },
      consume(id, at) {
        const flow = flows.get(id);
        if (!flow || !isFlowOpen(flow, at)) return Promise.resolve(false);
        flow.consumedAt = at;
        return Promise.resolve(true);
      },
      purge({ before, limit }) {
        const cutoff = before.getTime();
        let deletedFlows = 0;
        for (const [id, flow] of flows) {
          if (deletedFlows >= limit) break;
          if (flow.expiresAt.getTime() < cutoff) {
            flows.delete(id);
            deletedFlows += 1;
          }
        }
        let deletedGates = 0;
        for (const [key, lastSent] of sendGates) {
          if (deletedGates >= limit) break;
          if (lastSent.getTime() < cutoff) {
            sendGates.delete(key);
            deletedGates += 1;
          }
        }
        return Promise.resolve({ flows: deletedFlows, sendGates: deletedGates });
      },
    },
    throttle: {
      reserve(key, at, rule) {
        const { next, result } = applyThrottle(throttles.get(key) ?? null, at, rule);
        throttles.set(key, next);
        return Promise.resolve(result);
      },
      peek(key, at) {
        const state = throttles.get(key);
        if (state?.lockedUntil && at.getTime() < state.lockedUntil.getTime()) {
          return Promise.resolve(state.lockedUntil);
        }
        return Promise.resolve(null);
      },
      reset(key) {
        throttles.delete(key);
        return Promise.resolve();
      },
      resetPrefix(prefix) {
        for (const key of throttles.keys()) {
          if (key.startsWith(prefix)) throttles.delete(key);
        }
        return Promise.resolve();
      },
      purge({ prefix, before, limit }) {
        const cutoff = before.getTime();
        let deleted = 0;
        for (const [key, state] of throttles) {
          if (deleted >= limit) break;
          if (
            key.startsWith(prefix) &&
            state.windowStart.getTime() < cutoff &&
            (state.lockedUntil === null || state.lockedUntil.getTime() < cutoff)
          ) {
            throttles.delete(key);
            deleted += 1;
          }
        }
        return Promise.resolve(deleted);
      },
    },
    sessions: {
      insert(session) {
        sessions.set(session.id, copy(session));
        return Promise.resolve();
      },
      findByTokenDigest(digest) {
        for (const session of sessions.values()) {
          if (session.tokenDigest === digest) return Promise.resolve(readSession(session));
        }
        return Promise.resolve(null);
      },
      findById(id) {
        const found = sessions.get(id);
        return Promise.resolve(found ? readSession(found) : null);
      },
      touch(id, at) {
        const found = sessions.get(id);
        if (found && found.revokedAt === null && at.getTime() > found.lastSeenAt.getTime()) {
          found.lastSeenAt = at;
        }
        return Promise.resolve();
      },
      rotate(id, oldDigest, newDigest, update) {
        const found = sessions.get(id);
        if (!found || found.revokedAt !== null || found.tokenDigest !== oldDigest) {
          return Promise.resolve(false);
        }
        Object.assign(found, copy(update), { tokenDigest: newDigest });
        return Promise.resolve(true);
      },
      revoke(id, at, reason) {
        const found = sessions.get(id);
        if (!found || found.revokedAt !== null) return Promise.resolve(false);
        found.revokedAt = at;
        found.revokeReason = reason;
        return Promise.resolve(true);
      },
      revokeAllForAccount(accountId, at, reason, exceptId, options) {
        const kinds = options?.kinds;
        const revoked: string[] = [];
        for (const session of sessions.values()) {
          if (
            session.accountId === accountId &&
            session.revokedAt === null &&
            session.id !== exceptId &&
            (kinds === undefined || kinds.includes(session.kind ?? "interactive"))
          ) {
            session.revokedAt = at;
            session.revokeReason = reason;
            revoked.push(session.id);
          }
        }
        return Promise.resolve(revoked);
      },
    },
    deviceSessions: {
      insert(session, options) {
        const device = session.device;
        if (session.kind !== "device" || !device) {
          return Promise.reject(new Error("deviceSessions.insert needs a device session"));
        }
        const account = accounts.get(session.accountId);
        if (!account || account.status !== "active") {
          return Promise.resolve({ status: "account_inactive" });
        }
        const all = [...sessions.values()];
        const live = (s: SessionRecord) =>
          s.kind === "device" &&
          s.revokedAt === null &&
          s.absoluteExpiresAt.getTime() > options.at.getTime() &&
          (options.idleSince === null || s.lastSeenAt.getTime() > options.idleSince.getTime());
        const others = all.filter(
          (s) => s.accountId === session.accountId && s.device?.id !== device.id && live(s),
        );
        if (others.length >= options.maxLive) return Promise.resolve({ status: "limit_reached" });
        if (
          options.exclusiveDeviceId &&
          all.some(
            (s) => s.accountId !== session.accountId && s.device?.id === device.id && live(s),
          )
        ) {
          return Promise.resolve({ status: "device_taken" });
        }
        if (sessions.has(session.id)) return Promise.resolve({ status: "id_taken" });
        const source = options.source ? sessions.get(options.source.sessionId) : undefined;
        if (options.source && (!source || source.revokedAt !== null)) {
          return Promise.resolve({ status: "source_revoked" });
        }
        const replaced: string[] = [];
        for (const s of all) {
          if (
            s.accountId === session.accountId &&
            s.kind === "device" &&
            s.device?.id === device.id &&
            s.revokedAt === null
          ) {
            s.revokedAt = options.at;
            s.revokeReason = "replaced";
            replaced.push(s.id);
          }
        }
        sessions.set(session.id, copy(session));
        if (source && options.source?.revokeReason) {
          source.revokedAt = options.at;
          source.revokeReason = options.source.revokeReason;
        }
        return Promise.resolve({ status: "inserted", replaced });
      },
      findByAnyDigest(digest) {
        for (const session of sessions.values()) {
          if (session.tokenDigest === digest) {
            return Promise.resolve({ record: readSession(session), matched: "current" });
          }
        }
        for (const session of sessions.values()) {
          if (session.device?.previousTokenDigest === digest) {
            return Promise.resolve({ record: readSession(session), matched: "previous" });
          }
        }
        const retiredBy = retiredDigests.get(digest);
        const retired = retiredBy === undefined ? undefined : sessions.get(retiredBy);
        return Promise.resolve(
          retired ? { record: readSession(retired), matched: "retired" } : null,
        );
      },
      listLive(accountId, at, limit, idleSince) {
        return Promise.resolve(
          [...sessions.values()]
            .filter(
              (s) =>
                s.accountId === accountId &&
                s.kind === "device" &&
                s.revokedAt === null &&
                s.absoluteExpiresAt.getTime() > at.getTime() &&
                (idleSince === null || s.lastSeenAt.getTime() > idleSince.getTime()),
            )
            .toSorted(
              (a, b) => a.createdAt.getTime() - b.createdAt.getTime() || (a.id < b.id ? -1 : 1),
            )
            .slice(0, limit)
            .map(readSession),
        );
      },
      markSeen(id, tokenDigest, at, notAfter) {
        const found = sessions.get(id);
        if (
          !found?.device ||
          found.kind !== "device" ||
          found.revokedAt !== null ||
          found.tokenDigest !== tokenDigest
        ) {
          return Promise.resolve(false);
        }
        found.device.tokenUsedAt ??= at;
        if (found.lastSeenAt.getTime() <= notAfter.getTime()) found.lastSeenAt = at;
        return Promise.resolve(true);
      },
      refresh(id, read, update) {
        const found = sessions.get(id);
        if (
          !found?.device ||
          found.kind !== "device" ||
          found.revokedAt !== null ||
          found.tokenDigest !== read.tokenDigest ||
          found.device.previousTokenDigest !== read.previousTokenDigest ||
          (read.matched === "previous" && found.device.tokenUsedAt !== null)
        ) {
          return Promise.resolve(false);
        }
        // The token that this refresh gives up stays known for the life of the session.
        const retired = read.matched === "previous" ? read.tokenDigest : read.previousTokenDigest;
        if (retired !== null) retiredDigests.set(retired, id);
        found.tokenDigest = update.tokenDigest;
        found.absoluteExpiresAt = update.absoluteExpiresAt;
        found.lastSeenAt = update.lastSeenAt;
        found.device.previousTokenDigest = update.previousTokenDigest;
        found.device.refreshedAt = update.refreshedAt;
        found.device.tokenUsedAt = null;
        return Promise.resolve(true);
      },
    },
    credentials: {
      insert(credential) {
        if (credentials.has(credential.id)) return Promise.resolve("duplicate");
        credentials.set(credential.id, copy(credential));
        return Promise.resolve("inserted");
      },
      activate(id, accountId, publicKey, at) {
        const found = credentials.get(id);
        if (!found || found.accountId !== accountId || !sameBytes(found.publicKey, publicKey)) {
          return Promise.resolve(false);
        }
        found.activatedAt ??= at;
        return Promise.resolve(true);
      },
      findById(id) {
        const found = credentials.get(id);
        return Promise.resolve(found && found.activatedAt !== null ? copy(found) : null);
      },
      listByAccount(accountId) {
        return Promise.resolve(
          [...credentials.values()]
            .filter((c) => c.accountId === accountId && c.activatedAt !== null)
            .map(copy),
        );
      },
      updateCounter(id, expected, next, usedAt) {
        const found = credentials.get(id);
        if (!found || found.activatedAt === null || found.counter !== expected) {
          return Promise.resolve(false);
        }
        found.counter = next;
        found.lastUsedAt = usedAt;
        return Promise.resolve(true);
      },
      delete(id, accountId, publicKey) {
        const found = credentials.get(id);
        if (!found || found.accountId !== accountId) return Promise.resolve(false);
        if (publicKey && !sameBytes(found.publicKey, publicKey)) return Promise.resolve(false);
        credentials.delete(id);
        return Promise.resolve(true);
      },
    },
    challenges: {
      insert(challenge) {
        challenges.set(challenge.challengeDigest, copy(challenge));
        return Promise.resolve();
      },
      consumeByDigest(digest, purpose) {
        const found = challenges.get(digest);
        if (!found || found.purpose !== purpose) return Promise.resolve(null);
        challenges.delete(digest);
        return Promise.resolve(found);
      },
      purge({ before, limit }) {
        let deleted = 0;
        for (const [digest, stored] of challenges) {
          if (deleted >= limit) break;
          if (stored.expiresAt.getTime() < before.getTime()) {
            challenges.delete(digest);
            deleted += 1;
          }
        }
        return Promise.resolve(deleted);
      },
    },
    totp: {
      insert(factor) {
        if (totpFactors.has(factor.id)) throw new Error("duplicate totp factor id");
        totpFactors.set(factor.id, copy(factor));
        return Promise.resolve();
      },
      findPending(id) {
        const found = totpFactors.get(id);
        return Promise.resolve(found && found.activatedAt === null ? copy(found) : null);
      },
      findActive(accountId) {
        for (const factor of totpFactors.values()) {
          if (factor.accountId === accountId && factor.activatedAt !== null) {
            return Promise.resolve(copy(factor));
          }
        }
        return Promise.resolve(null);
      },
      activate(id, accountId, step, at) {
        const found = totpFactors.get(id);
        if (!found || found.accountId !== accountId || found.activatedAt !== null) {
          return Promise.resolve(false);
        }
        for (const other of totpFactors.values()) {
          if (other.accountId === accountId && other.activatedAt !== null) {
            return Promise.resolve(false);
          }
        }
        found.activatedAt = at;
        found.lastUsedStep = step;
        found.lastUsedAt = at;
        return Promise.resolve(true);
      },
      recordStep(id, accountId, step, at) {
        const found = totpFactors.get(id);
        if (
          !found ||
          found.accountId !== accountId ||
          found.activatedAt === null ||
          (found.lastUsedStep !== null && found.lastUsedStep >= step)
        ) {
          return Promise.resolve(false);
        }
        found.lastUsedStep = step;
        found.lastUsedAt = at;
        return Promise.resolve(true);
      },
      delete(id, accountId) {
        const found = totpFactors.get(id);
        if (!found || found.accountId !== accountId) return Promise.resolve(false);
        totpFactors.delete(id);
        return Promise.resolve(true);
      },
      deleteAllForAccount(accountId) {
        let count = 0;
        for (const [id, factor] of totpFactors) {
          if (factor.accountId === accountId) {
            totpFactors.delete(id);
            count += 1;
          }
        }
        return Promise.resolve(count);
      },
      replaceSealedSecret(id, expected, next) {
        const found = totpFactors.get(id);
        if (!found || found.sealedSecret !== expected) return Promise.resolve(false);
        found.sealedSecret = next;
        return Promise.resolve(true);
      },
      purgePending({ createdBefore, limit }) {
        let deleted = 0;
        for (const [id, factor] of totpFactors) {
          if (deleted >= limit) break;
          if (factor.activatedAt === null && factor.createdAt.getTime() < createdBefore.getTime()) {
            totpFactors.delete(id);
            deleted += 1;
          }
        }
        return Promise.resolve(deleted);
      },
    },
    enrollment: {
      issue(token) {
        revokeEnrollment(token.accountId, token.createdAt);
        enrollment.set(token.tokenDigest, copy(token));
        return Promise.resolve();
      },
      revokeAllForAccount(accountId, at) {
        return Promise.resolve(revokeEnrollment(accountId, at));
      },
      findByDigest(digest) {
        const found = enrollment.get(digest);
        return Promise.resolve(found ? copy(found) : null);
      },
      consume(digest, at) {
        const found = enrollment.get(digest);
        if (
          !found ||
          found.consumedAt !== null ||
          found.revokedAt !== null ||
          at.getTime() >= found.expiresAt.getTime()
        ) {
          return Promise.resolve(null);
        }
        found.consumedAt = at;
        return Promise.resolve(copy(found));
      },
    },
    recoveryCodes: {
      replaceSet(accountId, codes) {
        // As the unique digest in the database stores: a digest of another account is refused.
        const taken = (code: RecoveryCodeRecord) => {
          const existing = recoveryCodes.get(code.codeDigest);
          return existing !== undefined && existing.accountId !== accountId;
        };
        if (codes.some((code) => code.accountId !== accountId || taken(code))) {
          throw new Error("invalid recovery code set");
        }
        const deleted = deleteRecoveryCodes(accountId);
        for (const code of codes) recoveryCodes.set(code.codeDigest, copy(code));
        return Promise.resolve(deleted);
      },
      consume(accountId, codeDigest, at) {
        const found = recoveryCodes.get(codeDigest);
        if (!found || found.accountId !== accountId || found.usedAt !== null) {
          return Promise.resolve(null);
        }
        found.usedAt = new Date(at);
        return Promise.resolve({ id: found.id, setId: found.setId });
      },
      summary(accountId) {
        const codes = [...recoveryCodes.values()].filter((code) => code.accountId === accountId);
        return Promise.resolve(summarizeRecoveryCodes(codes));
      },
      deleteAllForAccount(accountId) {
        return Promise.resolve(deleteRecoveryCodes(accountId));
      },
      deleteSet(accountId, setId) {
        return Promise.resolve(deleteRecoveryCodes(accountId, setId));
      },
    },
    verifications: {
      insert(record) {
        verifications.set(record.id, copy(record));
        return Promise.resolve();
      },
      findById(id) {
        const found = verifications.get(id);
        return Promise.resolve(found ? copy(found) : null);
      },
      findByVendorReference(reference) {
        for (const record of verifications.values()) {
          if (record.vendorReference === reference) return Promise.resolve(copy(record));
        }
        return Promise.resolve(null);
      },
      setVendorReference(id, reference) {
        const found = verifications.get(id);
        if (found) found.vendorReference = reference;
        return Promise.resolve();
      },
      claim(id) {
        const found = verifications.get(id);
        if (found?.status !== "pending") return Promise.resolve(false);
        found.status = "processing";
        return Promise.resolve(true);
      },
      finalize(id, update) {
        const found = verifications.get(id);
        if (found?.status !== "processing") return Promise.resolve(false);
        Object.assign(found, copy(update));
        return Promise.resolve(true);
      },
      complete(id, update) {
        const found = verifications.get(id);
        if (!found || found.status !== "pending") return Promise.resolve(false);
        Object.assign(found, copy(update));
        return Promise.resolve(true);
      },
    },
    oidcLinks: {
      insert(link, options) {
        const links = [...oidcLinks.values()];
        if (links.some((l) => l.linkKey === link.linkKey)) return Promise.resolve("link_taken");
        if (options.exclusive && links.some((l) => l.accountId === link.accountId)) {
          return Promise.resolve("account_has_link");
        }
        if (!accounts.has(link.accountId)) return Promise.reject(new Error("account not found"));
        oidcLinks.set(link.id, copy(link));
        return Promise.resolve("inserted");
      },
      findByKey(linkKey) {
        for (const link of oidcLinks.values()) {
          if (link.linkKey === linkKey) return Promise.resolve(copy(link));
        }
        return Promise.resolve(null);
      },
      listByAccount(accountId) {
        return Promise.resolve(
          [...oidcLinks.values()]
            .filter((l) => l.accountId === accountId)
            .toSorted((a, b) => a.createdAt.getTime() - b.createdAt.getTime())
            .map(copy),
        );
      },
      delete(id, accountId) {
        const found = oidcLinks.get(id);
        if (!found || found.accountId !== accountId) return Promise.resolve(false);
        oidcLinks.delete(id);
        return Promise.resolve(true);
      },
    },
    apiTokens: {
      insert(token, limit) {
        const tokens = [...apiTokens.values()];
        if (tokens.some((t) => t.digest === token.digest)) return Promise.resolve("digest_taken");
        const active = tokens.filter(
          (t) =>
            t.accountId === token.accountId &&
            t.revokedAt === null &&
            t.expiresAt.getTime() > limit.at.getTime(),
        );
        if (active.length >= limit.maxActive) return Promise.resolve("limit_reached");
        if (!accounts.has(token.accountId)) return Promise.reject(new Error("account not found"));
        if (apiTokens.has(token.id)) return Promise.reject(new Error("duplicate api token id"));
        apiTokens.set(token.id, copy(token));
        return Promise.resolve("inserted");
      },
      findByDigests(digests) {
        const found = [...apiTokens.values()].flatMap((record) => {
          const account = accounts.get(record.accountId);
          if (!digests.includes(record.digest) || !account) return [];
          return [{ record: copy(record), accountStatus: account.status }];
        });
        return Promise.resolve(found);
      },
      listByAccount(accountId) {
        return Promise.resolve(
          [...apiTokens.values()]
            .filter((t) => t.accountId === accountId && t.revokedAt === null)
            .toSorted(
              (a, b) => a.createdAt.getTime() - b.createdAt.getTime() || (a.id < b.id ? -1 : 1),
            )
            .map(copy),
        );
      },
      markUsed(id, at, notAfter) {
        const found = apiTokens.get(id);
        if (
          !found ||
          found.revokedAt !== null ||
          (found.lastUsedAt !== null && found.lastUsedAt.getTime() > notAfter.getTime())
        ) {
          return Promise.resolve(false);
        }
        found.lastUsedAt = at;
        return Promise.resolve(true);
      },
      revoke(id, accountId, at, reason) {
        const found = apiTokens.get(id);
        if (!found || found.accountId !== accountId || found.revokedAt !== null) {
          return Promise.resolve(false);
        }
        found.revokedAt = at;
        found.revokeReason = reason;
        return Promise.resolve(true);
      },
      revokeAllForAccount(accountId, at, reason) {
        const revoked: string[] = [];
        for (const token of apiTokens.values()) {
          if (token.accountId === accountId && token.revokedAt === null) {
            token.revokedAt = at;
            token.revokeReason = reason;
            revoked.push(token.id);
          }
        }
        return Promise.resolve(revoked);
      },
      delete(id, accountId) {
        const found = apiTokens.get(id);
        if (!found || found.accountId !== accountId) return Promise.resolve(false);
        apiTokens.delete(id);
        return Promise.resolve(true);
      },
    },
    agents: {
      insert(agent, limit) {
        const account = accounts.get(agent.accountId);
        if (!account || account.status !== "active") return Promise.resolve("account_inactive");
        const all = [...agents.values()];
        if (agents.has(agent.id)) return Promise.resolve("id_taken");
        if (all.some((a) => a.digest === agent.digest)) return Promise.resolve("digest_taken");
        if (agent.createdBySessionId !== null) {
          const source = sessions.get(agent.createdBySessionId);
          if (
            !source ||
            source.accountId !== agent.accountId ||
            source.revokedAt !== null ||
            source.absoluteExpiresAt.getTime() <= limit.at.getTime()
          ) {
            return Promise.resolve("session_ended");
          }
        }
        const live = all.filter(
          (a) =>
            a.accountId === agent.accountId &&
            a.revokedAt === null &&
            a.expiresAt.getTime() > limit.at.getTime(),
        );
        if (live.length >= limit.maxActive) return Promise.resolve("limit_reached");
        agents.set(agent.id, copy(agent));
        return Promise.resolve("inserted");
      },
      findByDigests(digests) {
        const found = [...agents.values()].flatMap((record) => {
          const account = accounts.get(record.accountId);
          if (!digests.includes(record.digest) || !account) return [];
          return [{ record: copy(record), accountStatus: account.status }];
        });
        return Promise.resolve(found);
      },
      findById(id) {
        const found = agents.get(id);
        return Promise.resolve(found ? copy(found) : null);
      },
      listByAccount(accountId, options) {
        return Promise.resolve(
          [...agents.values()]
            .filter(
              (a) =>
                a.accountId === accountId &&
                (options.includeEnded ||
                  (a.revokedAt === null && a.expiresAt.getTime() > options.at.getTime())),
            )
            .toSorted(
              (a, b) => a.createdAt.getTime() - b.createdAt.getTime() || (a.id < b.id ? -1 : 1),
            )
            .slice(0, options.limit)
            .map(copy),
        );
      },
      markUsed(id, at, notAfter) {
        const found = agents.get(id);
        if (
          !found ||
          found.revokedAt !== null ||
          (found.lastUsedAt !== null && found.lastUsedAt.getTime() > notAfter.getTime())
        ) {
          return Promise.resolve(false);
        }
        found.lastUsedAt = at;
        return Promise.resolve(true);
      },
      replaceDigest(id, accountId, oldDigest, next) {
        const found = agents.get(id);
        if (
          !found ||
          found.accountId !== accountId ||
          found.revokedAt !== null ||
          found.digest !== oldDigest
        ) {
          return Promise.resolve(false);
        }
        for (const other of agents.values()) {
          if (other.id !== id && other.digest === next.digest) {
            return Promise.reject(new Error("duplicate agent digest"));
          }
        }
        found.digest = next.digest;
        found.digestAlgorithm = next.digestAlgorithm;
        return Promise.resolve(true);
      },
      revoke(id, accountId, at, reason) {
        const found = agents.get(id);
        if (!found || found.accountId !== accountId || found.revokedAt !== null) {
          return Promise.resolve(false);
        }
        found.revokedAt = at;
        found.revokeReason = reason;
        return Promise.resolve(true);
      },
      revokeAllForAccount(accountId, at, reason) {
        const revoked: string[] = [];
        for (const agent of agents.values()) {
          if (agent.accountId === accountId && agent.revokedAt === null) {
            agent.revokedAt = at;
            agent.revokeReason = reason;
            revoked.push(agent.id);
          }
        }
        return Promise.resolve(revoked);
      },
      delete(id, accountId) {
        const found = agents.get(id);
        if (!found || found.accountId !== accountId) return Promise.resolve(false);
        agents.delete(id);
        return Promise.resolve(true);
      },
      purge({ before, limit }) {
        let deleted = 0;
        for (const agent of agents.values()) {
          if (deleted >= limit) break;
          const ended =
            (agent.revokedAt !== null && agent.revokedAt.getTime() <= before.getTime()) ||
            agent.expiresAt.getTime() <= before.getTime();
          if (ended) {
            agents.delete(agent.id);
            deleted += 1;
          }
        }
        return Promise.resolve(deleted);
      },
    },
    invitations: {
      insert(invitation, at) {
        const sameSlot = [...invitations.values()].filter(
          (other) =>
            isUnended(other) &&
            other.addressDigest === invitation.addressDigest &&
            other.ref === invitation.ref,
        );
        if (sameSlot.some((other) => isInvitationOpen(other, at))) {
          return Promise.resolve({ status: "already_open" });
        }
        const [expired] = sameSlot;
        if (expired) {
          expired.endedAt = at;
          expired.endReason = "replaced";
        }
        invitations.set(invitation.id, copy(invitation));
        return Promise.resolve({ status: "inserted", replacedId: expired?.id ?? null });
      },
      findById(id) {
        const found = invitations.get(id);
        return Promise.resolve(found ? copy(found) : null);
      },
      listOpenByAddress(addressDigest, at) {
        const open = [...invitations.values()].filter(
          (invitation) =>
            invitation.addressDigest === addressDigest && isInvitationOpen(invitation, at),
        );
        return Promise.resolve(open.toSorted(byCreation).map(copy));
      },
      list({ ref, addressDigest, at, includeEnded, limit }) {
        const found = [...invitations.values()].filter(
          (invitation) =>
            (ref === null || invitation.ref === ref) &&
            (addressDigest === null || invitation.addressDigest === addressDigest) &&
            (includeEnded || isInvitationOpen(invitation, at)),
        );
        return Promise.resolve(found.toSorted(byCreation).slice(0, limit).map(copy));
      },
      replaceToken(id, oldDigest, next) {
        const found = invitations.get(id);
        if (!found || !isUnended(found) || found.tokenDigest !== oldDigest) {
          return Promise.resolve(false);
        }
        found.tokenDigest = next.tokenDigest;
        found.expiresAt = new Date(next.expiresAt);
        found.lastSentAt = new Date(next.lastSentAt);
        return Promise.resolve(true);
      },
      accept(id, tokenDigest, accountId, at) {
        const found = invitations.get(id);
        const account = accounts.get(accountId);
        if (
          !found ||
          !isInvitationOpen(found, at) ||
          found.tokenDigest !== tokenDigest ||
          account?.status !== "active"
        ) {
          return Promise.resolve(false);
        }
        found.acceptedAt = at;
        found.acceptedAccountId = accountId;
        return Promise.resolve(true);
      },
      insertInvitedAccount(account, at, required) {
        let invitation: InvitationRecord | null = null;
        if (required) {
          const found = invitations.get(required.id);
          if (
            !found ||
            !isInvitationOpen(found, at) ||
            found.tokenDigest !== required.tokenDigest ||
            found.email !== account.email
          ) {
            return Promise.resolve({ status: "unavailable" });
          }
          invitation = found;
        } else if (
          ![...invitations.values()].some(
            (other) => other.email === account.email && isInvitationOpen(other, at),
          )
        ) {
          return Promise.resolve({ status: "not_invited" });
        }
        for (const existing of accounts.values()) {
          if (existing.email === account.email) return Promise.resolve({ status: "email_taken" });
        }
        accounts.set(account.id, copy(account));
        if (!invitation) return Promise.resolve({ status: "inserted", invitation: null });
        invitation.acceptedAt = at;
        invitation.acceptedAccountId = account.id;
        return Promise.resolve({ status: "inserted", invitation: copy(invitation) });
      },
      end(id, at, reason) {
        const found = invitations.get(id);
        if (!found || !isUnended(found)) return Promise.resolve(false);
        found.endedAt = at;
        found.endReason = reason;
        return Promise.resolve(true);
      },
      purge({ before, limit }) {
        let deleted = 0;
        const cutoff = before.getTime();
        for (const [id, invitation] of invitations) {
          if (deleted >= limit) break;
          const done = [invitation.acceptedAt, invitation.endedAt, invitation.expiresAt].some(
            (time) => time !== null && time.getTime() <= cutoff,
          );
          if (done) {
            invitations.delete(id);
            deleted += 1;
          }
        }
        return Promise.resolve(deleted);
      },
    },
    windowCounts: {
      reserve(keys) {
        for (const { key, windowStart, max } of keys) {
          const stored = windowCounts.get(key);
          if (!stored || stored.windowStart.getTime() < windowStart.getTime()) {
            windowCounts.set(key, { windowStart: new Date(windowStart), count: 1 });
          } else if (stored.count < max) {
            stored.count += 1;
          } else {
            return Promise.resolve({ limitReached: key });
          }
        }
        return Promise.resolve("reserved");
      },
      get(key) {
        const stored = windowCounts.get(key);
        return Promise.resolve(stored ? copy(stored) : null);
      },
      reset(key) {
        windowCounts.delete(key);
        return Promise.resolve();
      },
      purge({ before, limit }) {
        let deleted = 0;
        for (const [key, stored] of windowCounts) {
          if (deleted >= limit) break;
          if (stored.windowStart.getTime() < before.getTime()) {
            windowCounts.delete(key);
            deleted += 1;
          }
        }
        return Promise.resolve(deleted);
      },
    },
    oauth: {
      insertClient(client) {
        if (oauthClients.has(client.id)) return Promise.resolve("id_taken");
        if (importTombstones.has(tombstoneKey("client", client.id))) {
          return Promise.resolve("revoked");
        }
        oauthClients.set(client.id, copy(client));
        return Promise.resolve("inserted");
      },
      findClient(id) {
        const found = oauthClients.get(id);
        return Promise.resolve(found ? copy(found) : null);
      },
      markClientUsed(id, at, notAfter) {
        const found = oauthClients.get(id);
        if (
          !found ||
          (found.lastUsedAt !== null && found.lastUsedAt.getTime() > notAfter.getTime())
        ) {
          return Promise.resolve(false);
        }
        found.lastUsedAt = at;
        return Promise.resolve(true);
      },
      upgradeClientSecret(id, oldDigest, newDigest) {
        const found = oauthClients.get(id);
        if (!found || found.secretDigest !== oldDigest) return Promise.resolve(false);
        found.secretDigest = newDigest;
        found.secretDigestAlgorithm = "hmac-sha256";
        return Promise.resolve(true);
      },
      deleteClient(id, at) {
        return Promise.resolve(dropClient(id, at));
      },
      reserveRegistration({ keys, windowStart }) {
        for (const { key, max } of keys) {
          const slot = `${windowStart.getTime()}\u0000${key}`;
          const count = registrationCounts.get(slot) ?? 0;
          if (count >= max) return Promise.resolve({ limitReached: key });
          registrationCounts.set(slot, count + 1);
        }
        return Promise.resolve("reserved");
      },
      insertCode(code) {
        if (oauthCodes.has(code.digest)) return Promise.reject(new Error("duplicate oauth code"));
        if (!oauthClients.has(code.clientId) || !accounts.has(code.accountId)) {
          return Promise.reject(new Error("oauth code references a missing row"));
        }
        oauthCodes.set(code.digest, copy(code));
        return Promise.resolve();
      },
      consumeCode(digest) {
        const found = oauthCodes.get(digest);
        if (!found) return Promise.resolve(null);
        oauthCodes.delete(digest);
        return Promise.resolve(found);
      },
      endGrantByCode(codeDigest, at) {
        for (const grant of oauthGrants.values()) {
          if (grant.codeDigest === codeDigest) return Promise.resolve(dropGrant(grant.id, at));
        }
        return Promise.resolve(null);
      },
      insertGrant(grant, firstAccessToken, limit) {
        const account = accounts.get(grant.accountId);
        if (!account || account.status !== "active") {
          return Promise.resolve({ status: "account_inactive" });
        }
        if (liveOtherGrants(grant.accountId, grant.clientId, limit.at) >= limit.maxOtherGrants) {
          return Promise.resolve({ status: "limit_reached" });
        }
        if (!oauthClients.has(grant.clientId)) {
          return Promise.reject(new Error("oauth grant references a missing client"));
        }
        const clash = [...oauthGrants.values()].some(
          (g) =>
            g.id === grant.id ||
            (grant.codeDigest !== null && g.codeDigest === grant.codeDigest) ||
            (grant.refreshRefDigest !== null && g.refreshRefDigest === grant.refreshRefDigest),
        );
        if (clash || oauthAccessTokens.has(firstAccessToken.digest)) {
          return Promise.reject(new Error("duplicate oauth grant or token"));
        }
        let replaced: OAuthGrantRecord | null = null;
        for (const existing of oauthGrants.values()) {
          if (existing.accountId === grant.accountId && existing.clientId === grant.clientId) {
            replaced = dropGrant(existing.id, limit.at);
          }
        }
        oauthGrants.set(grant.id, copy(grant));
        oauthAccessTokens.set(firstAccessToken.digest, copy(firstAccessToken));
        return Promise.resolve({ status: "inserted", replaced });
      },
      importGrant(grant, limit) {
        if (oauthGrants.has(grant.id)) return Promise.resolve("id_taken");
        if (importTombstones.has(tombstoneKey("grant", grant.id))) {
          return Promise.resolve("revoked");
        }
        const account = accounts.get(grant.accountId);
        if (!account || account.status !== "active") return Promise.resolve("account_inactive");
        const taken = [...oauthGrants.values()].some(
          (g) => g.accountId === grant.accountId && g.clientId === grant.clientId,
        );
        if (taken) return Promise.resolve("account_client_taken");
        if (liveOtherGrants(grant.accountId, grant.clientId, limit.at) >= limit.maxOtherGrants) {
          return Promise.resolve("limit_reached");
        }
        if (!oauthClients.has(grant.clientId)) {
          return Promise.reject(new Error("oauth grant references a missing client"));
        }
        oauthGrants.set(grant.id, copy(grant));
        return Promise.resolve("inserted");
      },
      findGrantByRefreshRef(refDigest) {
        return Promise.resolve(findGrantBy((g) => g.refreshRefDigest === refDigest));
      },
      findGrant(id) {
        return Promise.resolve(findGrantBy((g) => g.id === id));
      },
      rotateGrant(id, expectedGeneration, update, accessToken, pruneBefore) {
        const found = oauthGrants.get(id);
        if (!found || found.generation !== expectedGeneration) return Promise.resolve(false);
        if (oauthAccessTokens.has(accessToken.digest)) {
          return Promise.reject(new Error("duplicate oauth access token"));
        }
        Object.assign(found, copy(update));
        oauthAccessTokens.set(accessToken.digest, copy(accessToken));
        for (const [digest, token] of oauthAccessTokens) {
          if (token.grantId === id && token.expiresAt.getTime() <= pruneBefore.getTime()) {
            oauthAccessTokens.delete(digest);
          }
        }
        return Promise.resolve(true);
      },
      findAccessToken(digest) {
        const token = oauthAccessTokens.get(digest);
        const grant = token ? oauthGrants.get(token.grantId) : undefined;
        const account = grant ? accounts.get(grant.accountId) : undefined;
        if (!token || !grant || !account) return Promise.resolve(null);
        return Promise.resolve({
          token: copy(token),
          grant: copy(grant),
          accountStatus: account.status,
        });
      },
      deleteGrant(id, match, at) {
        const found = oauthGrants.get(id);
        if (!found) return Promise.resolve(null);
        const owned =
          "clientId" in match
            ? found.clientId === match.clientId
            : found.accountId === match.accountId;
        return Promise.resolve(owned ? dropGrant(id, at) : null);
      },
      deleteGrantsForAccount(accountId, at) {
        const ended: OAuthGrantRecord[] = [];
        for (const grant of oauthGrants.values()) {
          if (grant.accountId !== accountId) continue;
          const dropped = dropGrant(grant.id, at);
          if (dropped) ended.push(dropped);
        }
        for (const [digest, code] of oauthCodes) {
          if (code.accountId === accountId) oauthCodes.delete(digest);
        }
        return Promise.resolve(ended);
      },
      listGrants(accountId, at) {
        return Promise.resolve(
          [...oauthGrants.values()]
            .filter((g) => g.accountId === accountId && g.expiresAt.getTime() > at.getTime())
            .toSorted(
              (a, b) => a.createdAt.getTime() - b.createdAt.getTime() || (a.id < b.id ? -1 : 1),
            )
            .map(copy),
        );
      },
      purge({ at, unusedBefore, idleBefore, windowBefore }) {
        const now = at.getTime();
        const grants: OAuthGrantRecord[] = [];
        for (const grant of oauthGrants.values()) {
          if (grant.expiresAt.getTime() > now) continue;
          const dropped = dropGrant(grant.id, at);
          if (dropped) grants.push(dropped);
        }
        let codes = 0;
        for (const [digest, code] of oauthCodes) {
          if (code.expiresAt.getTime() <= now) {
            oauthCodes.delete(digest);
            codes += 1;
          }
        }
        let accessTokens = 0;
        for (const [digest, token] of oauthAccessTokens) {
          if (token.expiresAt.getTime() <= now) {
            oauthAccessTokens.delete(digest);
            accessTokens += 1;
          }
        }
        const busy = new Set([
          ...[...oauthGrants.values()].map((g) => g.clientId),
          ...[...oauthCodes.values()].map((c) => c.clientId),
        ]);
        const clients: OAuthPurgeStoreResult["clients"] = [];
        for (const client of oauthClients.values()) {
          if (busy.has(client.id)) continue;
          const reason =
            client.lastUsedAt === null
              ? client.createdAt.getTime() < unusedBefore.getTime()
                ? "unused"
                : null
              : client.lastUsedAt.getTime() < idleBefore.getTime()
                ? "idle"
                : null;
          if (reason === null) continue;
          // No grant of it is left (no live one, the expired ones went above): nothing cascades.
          dropClient(client.id, at);
          clients.push({ id: client.id, reason });
        }
        let registrationWindows = 0;
        for (const slot of registrationCounts.keys()) {
          const start = Number(slot.slice(0, slot.indexOf("\u0000")));
          if (start < windowBefore.getTime()) {
            registrationCounts.delete(slot);
            registrationWindows += 1;
          }
        }
        return Promise.resolve({ clients, grants, codes, accessTokens, registrationWindows });
      },
      findImportTombstone(kind, id) {
        const at = importTombstones.get(tombstoneKey(kind, id));
        return Promise.resolve(at ? new Date(at) : null);
      },
      rollBackImport(kind, id, at) {
        if (kind === "grant") {
          if (oauthGrants.get(id)?.source !== "import") return Promise.resolve(null);
          dropGrant(id, null);
          return Promise.resolve([]);
        }
        if (oauthClients.get(id)?.source !== "import") return Promise.resolve(null);
        return Promise.resolve(dropClient(id, at, false));
      },
    },
  };
}
