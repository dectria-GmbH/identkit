import { addSeconds, secondsUntil } from "./clock.js";
import { mailContext, type Context, type MailSender } from "./context.js";
import { normalizeEmail } from "./email.js";
import { InvalidArgumentError, InvitationChangedError, NotConfiguredError } from "./errors.js";
import { newIdToken } from "./id-tokens.js";
import {
  createInvitationAccept,
  type AcceptForSessionResult,
  type AcceptInvitationResult,
} from "./invitation-accept.js";
import {
  checkInvitationToken,
  endInvitation,
  invitationTokenDigest,
  isExpired,
  isUnended,
  toInvitationView,
  type InvitationSettings,
  type InvitationStore,
  type InvitationView,
} from "./invitation-records.js";
import { isRecord } from "./records.js";
import { checkSendKey, type InvitationSendLimit } from "./send-limits.js";
import type { SessionInternals } from "./sessions.js";
import type { InvitationRecord } from "./storage/types.js";
import { boundedLimit, checkTokenName, requireId } from "./token-parts.js";

const DAY_SECONDS = 86_400;
/** Invitation references: 1 to 128 visible ASCII characters. */
const VISIBLE_ID = /^[\x21-\x7e]{1,128}$/;
const DEFAULT_LIST_LIMIT = 100;
const MAX_LIST_LIMIT = 1000;
const DEFAULT_PURGE_LIMIT = 1000;
const MAX_PURGE_LIMIT = 10_000;

export type CreateInvitationResult =
  | { status: "created"; invitation: InvitationView }
  /** `existingAccounts: "refuse"` and an account holds the address. */
  | { status: "account_exists"; accountId: string }
  /** An open invitation for this address and `ref` exists; use `resend`. */
  | { status: "already_open"; invitation: InvitationView }
  | { status: "rate_limited"; retryAfterSeconds: number };

export type ResendInvitationResult =
  | { status: "sent"; invitation: InvitationView }
  | { status: "not_open" }
  | { status: "cooldown"; retryAfterSeconds: number }
  | { status: "rate_limited"; retryAfterSeconds: number };

export type InspectInvitationResult =
  | {
      status: "open";
      /** For display and support only: no call accepts an invitation by its id. */
      invitationId: string;
      email: string;
      displayName: string | null;
      expiresAt: Date;
    }
  | { status: "invalid" };

export interface Invitations {
  /**
   * Administrative. Creates an open invitation and mails its link with `mail.sendInvitation`.
   * `limitKey` is your id of the inviter, for the per-inviter send limit; it is hashed and not
   * stored. If the mail throws, the call throws and the invitation stays open; `resend` sends it
   * after the cooldown. `context` goes to `mail.sendInvitation` unchanged (see `MailSender`).
   */
  create(input: {
    email: string;
    displayName?: string;
    ref?: string;
    limitKey?: string;
    context?: unknown;
  }): Promise<CreateInvitationResult>;
  /** Read only, for the page that the link opens. Never consumes and never writes. */
  inspect(token: string): Promise<InspectInvitationResult>;
  /** Handles the invitation of this token, and only that one. Call it only from a POST. */
  accept(input: { token: string }): Promise<AcceptInvitationResult>;
  /**
   * Accepts the invitation of this token for the signed-in person: the session's account must
   * hold the invitation's address. No new session. Call it only from a POST route with your
   * CSRF protection, and only when the person clicks to accept.
   */
  acceptForSession(input: { sessionToken: string; token: string }): Promise<AcceptForSessionResult>;
  /**
   * Administrative. A new link and a new lifetime; the old link stops working. `context` goes to
   * `mail.sendInvitation` unchanged.
   */
  resend(
    invitationId: string,
    options?: { limitKey?: string; context?: unknown },
  ): Promise<ResendInvitationResult>;
  /** Administrative. Returns true if this call ended the invitation. */
  revoke(invitationId: string): Promise<boolean>;
  /** Administrative. */
  get(invitationId: string): Promise<InvitationView | null>;
  /**
   * Administrative. Open invitations by default, oldest first; `email` finds a person's
   * invitations. `limit` defaults to 100, at most 1000.
   */
  list(options?: {
    ref?: string;
    email?: string;
    includeEnded?: boolean;
    limit?: number;
  }): Promise<InvitationView[]>;
  /**
   * Administrative. Deletes invitations accepted, ended or expired `retentionDays` ago, at most
   * `limit` (default 1000, at most 10000). Returns how many. Call it on a schedule.
   */
  purge(options?: { limit?: number }): Promise<number>;
}

const notConfigured = () => Promise.reject(new NotConfiguredError("invitations"));

/** The service behind `identkit.invitations` when the `invitations` option is missing. */
export function unconfiguredInvitations(): Invitations {
  return {
    create: notConfigured,
    inspect: notConfigured,
    accept: notConfigured,
    acceptForSession: notConfigured,
    resend: notConfigured,
    revoke: notConfigured,
    get: notConfigured,
    list: notConfigured,
    purge: notConfigured,
  };
}

function checkRef(value: unknown): string | null {
  if (value === undefined) return null;
  if (typeof value !== "string" || !VISIBLE_ID.test(value)) {
    throw new InvalidArgumentError("ref must be 1 to 128 visible ASCII characters");
  }
  return value;
}

function optionsRecord(value: unknown, call: string): Record<string, unknown> {
  if (value === undefined) return {};
  if (!isRecord(value)) throw new InvalidArgumentError(`${call} options must be an object`);
  return value;
}

function requireStore(ctx: Context): InvitationStore {
  const store = ctx.store.invitations;
  if (!store) throw new NotConfiguredError("store.invitations");
  return store;
}

function requireSender(ctx: Context): NonNullable<MailSender["sendInvitation"]> {
  const { mail } = ctx;
  if (!mail.sendInvitation) throw new NotConfiguredError("mail.sendInvitation");
  // Read per send, as the other mail members are, so a sender set later is used.
  return async (message) => {
    if (!mail.sendInvitation) throw new NotConfiguredError("mail.sendInvitation");
    await mail.sendInvitation(message);
  };
}

/**
 * Invitations. Throws `NotConfiguredError` if the store has no `invitations` or the mail sender
 * has no `sendInvitation`.
 */
export function createInvitations(
  ctx: Context,
  internals: SessionInternals,
  limit: InvitationSendLimit,
  settings: InvitationSettings,
): Invitations {
  const store: InvitationStore = requireStore(ctx);
  const sendInvitation = requireSender(ctx);
  const { clock, hasher } = ctx;
  const accepting = createInvitationAccept(ctx, store, internals, settings);

  /** Counts one mail; on a refusal records the event and returns the answer. */
  async function reserveMail(
    input: { limitKey: string | undefined; ref: string | null },
    invitationId: string | undefined,
  ): Promise<{ status: "rate_limited"; retryAfterSeconds: number } | null> {
    const reserved = await limit.reserve(input);
    if (reserved.status === "reserved") return null;
    await ctx.emit({
      type: "invitation.send_refused",
      ...(invitationId === undefined ? {} : { invitationId }),
      reason: reserved.reason,
    });
    return { status: "rate_limited", retryAfterSeconds: reserved.retryAfterSeconds };
  }

  async function mail(
    record: InvitationRecord,
    token: string,
    reason: "created" | "resent",
    context: unknown,
  ): Promise<InvitationView> {
    const invitation = toInvitationView(record, clock.now());
    await sendInvitation({
      to: record.email,
      token,
      invitation,
      expiresAt: record.expiresAt,
      ...mailContext(context),
    });
    await ctx.emit({ type: "invitation.sent", invitationId: record.id, reason });
    return invitation;
  }

  async function findOpen(
    addressDigest: string,
    ref: string | null,
  ): Promise<InvitationRecord | null> {
    const open = await store.listOpenByAddress(addressDigest, clock.now());
    return open.find((invitation) => invitation.ref === ref) ?? null;
  }

  return {
    async create(input) {
      if (!isRecord(input)) throw new InvalidArgumentError("create input must be an object");
      const email = normalizeEmail(input.email);
      const displayName =
        input.displayName === undefined ? null : checkTokenName(input.displayName);
      const ref = checkRef(input.ref);
      const limitKey = checkSendKey(input.limitKey, "limitKey");
      const addressDigest = await hasher.digest("address", email);

      // Counted before the account read and the insert: a probe that ends in `account_exists`
      // or `already_open` uses budget too, so the limit also caps probing for accounts.
      const refused = await reserveMail({ limitKey, ref }, undefined);
      if (refused) return refused;
      const account = await ctx.store.accounts.findByEmail(email);
      if (account && settings.existingAccounts === "refuse") {
        return { status: "account_exists", accountId: account.id };
      }

      // Two tries: an open invitation can be accepted or ended between the insert and the read.
      for (let attempt = 0; attempt < 2; attempt += 1) {
        const now = clock.now();
        const { id, secret, token } = newIdToken();
        const record: InvitationRecord = {
          id,
          email,
          addressDigest,
          displayName,
          ref,
          tokenDigest: await invitationTokenDigest(ctx, { id, addressDigest, secret }),
          createdAt: now,
          expiresAt: addSeconds(now, settings.ttlSeconds),
          lastSentAt: now,
          acceptedAt: null,
          acceptedAccountId: null,
          endedAt: null,
          endReason: null,
        };
        const inserted = await store.insert(record, now);
        if (inserted.status === "inserted") {
          if (inserted.replacedId !== null) {
            await ctx.emit({
              type: "invitation.ended",
              invitationId: inserted.replacedId,
              reason: "replaced",
            });
          }
          await ctx.emit({ type: "invitation.created", invitationId: id, addressDigest });
          return {
            status: "created",
            invitation: await mail(record, token, "created", input.context),
          };
        }
        const open = await findOpen(addressDigest, ref);
        if (open) {
          return { status: "already_open", invitation: toInvitationView(open, clock.now()) };
        }
      }
      throw new InvitationChangedError();
    },

    async inspect(token) {
      const checked = await checkInvitationToken(ctx, store, token);
      if (checked.status !== "match") return { status: "invalid" };
      const { invitation } = checked;
      if (!isUnended(invitation) || isExpired(invitation, clock.now())) {
        return { status: "invalid" };
      }
      return {
        status: "open",
        invitationId: invitation.id,
        email: invitation.email,
        displayName: invitation.displayName,
        expiresAt: invitation.expiresAt,
      };
    },

    accept: (input) => accepting.accept(input),
    acceptForSession: (input) => accepting.acceptForSession(input),

    async resend(invitationId, options) {
      const id = requireId(invitationId, "invitationId");
      const resendOptions = optionsRecord(options, "resend");
      const limitKey = checkSendKey(resendOptions.limitKey, "limitKey");
      const invitation = await store.findById(id);
      // An expired invitation can be resent: it gets a new lifetime.
      if (!invitation || !isUnended(invitation)) return { status: "not_open" };
      const now = clock.now();
      const cooldownEnd = addSeconds(invitation.lastSentAt, settings.resendCooldownSeconds);
      const cooldown = async () => {
        await ctx.emit({ type: "invitation.send_refused", invitationId: id, reason: "cooldown" });
        return { status: "cooldown" as const, retryAfterSeconds: secondsUntil(now, cooldownEnd) };
      };
      if (now.getTime() < cooldownEnd.getTime()) return cooldown();
      const refused = await reserveMail({ limitKey, ref: invitation.ref }, id);
      if (refused) return refused;

      const { secret, token } = newIdToken(id);
      const next = {
        tokenDigest: await invitationTokenDigest(ctx, {
          id,
          addressDigest: invitation.addressDigest,
          secret,
        }),
        expiresAt: addSeconds(now, settings.ttlSeconds),
        lastSentAt: now,
      };
      // Of two concurrent calls only one replaces the token; the other sends nothing. A call
      // that lost to an accept, a revoke or an end answers not_open instead.
      if (!(await store.replaceToken(id, invitation.tokenDigest, next))) {
        const current = await store.findById(id);
        if (!current || !isUnended(current)) return { status: "not_open" };
        await ctx.emit({ type: "invitation.send_refused", invitationId: id, reason: "cooldown" });
        return { status: "cooldown", retryAfterSeconds: settings.resendCooldownSeconds };
      }
      return {
        status: "sent",
        invitation: await mail({ ...invitation, ...next }, token, "resent", resendOptions.context),
      };
    },

    async revoke(invitationId) {
      return endInvitation(ctx, store, requireId(invitationId, "invitationId"), "revoked");
    },

    async get(invitationId) {
      const found = await store.findById(requireId(invitationId, "invitationId"));
      return found ? toInvitationView(found, clock.now()) : null;
    },

    async list(options) {
      const input = optionsRecord(options, "list");
      const ref = checkRef(input.ref);
      const addressDigest =
        input.email === undefined
          ? null
          : await hasher.digest("address", normalizeEmail(input.email));
      if (input.includeEnded !== undefined && typeof input.includeEnded !== "boolean") {
        throw new InvalidArgumentError("includeEnded must be a boolean");
      }
      const now = clock.now();
      const rows = await store.list({
        ref,
        addressDigest,
        at: now,
        includeEnded: input.includeEnded === true,
        limit: boundedLimit(input.limit, DEFAULT_LIST_LIMIT, MAX_LIST_LIMIT),
      });
      return rows.map((row) => toInvitationView(row, now));
    },

    async purge(options) {
      const input = optionsRecord(options, "purge");
      const before = addSeconds(clock.now(), -settings.retentionDays * DAY_SECONDS);
      return store.purge({
        before,
        limit: boundedLimit(input.limit, DEFAULT_PURGE_LIMIT, MAX_PURGE_LIMIT),
      });
    },
  };
}
