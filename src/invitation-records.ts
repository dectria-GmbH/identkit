import { z } from "zod";
import type { AccountView } from "./account-view.js";
import type { Context } from "./context.js";
import { digestsEqual, randomToken } from "./crypto.js";
import { InvalidArgumentError } from "./errors.js";
import { parseIdToken } from "./id-tokens.js";
import type { IdentkitStore, InvitationEndReason, InvitationRecord } from "./storage/types.js";

const DAY_SECONDS = 86_400;

/** What the hook `onAccepted` receives. `accountCreated`: the accept created the account. */
export interface InvitationAcceptedEvent {
  invitation: InvitationView;
  account: AccountView;
  accountCreated: boolean;
}

export type InvitationAcceptedHook = (event: InvitationAcceptedEvent) => void | Promise<void>;

/** Options of `createIdentkit({ invitations })`. See the README section "Invitations". */
export const invitationOptionsSchema = z
  .object({
    /** Lifetime of an invitation and of each resent link, in seconds. Default 7 days. */
    ttlSeconds: z
      .number()
      .int()
      .min(3600)
      .max(30 * DAY_SECONDS)
      .default(7 * DAY_SECONDS),
    /**
     * What `create` does for an address that has an account: `refuse` answers `account_exists`;
     * `sign_in_required` creates the invitation, and its `accept` answers `sign_in_required`.
     * Default `refuse`.
     */
    existingAccounts: z.enum(["refuse", "sign_in_required"]).default("refuse"),
    /** Seconds between two mails of one invitation. Default 60. */
    resendCooldownSeconds: z.number().int().min(1).max(3600).default(60),
    /** `purge` deletes invitations accepted, ended or expired this many days ago. Default 30. */
    retentionDays: z.number().int().min(1).max(3650).default(30),
    /**
     * Called once per invitation, after the accept that won and its event `invitation.accepted`.
     * If it throws, the call throws `InvitationHookError`; the acceptance stands.
     */
    onAccepted: z
      .custom<InvitationAcceptedHook>((value) => typeof value === "function", {
        message: "onAccepted must be a function",
      })
      .optional(),
  })
  .strict();

export type InvitationOptions = z.input<typeof invitationOptionsSchema>;
export type InvitationSettings = z.output<typeof invitationOptionsSchema>;

/** Checks the `invitations` option. Throws `InvalidArgumentError` for invalid options. */
export function parseInvitationOptions(options: unknown): InvitationSettings {
  const parsed = invitationOptionsSchema.safeParse(options);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    const detail = issue
      ? `${issue.path.map(String).join(".")} ${issue.message}`.trim()
      : "invalid options";
    throw new InvalidArgumentError(`invitations: ${detail}`);
  }
  return parsed.data;
}

/** What a consumer sees of an invitation. Never contains the token or its digest. */
export interface InvitationView {
  id: string;
  email: string;
  displayName: string | null;
  ref: string | null;
  status: "open" | "expired" | "accepted" | "ended";
  createdAt: Date;
  expiresAt: Date;
  lastSentAt: Date;
  acceptedAt: Date | null;
  acceptedAccountId: string | null;
  endedAt: Date | null;
  endReason: InvitationEndReason | null;
}

export type InvitationStore = NonNullable<IdentkitStore["invitations"]>;

/** Not accepted and not ended; it may have expired. */
export const isUnended = (invitation: InvitationRecord) =>
  invitation.acceptedAt === null && invitation.endedAt === null;

/** `now` at or after `expiresAt` is expired. */
export const isExpired = (invitation: InvitationRecord, now: Date) =>
  now.getTime() >= invitation.expiresAt.getTime();

export function toInvitationView(record: InvitationRecord, now: Date): InvitationView {
  const status =
    record.acceptedAt !== null
      ? "accepted"
      : record.endedAt !== null
        ? "ended"
        : isExpired(record, now)
          ? "expired"
          : "open";
  return {
    id: record.id,
    email: record.email,
    displayName: record.displayName,
    ref: record.ref,
    status,
    createdAt: record.createdAt,
    expiresAt: record.expiresAt,
    lastSentAt: record.lastSentAt,
    acceptedAt: record.acceptedAt,
    acceptedAccountId: record.acceptedAccountId,
    endedAt: record.endedAt,
    endReason: record.endReason,
  };
}

/** The digest of an invitation token. It binds the row's id and address. */
export function invitationTokenDigest(
  ctx: Context,
  input: { id: string; addressDigest: string; secret: string },
): Promise<string> {
  return ctx.hasher.digest(
    "invitation-token",
    [input.id, input.addressDigest, input.secret].join("\u0000"),
  );
}

export type TokenCheck =
  | {
      status: "invalid";
      reason: "malformed_token" | "unknown" | "wrong_token";
      /** Set when a row with the token's id exists. */
      invitationId?: string;
    }
  | { status: "match"; invitation: InvitationRecord; digest: string };

/**
 * Finds the invitation of a token and compares its secret in constant time, before anything
 * looks at the row's state. Hashes once on every path, also for a malformed token.
 */
export async function checkInvitationToken(
  ctx: Context,
  store: InvitationStore,
  token: unknown,
): Promise<TokenCheck> {
  const parsed = parseIdToken(token);
  const invitation = parsed ? await store.findById(parsed.id) : null;
  const digest = await invitationTokenDigest(ctx, {
    id: parsed?.id ?? "",
    addressDigest: invitation?.addressDigest ?? "",
    secret: parsed?.secret ?? randomToken(),
  });
  if (!parsed) return { status: "invalid", reason: "malformed_token" };
  if (!invitation) return { status: "invalid", reason: "unknown" };
  if (!digestsEqual(digest, invitation.tokenDigest)) {
    return { status: "invalid", reason: "wrong_token", invitationId: invitation.id };
  }
  return { status: "match", invitation, digest };
}

/** Ends the invitation and records the event, if this call ended it. */
export async function endInvitation(
  ctx: Context,
  store: InvitationStore,
  invitationId: string,
  reason: InvitationEndReason,
): Promise<boolean> {
  const ended = await store.end(invitationId, ctx.clock.now(), reason);
  if (ended) await ctx.emit({ type: "invitation.ended", invitationId, reason });
  return ended;
}
