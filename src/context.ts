import type { AccountView } from "./accounts.js";
import type { AuditEvent, AuditSink } from "./audit.js";
import type { Clock } from "./clock.js";
import type { IdentkitConfig, SignInPolicy } from "./config.js";
import type { SecretHasher } from "./crypto.js";
import { markSinkError } from "./first-error.js";
import type { IdentityVerificationAdapter } from "./identity-verification.js";
import type { InvitationView } from "./invitation-records.js";
import type { SecretSealer } from "./sealer.js";
import type { IdentkitStore } from "./storage/types.js";

export type OtpMailPurpose = "sign_in" | "step_up";

/**
 * Delivers mails with a one-time secret. identkit passes only the recipient, the secret, its
 * lifetime, for an invitation the invitation, and the caller's `context`. The message must not
 * carry other personal data. Build a link in your sender: put the token into the URL fragment
 * (`https://app.example/invitation#<token>`), so it is not sent to a server, not logged and not
 * in a `Referer` header.
 *
 * `context` is the value that the call which sent the mail got as `context`, the same
 * reference, for example a tenant to pick the template and the sender address. identkit never
 * reads, stores, logs or audits it. The field is missing if the call got none.
 */
export interface MailSender {
  sendCode(message: {
    to: string;
    code: string;
    purpose: OtpMailPurpose;
    expiresInMinutes: number;
    context?: unknown;
  }): Promise<void>;
  /** Required with the option `signInLinks`. Mails a single-use sign-in link. */
  sendSignInLink?(message: {
    to: string;
    token: string;
    expiresInMinutes: number;
    context?: unknown;
  }): Promise<void>;
  /** Required with the option `invitations`. Mails the invitation's link. */
  sendInvitation?(message: {
    to: string;
    token: string;
    invitation: InvitationView;
    expiresAt: Date;
    context?: unknown;
  }): Promise<void>;
  /**
   * Optional. Keeps `task` and starts it one macrotask after the handler returns: collect the tasks
   * of a request, then pass them to `ctx.waitUntil` behind `scheduler.wait(0)` in a Worker, or to
   * `setImmediate` in Node. Starting `task` inside `defer` breaks the purpose: the response time
   * then shows whether a mail went out. identkit uses it only for sign-in codes and links with the
   * policy `signInMailRecipients: "known"`, and ignores it otherwise; `otp.sent` then means
   * "accepted for delivery". `task` never throws (a sender error becomes the event
   * `otp.send_failed`) and sends at most once. Tasks run in no fixed order: a superseded code or
   * link can arrive after the newer one (only the newest works). A task that never runs (the
   * process ends first) loses the mail silently; use a durable queue if that matters.
   */
  defer?(task: () => Promise<void>): void;
}

export interface Context {
  config: IdentkitConfig;
  store: IdentkitStore;
  hasher: SecretHasher;
  clock: Clock;
  mail: MailSender;
  getPolicy: () => Promise<SignInPolicy>;
  identityVerification: IdentityVerificationAdapter | null;
  sealer: SecretSealer | null;
  /**
   * The consumer's decision whether an account needs a second factor whatever `secondFactor`
   * says. The policy's `privilegedSecondFactor: "as_policy"` turns that rule off.
   */
  isPrivilegedAccount: (account: AccountView) => Promise<boolean>;
  emit(event: Omit<AuditEvent, "at"> & { at?: Date }): Promise<void>;
}

/** The `context` field of a mail message: the caller's value, or no field without one. */
export function mailContext(context: unknown): { context?: unknown } {
  return context === undefined ? {} : { context };
}

export function createEmitter(sink: AuditSink, clock: Clock): Context["emit"] {
  return async (event) => {
    try {
      await sink.emit({ ...event, at: event.at ?? clock.now() });
    } catch (error) {
      markSinkError(error);
      throw error;
    }
  };
}
