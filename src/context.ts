import type { AccountView } from "./accounts.js";
import type { AuditEvent, AuditSink } from "./audit.js";
import type { Clock } from "./clock.js";
import type { IdentkitConfig, SignInPolicy } from "./config.js";
import type { SecretHasher } from "./crypto.js";
import type { IdentityVerificationAdapter } from "./identity-verification.js";
import type { SecretSealer } from "./sealer.js";
import type { IdentkitStore } from "./storage/types.js";

export type OtpMailPurpose = "sign_in" | "step_up";

/**
 * Delivers a one-time code by e-mail. identkit passes only the recipient, the code, the
 * purpose and the lifetime. The message must not carry other personal data.
 */
export interface MailSender {
  sendCode(message: {
    to: string;
    code: string;
    purpose: OtpMailPurpose;
    expiresInMinutes: number;
  }): Promise<void>;
  /**
   * Optional. Keeps `task` and starts it only after the response exists, for example by
   * collecting the tasks of a request and passing them to `ctx.waitUntil` after the handler in a
   * Worker, or to `setImmediate` in Node. Starting `task` inside `defer` breaks the purpose:
   * the response time then shows whether a mail went out. identkit uses it only for sign-in
   * codes with the policy `signInMailRecipients: "known"`, and ignores it otherwise; `otp.sent`
   * then means "accepted for delivery". `task` never throws (a sender error becomes the event
   * `otp.send_failed`) and sends at most once. Tasks run in no fixed order: a superseded code can
   * arrive after the newer one (only the newest works). A task that never runs (the process ends
   * first) loses the mail silently; use a durable queue if that matters.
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
  /** The consumer's decision whether an account needs a second factor whatever the policy says. */
  isPrivilegedAccount: (account: AccountView) => Promise<boolean>;
  emit(event: Omit<AuditEvent, "at"> & { at?: Date }): Promise<void>;
}

export function createEmitter(sink: AuditSink, clock: Clock): Context["emit"] {
  return async (event) => {
    await sink.emit({ ...event, at: event.at ?? clock.now() });
  };
}
