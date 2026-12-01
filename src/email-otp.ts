import { addSeconds, secondsUntil } from "./clock.js";
import type { Context } from "./context.js";
import { digestsEqual, randomId, randomNumericCode, randomToken, OTP_DIGITS } from "./crypto.js";
import { normalizeEmail } from "./email.js";
import { MethodNotAllowedError, NotConfiguredError } from "./errors.js";
import type { OtpFlowRecord, OtpPurpose } from "./storage/types.js";

export type RequestCodeResult =
  | { status: "sent"; flowId: string; expiresAt: Date; resendAfter: Date }
  | { status: "cooldown"; retryAfterSeconds: number }
  | { status: "locked"; retryAfterSeconds: number };

export type CodeFailure = { status: "failed"; reason: "invalid" | "expired" | "locked" };

export type CheckCodeResult = { status: "verified"; flow: OtpFlowRecord } | CodeFailure;

/** Failures count per address and purpose, so step-up use does not affect sign-in. */
export const throttleKey = (purpose: OtpPurpose, addressDigest: string) =>
  `otp:${purpose}:${addressDigest}`;

const CODE_PATTERN = new RegExp(`^[0-9]{${OTP_DIGITS}}$`);
const FLOW_ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;

/**
 * Decides whether the mail goes out. Only a sign-in with `signInMailRecipients: "known"` passes
 * one; it must make the same store calls for every address.
 */
export type Delivery = (address: {
  email: string;
  addressDigest: string;
}) => Promise<"send" | "not_eligible">;

/**
 * What the engine issues. `gate` names the send cooldown (`<gate>:<address digest>`) and, for a
 * code, the flow purpose. A link shares the cooldown of the sign-in code.
 */
export type IssueInput =
  /** Sign-in code: no session; `deliver` with the recipient policy `known`. */
  | { kind: "code"; gate: "sign_in"; email: string; deliver?: Delivery }
  /** Step-up code: bound to the live session. */
  | { kind: "code"; gate: "step_up"; email: string; sessionId: string }
  /** Sign-in link: single use, no address lock; `deliver` with the recipient policy `known`. */
  | { kind: "link"; gate: "sign_in"; email: string; ttlSeconds: number; deliver?: Delivery };

/** The digest of a sign-in link token. It binds the link's id and address. */
export function signInLinkDigest(
  ctx: Context,
  input: { id: string; addressDigest: string; secret: string },
): Promise<string> {
  return ctx.hasher.digest(
    "sign-in-link-token",
    [input.id, "sign_in_link", input.addressDigest, input.secret].join("\u0000"),
  );
}

type FlowEvent = { flowId: string; addressDigest: string; purpose: OtpPurpose };

export interface OtpEngine {
  issue(input: IssueInput): Promise<RequestCodeResult>;
  check(input: {
    flowId: string;
    code: string;
    purpose: OtpPurpose;
    sessionId: string | null;
  }): Promise<CheckCodeResult>;
}

/** True if the sender took the mail; a sender error, also a synchronous one, is false. */
async function trySend(send: () => Promise<void>): Promise<boolean> {
  try {
    await send();
    return true;
  } catch {
    return false;
  }
}

/**
 * One-time codes by e-mail. The engine never reads account data. Without `deliver` it does the
 * same work for a known and an unknown address. With `deliver`, every address runs the same
 * store calls, and a mail error or a deferred send does not change the answer.
 */
export function createOtpEngine(ctx: Context): OtpEngine {
  const { config, store, hasher, clock, mail } = ctx;
  const rules = config.emailOtp;

  const codeDigest = (
    flow: Pick<OtpFlowRecord, "id" | "purpose" | "addressDigest" | "sessionId">,
    code: string,
  ) =>
    hasher.digest(
      "otp-code",
      [flow.id, flow.purpose, flow.addressDigest, flow.sessionId ?? "", code].join("\u0000"),
    );

  async function fail(
    reason: CodeFailure["reason"],
    detail: string,
    flow: OtpFlowRecord | null,
  ): Promise<CodeFailure> {
    await ctx.emit({
      type: "otp.verify_failed",
      ...(flow
        ? { flowId: flow.id, addressDigest: flow.addressDigest, purpose: flow.purpose }
        : {}),
      reason: detail,
    });
    return { status: "failed", reason };
  }

  /**
   * The send of the recipient policy `known`. The answer must not show whether a mail went out.
   * With `mail.defer`, the outcome event is recorded first (a throwing sink defers nothing for
   * any address), then every address defers one task, which sends at most once. Without it, the
   * sender is awaited, and its error becomes `otp.send_failed` instead of `otp.sent`.
   */
  async function sendToKnownRecipient(
    send: () => Promise<void>,
    event: FlowEvent,
    decision: "send" | "not_eligible",
  ): Promise<void> {
    const outcome =
      decision === "send"
        ? ({ type: "otp.sent", ...event } as const)
        : ({ type: "otp.send_refused", ...event, reason: "not_eligible" } as const);
    if (mail.defer) {
      await ctx.emit(outcome);
      let ran = false;
      mail.defer(async () => {
        if (ran) return;
        ran = true;
        if (decision === "send" && !(await trySend(send))) {
          // Runs after the response: a sink error here has no caller to reach.
          await ctx.emit({ type: "otp.send_failed", ...event }).catch(() => undefined);
        }
      });
      return;
    }
    if (decision === "send" && !(await trySend(send))) {
      await ctx.emit({ type: "otp.send_failed", ...event });
      return;
    }
    await ctx.emit(outcome);
  }

  function sendSignInLink(message: { to: string; token: string; expiresInMinutes: number }) {
    if (!mail.sendSignInLink) throw new NotConfiguredError("mail.sendSignInLink");
    return mail.sendSignInLink(message);
  }

  async function issue(input: IssueInput): Promise<RequestCodeResult> {
    const email = normalizeEmail(input.email);
    const addressDigest = await hasher.digest("address", email);
    const now = clock.now();
    const link = input.kind === "link";
    const purpose: OtpPurpose = link ? "sign_in_link" : input.gate;

    // Codes only: a 6-digit code can be guessed, a 256-bit link cannot.
    const lockedUntil = link
      ? null
      : await store.throttle.peek(throttleKey(purpose, addressDigest), now);
    if (lockedUntil) {
      await ctx.emit({ type: "otp.send_refused", addressDigest, purpose, reason: "locked" });
      return { status: "locked", retryAfterSeconds: secondsUntil(now, lockedUntil) };
    }

    const slot = await store.otp.claimSendSlot(
      `${input.gate}:${addressDigest}`,
      now,
      rules.resendCooldownSeconds,
    );
    if (!slot.claimed) {
      await ctx.emit({ type: "otp.send_refused", addressDigest, purpose, reason: "cooldown" });
      return { status: "cooldown", retryAfterSeconds: secondsUntil(now, slot.nextAllowedAt) };
    }

    const deliver = input.gate === "sign_in" ? input.deliver : undefined;
    const decision = deliver ? await deliver({ email, addressDigest }) : "send";

    await store.otp.supersedeOpen(addressDigest, purpose, now);
    // A flow without a mail stores the digest of a random 256-bit value: no code verifies it.
    const secret = decision === "send" && !link ? randomNumericCode() : randomToken();
    const base = {
      id: randomId(),
      purpose,
      addressDigest,
      sessionId: input.gate === "step_up" ? input.sessionId : null,
    };
    const ttlSeconds = link ? input.ttlSeconds : rules.codeTtlSeconds;
    const flow: OtpFlowRecord = {
      ...base,
      email,
      codeDigest: link
        ? await signInLinkDigest(ctx, { id: base.id, addressDigest, secret })
        : await codeDigest(base, secret),
      createdAt: now,
      expiresAt: addSeconds(now, ttlSeconds),
      attempts: 0,
      // A link: the attempt counter counts redemptions, so one makes it single use.
      maxAttempts: link ? 1 : rules.maxAttemptsPerCode,
      consumedAt: null,
      supersededAt: null,
    };
    await store.otp.insert(flow);
    const expiresInMinutes = Math.floor(ttlSeconds / 60);
    const send = link
      ? () => sendSignInLink({ to: email, token: `${flow.id}.${secret}`, expiresInMinutes })
      : () => mail.sendCode({ to: email, code: secret, purpose: input.gate, expiresInMinutes });
    const event = { flowId: flow.id, addressDigest, purpose };
    if (deliver) {
      await sendToKnownRecipient(send, event, decision);
    } else {
      await send();
      await ctx.emit({ type: "otp.sent", ...event });
    }
    return {
      status: "sent",
      flowId: flow.id,
      expiresAt: flow.expiresAt,
      resendAfter: slot.nextAllowedAt,
    };
  }

  async function check(input: {
    flowId: string;
    code: string;
    purpose: OtpPurpose;
    sessionId: string | null;
  }): Promise<CheckCodeResult> {
    const code: unknown = input.code;
    const codeIsWellFormed = typeof code === "string" && CODE_PATTERN.test(code);
    const flow =
      typeof input.flowId === "string" && FLOW_ID_PATTERN.test(input.flowId)
        ? await store.otp.findById(input.flowId)
        : null;

    if (
      !flow ||
      flow.purpose !== input.purpose ||
      flow.sessionId !== input.sessionId ||
      !codeIsWellFormed
    ) {
      // Same hashing work as a real comparison, then the same failure as a wrong code.
      await hasher.digest("otp-code", `unknown\u0000${typeof code === "string" ? code : ""}`);
      return fail("invalid", flow ? "flow_mismatch" : "unknown_flow", flow);
    }

    const now = clock.now();
    const addressKey = throttleKey(flow.purpose, flow.addressDigest);
    if (await store.throttle.peek(addressKey, now)) {
      return fail("locked", "address_locked", flow);
    }
    if (now.getTime() >= flow.expiresAt.getTime()) {
      return fail("expired", "expired", flow);
    }

    const attempt = await store.otp.reserveAttempt(flow.id, now);
    if (attempt.status === "unavailable") return fail("invalid", "not_open", flow);
    if (attempt.status === "exhausted") return fail("locked", "attempts_exhausted", flow);

    const throttle = await store.throttle.reserve(addressKey, now, rules.addressLockout);
    if (!throttle.allowed) {
      if (throttle.lockedNow) {
        await ctx.emit({
          type: "address.locked",
          addressDigest: flow.addressDigest,
          purpose: flow.purpose,
        });
      }
      return fail("locked", "address_locked", flow);
    }

    const matches = digestsEqual(await codeDigest(flow, input.code), flow.codeDigest);
    if (!matches) {
      const lastAttempt = attempt.attempts >= flow.maxAttempts;
      const failure = await fail(lastAttempt ? "locked" : "invalid", "wrong_code", flow);
      if (lastAttempt) {
        await ctx.emit({
          type: "otp.locked",
          flowId: flow.id,
          addressDigest: flow.addressDigest,
          purpose: flow.purpose,
        });
      }
      return failure;
    }

    if (!(await store.otp.consume(flow.id, now))) {
      return fail("invalid", "not_open", flow);
    }
    await store.throttle.reset(addressKey);
    await ctx.emit({
      type: "otp.verified",
      flowId: flow.id,
      addressDigest: flow.addressDigest,
      purpose: flow.purpose,
    });
    return { status: "verified", flow };
  }

  return { issue, check };
}

export function assertMethodAllowed(allowed: readonly string[], method: string): void {
  if (!allowed.includes(method)) throw new MethodNotAllowedError(method);
}
