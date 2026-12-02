import { addSeconds, secondsUntil } from "./clock.js";
import type { Context } from "./context.js";
import { digestsEqual, randomId, randomToken } from "./crypto.js";
import { normalizeEmail } from "./email.js";
import { MethodNotAllowedError, NotConfiguredError } from "./errors.js";
import { codeNormalizer, randomCode } from "./otp-code.js";
import { lockoutKey, sendGateKey } from "./otp-keys.js";
import { createAddressBudget } from "./address-budget.js";
import type { OtpFlowRecord, OtpPurpose } from "./storage/types.js";

/**
 * `locked`: code sign-in is paused for this address and client (or, for step-up, this address).
 * It carries no end time: a caller without a session must not learn when a lock ends.
 */
export type RequestCodeResult =
  | { status: "sent"; flowId: string; expiresAt: Date; resendAfter: Date }
  | { status: "cooldown"; retryAfterSeconds: number }
  | { status: "locked" };

export type CodeFailure = { status: "failed"; reason: "invalid" | "expired" | "locked" };

export type CheckCodeResult = { status: "verified"; flow: OtpFlowRecord } | CodeFailure;

/** The purposes of a code. A link is redeemed by its token and never checked as a code. */
export type CodePurpose = Exclude<OtpPurpose, "sign_in_link">;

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
 * A code to issue. `gate` is its purpose and names its send cooldown
 * (`<gate>:<address digest>`).
 */
export type IssueCodeInput =
  /**
   * Sign-in code: no session. `clientDigest` is the keyed hash of the caller's `clientKey`;
   * `deliver` with the recipient policy `known`.
   */
  | { gate: "sign_in"; email: string; clientDigest: string; deliver?: Delivery }
  /** Step-up code: bound to the live session. */
  | { gate: "step_up"; email: string; sessionId: string };

/** A sign-in link to issue: single use, no address lock, the cooldown of the sign-in code. */
export interface IssueLinkInput {
  email: string;
  /** The keyed hash of the caller's `clientKey`. */
  clientDigest: string;
  ttlSeconds: number;
  /** With the recipient policy `known`. */
  deliver?: Delivery;
}

/** No flow id: the link reaches only the mailbox, and no caller can wait for its redeem. */
export type IssueLinkResult =
  | { status: "sent"; expiresAt: Date; resendAfter: Date }
  | { status: "cooldown"; retryAfterSeconds: number };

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
  issueCode(input: IssueCodeInput): Promise<RequestCodeResult>;
  issueLink(input: IssueLinkInput): Promise<IssueLinkResult>;
  check(input: {
    flowId: string;
    code: string;
    purpose: CodePurpose;
    sessionId: string | null;
  }): Promise<CheckCodeResult>;
}

type FlowBase = Pick<OtpFlowRecord, "id" | "purpose" | "addressDigest" | "sessionId">;

/** What a code and a link differ in; `issueFlow` does the rest the same way. */
interface FlowSpec {
  purpose: OtpPurpose;
  gate: "sign_in" | "step_up";
  email: string;
  addressDigest: string;
  sessionId: string | null;
  clientDigest: string | null;
  ttlSeconds: number;
  maxAttempts: number;
  deliver: Delivery | undefined;
  /** The secret to mail; `mailed` false needs only a value that no check accepts. */
  newSecret(mailed: boolean): string;
  digest(base: FlowBase, secret: string): Promise<string>;
  send(flow: OtpFlowRecord, secret: string, expiresInMinutes: number): Promise<void>;
}

type IssuedFlow =
  | { status: "sent"; flow: OtpFlowRecord; resendAfter: Date }
  | { status: "cooldown"; retryAfterSeconds: number };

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
  const normalizeCode = codeNormalizer(rules.code);
  const budget = createAddressBudget(ctx);

  const codeDigest = (flow: FlowBase, code: string) =>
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

  async function address(input: string) {
    const email = normalizeEmail(input);
    return { email, addressDigest: await hasher.digest("address", email) };
  }

  /**
   * The send cooldown, the recipient policy, then one open flow per address, purpose and client.
   * Cooldown and supersede are per client: another client's request never holds back or ends
   * the owner's code.
   */
  async function issueFlow(spec: FlowSpec, now: Date): Promise<IssuedFlow> {
    const { purpose, addressDigest, clientDigest } = spec;
    const slot = await store.otp.claimSendSlot(
      sendGateKey(spec.gate, addressDigest, clientDigest),
      now,
      rules.resendCooldownSeconds,
    );
    if (!slot.claimed) {
      await ctx.emit({ type: "otp.send_refused", addressDigest, purpose, reason: "cooldown" });
      return { status: "cooldown", retryAfterSeconds: secondsUntil(now, slot.nextAllowedAt) };
    }

    const decision = spec.deliver
      ? await spec.deliver({ email: spec.email, addressDigest })
      : "send";
    await store.otp.supersedeOpen({ addressDigest, purpose, clientDigest }, now);
    const secret = spec.newSecret(decision === "send");
    const base: FlowBase = { id: randomId(), purpose, addressDigest, sessionId: spec.sessionId };
    const flow: OtpFlowRecord = {
      ...base,
      email: spec.email,
      clientDigest: spec.clientDigest,
      codeDigest: await spec.digest(base, secret),
      createdAt: now,
      expiresAt: addSeconds(now, spec.ttlSeconds),
      attempts: 0,
      maxAttempts: spec.maxAttempts,
      consumedAt: null,
      supersededAt: null,
    };
    await store.otp.insert(flow);
    const send = () => spec.send(flow, secret, Math.floor(spec.ttlSeconds / 60));
    const event = { flowId: flow.id, addressDigest, purpose };
    if (spec.deliver) {
      await sendToKnownRecipient(send, event, decision);
    } else {
      await send();
      await ctx.emit({ type: "otp.sent", ...event });
    }
    return { status: "sent", flow, resendAfter: slot.nextAllowedAt };
  }

  async function issueCode(input: IssueCodeInput): Promise<RequestCodeResult> {
    const { email, addressDigest } = await address(input.email);
    const now = clock.now();
    const purpose = input.gate;

    const clientDigest = input.gate === "sign_in" ? input.clientDigest : null;
    const lockedUntil = await store.throttle.peek(
      lockoutKey(purpose, addressDigest, clientDigest),
      now,
    );
    if (lockedUntil) {
      await ctx.emit({ type: "otp.send_refused", addressDigest, purpose, reason: "locked" });
      return { status: "locked" };
    }
    // No code could be checked, so none is sent.
    if (!(await budget.available(purpose, addressDigest))) {
      await ctx.emit({
        type: "otp.send_refused",
        addressDigest,
        purpose,
        reason: "address_budget",
      });
      return { status: "locked" };
    }

    const issued = await issueFlow(
      {
        purpose,
        gate: input.gate,
        email,
        addressDigest,
        sessionId: input.gate === "step_up" ? input.sessionId : null,
        clientDigest,
        ttlSeconds: rules.codeTtlSeconds,
        maxAttempts: rules.maxAttemptsPerCode,
        deliver: input.gate === "sign_in" ? input.deliver : undefined,
        // A flow without a mail stores the digest of a random 256-bit value: no code verifies it.
        newSecret: (mailed) => (mailed ? randomCode(rules.code) : randomToken()),
        digest: codeDigest,
        send: (flow, code, expiresInMinutes) =>
          mail.sendCode({ to: email, code, purpose, expiresInMinutes }),
      },
      now,
    );
    if (issued.status === "cooldown") return issued;
    const { flow, resendAfter } = issued;
    return { status: "sent", flowId: flow.id, expiresAt: flow.expiresAt, resendAfter };
  }

  async function issueLink(input: IssueLinkInput): Promise<IssueLinkResult> {
    const { email, addressDigest } = await address(input.email);
    // No address lock: a code can be guessed, a 256-bit link cannot.
    const issued = await issueFlow(
      {
        purpose: "sign_in_link",
        gate: "sign_in",
        email,
        addressDigest,
        sessionId: null,
        clientDigest: input.clientDigest,
        ttlSeconds: input.ttlSeconds,
        // The attempt counter counts redemptions, so one makes the link single use.
        maxAttempts: 1,
        deliver: input.deliver,
        newSecret: () => randomToken(),
        digest: (base, secret) => signInLinkDigest(ctx, { id: base.id, addressDigest, secret }),
        send: (flow, secret, expiresInMinutes) =>
          sendSignInLink({ to: email, token: `${flow.id}.${secret}`, expiresInMinutes }),
      },
      clock.now(),
    );
    if (issued.status === "cooldown") return issued;
    const { flow, resendAfter } = issued;
    return { status: "sent", expiresAt: flow.expiresAt, resendAfter };
  }

  async function check(input: {
    flowId: string;
    code: string;
    purpose: CodePurpose;
    sessionId: string | null;
  }): Promise<CheckCodeResult> {
    const code = normalizeCode(input.code);
    const flow =
      typeof input.flowId === "string" && FLOW_ID_PATTERN.test(input.flowId)
        ? await store.otp.findById(input.flowId)
        : null;

    if (
      !flow ||
      flow.purpose !== input.purpose ||
      flow.sessionId !== input.sessionId ||
      code === null
    ) {
      // Same hashing work as a real comparison, then the same failure as a wrong code.
      await hasher.digest("otp-code", `unknown\u0000${code ?? ""}`);
      return fail("invalid", flow ? "flow_mismatch" : "unknown_flow", flow);
    }

    const now = clock.now();
    // The client that requested the flow, not the caller: a client's guesses are bound to the
    // flows it requested, which its send limit bounds.
    const failureKey = lockoutKey(input.purpose, flow.addressDigest, flow.clientDigest);
    const lockedReason = input.purpose === "sign_in" ? "client_locked" : "address_locked";
    if (await store.throttle.peek(failureKey, now)) {
      return fail("locked", lockedReason, flow);
    }
    if (now.getTime() >= flow.expiresAt.getTime()) {
      return fail("expired", "expired", flow);
    }
    // A read before any count: a check that this read refuses costs neither the flow nor the
    // client. The reserve below stays the gate: checks that pass this read together cannot
    // compare more than `max` codes, and one that loses the race there has spent both.
    if (!(await budget.available(input.purpose, flow.addressDigest))) {
      return fail("locked", "address_budget", flow);
    }

    const attempt = await store.otp.reserveAttempt(flow.id, now);
    if (attempt.status === "unavailable") return fail("invalid", "not_open", flow);
    if (attempt.status === "exhausted") return fail("locked", "attempts_exhausted", flow);

    const throttle = await store.throttle.reserve(failureKey, now, rules.lockout);
    if (!throttle.allowed) {
      if (throttle.lockedNow) {
        await ctx.emit(
          input.purpose === "sign_in"
            ? {
                type: "otp.client_locked",
                addressDigest: flow.addressDigest,
                purpose: flow.purpose,
                clientDigest: flow.clientDigest ?? "none",
              }
            : { type: "address.locked", addressDigest: flow.addressDigest, purpose: flow.purpose },
        );
      }
      return fail("locked", lockedReason, flow);
    }
    // After the client's own counter: a locked client cannot spend the address's budget.
    if (!(await budget.reserve(input.purpose, flow.addressDigest))) {
      return fail("locked", "address_budget", flow);
    }

    const matches = digestsEqual(await codeDigest(flow, code), flow.codeDigest);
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
    await store.throttle.reset(failureKey);
    await ctx.emit({
      type: "otp.verified",
      flowId: flow.id,
      addressDigest: flow.addressDigest,
      purpose: flow.purpose,
    });
    return { status: "verified", flow };
  }

  return { issueCode, issueLink, check };
}

export function assertMethodAllowed(allowed: readonly string[], method: string): void {
  if (!allowed.includes(method)) throw new MethodNotAllowedError(method);
}
