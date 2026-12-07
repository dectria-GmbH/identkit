import type { IssuedSession, SecondFactorMethod, SessionView } from "../../index.js";
import type { SessionInfo, SignInResponse } from "../contract.js";
import { clearCookie, readToken, secondsUntil, setCookie } from "../cookies.js";
import { exhaustive } from "../exhaustive.js";
import { SessionRevokeFailed } from "../errors.js";
import { reportError } from "../options.js";
import { failure, flowLocked, identkitLimited, ok, type Reply } from "../http.js";
import type { RouteContext } from "./route.js";

export function sessionInfo(view: SessionView): SessionInfo {
  return {
    accountId: view.accountId,
    authMethods: [...view.authMethods],
    createdAt: view.createdAt.toISOString(),
    expiresAt: view.expiresAt.toISOString(),
    stepUp: view.stepUp ? { method: view.stepUp.method, at: view.stepUp.at.toISOString() } : null,
  };
}

/**
 * The session cookie has no `Max-Age`: the session's idle expiry moves with every request, so
 * a fixed cookie lifetime would end it early. identkit's timeouts decide.
 */
export function sessionCookie(ctx: RouteContext, issued: IssuedSession): string {
  return setCookie(ctx.options.cookies.session, issued.token, null);
}

/**
 * A full session: set its cookie, end the pending sign-in, and answer without the token. A
 * session that the browser still holds ends here, so a sign-in does not leave it behind.
 */
export async function signedIn(
  ctx: RouteContext,
  issued: IssuedSession,
  cookies: string[],
): Promise<Reply> {
  const previous = readToken(ctx.request.headers, ctx.options.cookies.session);
  if (previous !== null) {
    // Best effort: the new session is issued already, so a failed revoke must not hide it.
    try {
      await ctx.identkit.sessions.revoke(previous);
    } catch (error) {
      reportError(ctx.options, new SessionRevokeFailed("sign_in", error), ctx.request);
    }
  }
  const body: SignInResponse = { status: "signed_in", session: sessionInfo(issued.session) };
  return ok(body, [
    sessionCookie(ctx, issued),
    clearCookie(ctx.options.cookies.pending),
    ...cookies,
  ]);
}

/** The outcomes of a first factor that identkit shares between e-mail codes, links and OIDC. */
export type FirstFactorOutcome =
  | ({ status: "signed_in" } & IssuedSession)
  | {
      status: "second_factor_required";
      pendingToken: string;
      expiresAt: Date;
      methods: SecondFactorMethod[];
    }
  | { status: "second_factor_unavailable"; reason: "enrolment_required" | "method_not_allowed" };

export async function firstFactor(
  ctx: RouteContext,
  result: FirstFactorOutcome,
  cookies: string[],
): Promise<Reply> {
  switch (result.status) {
    case "signed_in":
      return signedIn(ctx, result, cookies);
    case "second_factor_required": {
      const maxAge = secondsUntil(result.expiresAt, ctx.options.clock.now());
      const body: SignInResponse = {
        status: "second_factor_required",
        methods: [...result.methods],
        expiresAt: result.expiresAt.toISOString(),
      };
      return ok(body, [
        setCookie(ctx.options.cookies.pending, result.pendingToken, maxAge),
        ...cookies,
      ]);
    }
    case "second_factor_unavailable": {
      const body: SignInResponse = { status: "second_factor_unavailable", reason: result.reason };
      return ok(body, cookies);
    }
    default:
      return exhaustive(result);
  }
}

/** A wrong, expired or locked code. `flowCookie` ends with the flow when it cannot recover. */
export function codeFailure(
  ctx: RouteContext,
  reason: "invalid" | "expired" | "locked",
  flowCookie: string | null,
): Reply {
  const clear = flowCookie === null ? [] : [clearCookie(flowCookie)];
  switch (reason) {
    case "invalid":
      return failure("invalid_code");
    case "expired":
      return failure("expired", clear);
    case "locked":
      // Only a lock that ends a flow clears its cookie and says so; a TOTP lock has no flow.
      return flowCookie === null
        ? identkitLimited(ctx.options.limitedRetryAfterSeconds)
        : flowLocked(ctx.options.limitedRetryAfterSeconds, clear);
    default:
      return exhaustive(reason);
  }
}
