import type { StepUpResult } from "../../index.js";
import type {
  MailSentResponse,
  PasskeyRequestOptionsResponse,
  StepUpGrantedResponse,
} from "../contract.js";
import {
  clearCookie,
  FLOW_ID_SHAPE,
  readToken,
  readValue,
  secondsUntil,
  setCookie,
} from "../cookies.js";
import { exhaustive } from "../exhaustive.js";
import { failure, identkitLimited, ok, readBody, type Reply } from "../http.js";
import { assertionBody, codeBody, emptyBody } from "../schemas.js";
import { codeFailure, sessionCookie, sessionInfo } from "./results.js";
import { mailContext, post, type RouteContext, type RouteTable } from "./route.js";

const sessionToken = (ctx: RouteContext) =>
  readToken(ctx.request.headers, ctx.options.cookies.session);

/**
 * A granted step-up rotates the session token: the new token replaces the cookie in the same
 * response. `onFailure` maps a failed check of the method.
 */
function stepUpReply(
  ctx: RouteContext,
  result: StepUpResult,
  onFailure: (reason: "invalid" | "expired" | "locked") => Reply,
  cookies: string[] = [],
): Reply {
  switch (result.status) {
    case "granted": {
      const body: StepUpGrantedResponse = {
        status: "granted",
        session: sessionInfo(result.session),
      };
      return ok(body, [sessionCookie(ctx, result), ...cookies]);
    }
    case "denied":
      return failure("no_session");
    case "failed":
      return onFailure(result.reason);
    default:
      return exhaustive(result);
  }
}

export const stepUpRoutes: RouteTable<
  | "stepUpEmailRequest"
  | "stepUpEmailVerify"
  | "stepUpPasskeyOptions"
  | "stepUpPasskeyVerify"
  | "stepUpTotp"
> = {
  stepUpEmailRequest: post(async (ctx) => {
    const body = await readBody(ctx.request, emptyBody, ctx.options.maxBodyBytes);
    if (!body.ok) return body.reply;
    const token = sessionToken(ctx);
    if (token === null) return failure("no_session");
    const result = await ctx.identkit.stepUp.requestEmailCode(token, await mailContext(ctx));
    switch (result.status) {
      case "sent": {
        const reply: MailSentResponse = {
          status: "code_sent",
          expiresAt: result.expiresAt.toISOString(),
          resendAfter: result.resendAfter.toISOString(),
        };
        const maxAge = secondsUntil(result.expiresAt, ctx.options.clock.now());
        return ok(reply, [setCookie(ctx.options.cookies.stepUpFlow, result.flowId, maxAge)]);
      }
      case "cooldown":
        return identkitLimited(result.retryAfterSeconds);
      case "locked":
        return identkitLimited(ctx.options.limitedRetryAfterSeconds);
      case "denied":
        return failure("no_session");
      default:
        return exhaustive(result);
    }
  }),

  stepUpEmailVerify: post(async (ctx) => {
    const body = await readBody(ctx.request, codeBody, ctx.options.maxBodyBytes);
    if (!body.ok) return body.reply;
    const token = sessionToken(ctx);
    if (token === null) return failure("no_session");
    const flowCookie = ctx.options.cookies.stepUpFlow;
    const flowId = readValue(ctx.request.headers, flowCookie, FLOW_ID_SHAPE);
    if (flowId === null) return failure("expired");
    const result = await ctx.identkit.stepUp.verifyEmailCode(token, {
      flowId,
      code: body.value.code,
    });
    return stepUpReply(ctx, result, (reason) => codeFailure(ctx, reason, flowCookie), [
      clearCookie(flowCookie),
    ]);
  }),

  stepUpPasskeyOptions: post(async (ctx) => {
    const body = await readBody(ctx.request, emptyBody, ctx.options.maxBodyBytes);
    if (!body.ok) return body.reply;
    const token = sessionToken(ctx);
    if (token === null) return failure("no_session");
    const result = await ctx.identkit.stepUp.startPasskey(token);
    if (result.status === "denied") return failure(result.reason);
    const reply: PasskeyRequestOptionsResponse = { options: result.options };
    return ok(reply);
  }),

  stepUpPasskeyVerify: post(async (ctx) => {
    const body = await readBody(ctx.request, assertionBody, ctx.options.maxBodyBytes);
    if (!body.ok) return body.reply;
    const token = sessionToken(ctx);
    if (token === null) return failure("no_session");
    const result = await ctx.identkit.stepUp.finishPasskey(token, body.value.response);
    return stepUpReply(ctx, result, () => failure("invalid_credential"));
  }),

  stepUpTotp: post(async (ctx) => {
    const body = await readBody(ctx.request, codeBody, ctx.options.maxBodyBytes);
    if (!body.ok) return body.reply;
    const token = sessionToken(ctx);
    if (token === null) return failure("no_session");
    const result = await ctx.identkit.stepUp.verifyTotp(token, { code: body.value.code });
    return stepUpReply(ctx, result, (reason) => codeFailure(ctx, reason, null));
  }),
};
