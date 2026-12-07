import type { LinkInspectResponse, MailSentResponse } from "../contract.js";
import { clearCookie, FLOW_ID_SHAPE, readValue, secondsUntil, setCookie } from "../cookies.js";
import { exhaustive } from "../exhaustive.js";
import { failure, identkitLimited, ok, readBody, type Reply } from "../http.js";
import { codeBody, emailBody, linkTokenBody } from "../schemas.js";
import { codeFailure, firstFactor } from "./results.js";
import { clientKey, mailContext, post, type RouteContext, type RouteTable } from "./route.js";

interface MailSent {
  status: "sent";
  expiresAt: Date;
  resendAfter: Date;
}

type MailRefusal =
  | { status: "cooldown"; retryAfterSeconds: number }
  | { status: "rate_limited"; retryAfterSeconds: number }
  | { status: "locked" }
  | { status: "mail_limited" };

/**
 * One shape for every address: `sent` for known and unknown addresses alike, and one 429 shape
 * with a stepped `retryAfter` for every limit, so the answer tells neither whether an account
 * exists nor which limit fired.
 */
function mailRequestReply<Sent extends MailSent>(
  ctx: RouteContext,
  result: Sent | MailRefusal,
  status: MailSentResponse["status"],
  cookies: (sent: Sent) => string[],
): Reply {
  switch (result.status) {
    case "sent": {
      const body: MailSentResponse = {
        status,
        expiresAt: result.expiresAt.toISOString(),
        resendAfter: result.resendAfter.toISOString(),
      };
      return ok(body, cookies(result));
    }
    case "cooldown":
    case "rate_limited":
      return identkitLimited(result.retryAfterSeconds);
    case "locked":
    case "mail_limited":
      return identkitLimited(ctx.options.limitedRetryAfterSeconds);
    default:
      return exhaustive(result);
  }
}

export const emailRoutes: RouteTable<
  "emailRequest" | "emailVerify" | "linkRequest" | "linkInspect" | "linkRedeem"
> = {
  emailRequest: post(async (ctx) => {
    const body = await readBody(ctx.request, emailBody, ctx.options.maxBodyBytes);
    if (!body.ok) return body.reply;
    const result = await ctx.identkit.emailSignIn.requestCode({
      email: body.value.email,
      clientKey: await clientKey(ctx),
      ...(await mailContext(ctx)),
    });
    return mailRequestReply(ctx, result, "code_sent", (sent) => [
      setCookie(
        ctx.options.cookies.flow,
        sent.flowId,
        secondsUntil(sent.expiresAt, ctx.options.clock.now()),
      ),
    ]);
  }),

  emailVerify: post(async (ctx) => {
    const flowCookie = ctx.options.cookies.flow;
    const flowId = readValue(ctx.request.headers, flowCookie, FLOW_ID_SHAPE);
    const body = await readBody(ctx.request, codeBody, ctx.options.maxBodyBytes);
    if (!body.ok) return body.reply;
    if (flowId === null) return failure("expired");
    const result = await ctx.identkit.emailSignIn.verifyCode({ flowId, code: body.value.code });
    if (result.status === "failed") return codeFailure(ctx, result.reason, flowCookie);
    return firstFactor(ctx, result, [clearCookie(flowCookie)]);
  }),

  linkRequest: post(async (ctx) => {
    const body = await readBody(ctx.request, emailBody, ctx.options.maxBodyBytes);
    if (!body.ok) return body.reply;
    const result = await ctx.identkit.emailSignIn.requestLink({
      email: body.value.email,
      clientKey: await clientKey(ctx),
      ...(await mailContext(ctx)),
    });
    return mailRequestReply(ctx, result, "link_sent", () => []);
  }),

  /** Read only. POST, so the token travels in a body and never in a logged URL. */
  linkInspect: post(async (ctx) => {
    const body = await readBody(ctx.request, linkTokenBody, ctx.options.maxBodyBytes);
    if (!body.ok) return body.reply;
    const result = await ctx.identkit.emailSignIn.inspectLink(body.value.token);
    const reply: LinkInspectResponse =
      result.status === "valid"
        ? { status: "valid", email: result.email, expiresAt: result.expiresAt.toISOString() }
        : { status: "invalid" };
    return ok(reply);
  }),

  /** The only route that redeems a link: a POST that the person starts with a button. */
  linkRedeem: post(async (ctx) => {
    const body = await readBody(ctx.request, linkTokenBody, ctx.options.maxBodyBytes);
    if (!body.ok) return body.reply;
    const result = await ctx.identkit.emailSignIn.redeemLink({ token: body.value.token });
    if (result.status === "failed") {
      return failure(result.reason === "expired" ? "expired" : "invalid_link");
    }
    return firstFactor(ctx, result, []);
  }),
};
