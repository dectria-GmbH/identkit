import type { RegistrationGrant } from "../../index.js";
import type {
  PasskeyCreationOptionsResponse,
  PasskeyRegisteredResponse,
  PasskeyRequestOptionsResponse,
} from "../contract.js";
import { clearCookie, readToken } from "../cookies.js";
import { exhaustive } from "../exhaustive.js";
import { failure, ok, readBody, type Reply } from "../http.js";
import {
  assertionBody,
  codeBody,
  emptyBody,
  registrationBody,
  registrationOptionsBody,
} from "../schemas.js";
import { codeFailure, signedIn } from "./results.js";
import { post, type RouteContext, type RouteTable } from "./route.js";

type RegistrationDenied = "no_session" | "step_up_required" | "invalid_enrollment";

function registrationDenied(reason: RegistrationDenied): Reply {
  switch (reason) {
    case "no_session":
      return failure("no_session");
    case "step_up_required":
      return failure("step_up_required");
    case "invalid_enrollment":
      return failure("invalid_token");
    default:
      return exhaustive(reason);
  }
}

/** An enrollment token from the body, else the session cookie. */
function registrationGrant(
  ctx: RouteContext,
  enrollmentToken: string | undefined,
): RegistrationGrant | null {
  if (enrollmentToken !== undefined) return { enrollmentToken };
  const sessionToken = readToken(ctx.request.headers, ctx.options.cookies.session);
  return sessionToken === null ? null : { sessionToken };
}

const pendingToken = (ctx: RouteContext) =>
  readToken(ctx.request.headers, ctx.options.cookies.pending);

export const passkeyRoutes: RouteTable<
  | "passkeySignInOptions"
  | "passkeySignInVerify"
  | "secondFactorPasskeyOptions"
  | "secondFactorPasskeyVerify"
  | "secondFactorTotp"
  | "passkeyRegisterOptions"
  | "passkeyRegisterVerify"
> = {
  /** The same options serve a button and conditional mediation (passkey autofill). */
  passkeySignInOptions: post(async (ctx) => {
    const body = await readBody(ctx.request, emptyBody, ctx.options.maxBodyBytes);
    if (!body.ok) return body.reply;
    const { options } = await ctx.identkit.passkeys.startSignIn();
    const reply: PasskeyRequestOptionsResponse = { options };
    return ok(reply);
  }),

  passkeySignInVerify: post(async (ctx) => {
    const body = await readBody(ctx.request, assertionBody, ctx.options.maxBodyBytes);
    if (!body.ok) return body.reply;
    const result = await ctx.identkit.passkeys.finishSignIn(body.value.response);
    if (result.status === "failed") return failure("invalid_credential");
    return signedIn(ctx, result, [clearCookie(ctx.options.cookies.flow)]);
  }),

  secondFactorPasskeyOptions: post(async (ctx) => {
    const body = await readBody(ctx.request, emptyBody, ctx.options.maxBodyBytes);
    if (!body.ok) return body.reply;
    const pending = pendingToken(ctx);
    if (pending === null) return failure("expired");
    const result = await ctx.identkit.passkeys.startSecondFactor(pending);
    if (result.status === "denied") {
      return failure("expired", [clearCookie(ctx.options.cookies.pending)]);
    }
    const reply: PasskeyRequestOptionsResponse = { options: result.options };
    return ok(reply);
  }),

  secondFactorPasskeyVerify: post(async (ctx) => {
    const body = await readBody(ctx.request, assertionBody, ctx.options.maxBodyBytes);
    if (!body.ok) return body.reply;
    const pending = pendingToken(ctx);
    if (pending === null) return failure("expired");
    const result = await ctx.identkit.passkeys.finishSecondFactor(pending, body.value.response);
    if (result.status === "failed") return failure("invalid_credential");
    return signedIn(ctx, result, []);
  }),

  secondFactorTotp: post(async (ctx) => {
    const body = await readBody(ctx.request, codeBody, ctx.options.maxBodyBytes);
    if (!body.ok) return body.reply;
    const pending = pendingToken(ctx);
    if (pending === null) return failure("expired");
    const result = await ctx.identkit.totp.verifySecondFactor(pending, { code: body.value.code });
    if (result.status === "failed") return codeFailure(ctx, result.reason, null);
    return signedIn(ctx, result, []);
  }),

  passkeyRegisterOptions: post(async (ctx) => {
    const body = await readBody(ctx.request, registrationOptionsBody, ctx.options.maxBodyBytes);
    if (!body.ok) return body.reply;
    const grant = registrationGrant(ctx, body.value.enrollmentToken);
    if (grant === null) return failure("no_session");
    const result = await ctx.identkit.passkeys.startRegistration(grant);
    if (result.status === "denied") return registrationDenied(result.reason);
    const reply: PasskeyCreationOptionsResponse = { options: result.options };
    return ok(reply);
  }),

  passkeyRegisterVerify: post(async (ctx) => {
    const body = await readBody(ctx.request, registrationBody, ctx.options.maxBodyBytes);
    if (!body.ok) return body.reply;
    const grant = registrationGrant(ctx, body.value.enrollmentToken);
    if (grant === null) return failure("no_session");
    const result = await ctx.identkit.passkeys.finishRegistration(grant, body.value.response);
    switch (result.status) {
      case "registered": {
        const reply: PasskeyRegisteredResponse = {
          status: "registered",
          credentialId: result.credentialId,
        };
        return ok(reply);
      }
      case "denied":
        return registrationDenied(result.reason);
      case "failed":
        return failure("invalid_credential");
      default:
        return exhaustive(result);
    }
  }),
};
