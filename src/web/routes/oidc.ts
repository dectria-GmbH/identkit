import type { OidcBeginResponse, OidcCallbackError } from "../contract.js";
import { clearCookie, readValue, secondsUntil, setCookie, TRANSACTION_SHAPE } from "../cookies.js";
import { exhaustive } from "../exhaustive.js";
import { failure, ok, readBody, redirect, type Reply } from "../http.js";
import { reportError, type OidcRedirects } from "../options.js";
import { oidcBeginBody } from "../schemas.js";
import { firstFactor } from "./results.js";
import { get, hostRefusal, post, type RouteContext, type RouteTable } from "./route.js";

const MAX_COOKIE_PAIR = 4096;

/** `errorUrl` with `?error=<code>`. The code is one of a fixed set, never a query value. */
function errorLocation(redirects: OidcRedirects, error: OidcCallbackError): string {
  const url = new URL(redirects.errorUrl, "https://placeholder.invalid");
  url.searchParams.set("error", error);
  return `${url.pathname}${url.search}${url.hash}`;
}

async function callback(ctx: RouteContext, redirects: OidcRedirects): Promise<Reply> {
  const transactionCookie = ctx.options.cookies.oidc;
  // The transaction opens again within its lifetime, so it goes after every callback.
  const clear = clearCookie(transactionCookie);
  // Before the code exchange with the provider. A browser follows this route, so a refusal or
  // a failing limiter goes to the error page, not to a JSON answer.
  try {
    if (await hostRefusal(ctx, "oidcCallback")) {
      return redirect(errorLocation(redirects, "oidc_failed"), [clear]);
    }
  } catch (error) {
    reportError(ctx.options, error, ctx.request);
    return redirect(errorLocation(redirects, "oidc_failed"), [clear]);
  }
  const transaction = readValue(ctx.request.headers, transactionCookie, TRANSACTION_SHAPE);
  if (transaction === null) return redirect(errorLocation(redirects, "oidc_failed"), [clear]);

  let result;
  try {
    result = await ctx.identkit.oidc.finish({
      transaction,
      params: new URL(ctx.request.url).searchParams,
    });
  } catch (error) {
    reportError(ctx.options, error, ctx.request);
    return redirect(errorLocation(redirects, "oidc_failed"), [clear]);
  }

  switch (result.status) {
    case "refused":
      return redirect(errorLocation(redirects, "oidc_refused"), [clear]);
    case "failed":
      return redirect(errorLocation(redirects, "oidc_failed"), [clear]);
    case "second_factor_unavailable":
      return redirect(errorLocation(redirects, "second_factor_unavailable"), [clear]);
    case "signed_in":
    case "second_factor_required": {
      // Same cookies as the JSON routes; the redirect targets are fixed by the host.
      const { cookies } = await firstFactor(ctx, result, [clear]);
      const target =
        result.status === "signed_in" ? redirects.signedInUrl : redirects.secondFactorUrl;
      return redirect(target, cookies);
    }
    default:
      return exhaustive(result);
  }
}

export const oidcRoutes: RouteTable<"oidcBegin" | "oidcCallback"> = {
  /**
   * POST, so a cross-site page cannot start a flow in the person's browser. The client
   * navigates to `authorizationUrl` itself.
   */
  oidcBegin: post(async (ctx) => {
    if (ctx.options.oidc === null) return failure("not_found");
    const body = await readBody(ctx.request, oidcBeginBody, ctx.options.maxBodyBytes);
    if (!body.ok) return body.reply;
    const begun = await ctx.identkit.oidc.begin(body.value);
    // The browser drops a cookie whose name and value together pass 4096 bytes.
    const cookieName = ctx.options.cookies.oidc;
    const size = cookieName.length + 1 + begun.transaction.length;
    if (!TRANSACTION_SHAPE.test(begun.transaction) || size > MAX_COOKIE_PAIR) {
      throw new Error("the sealed OIDC transaction does not fit into a cookie");
    }
    const maxAge = secondsUntil(begun.expiresAt, ctx.options.clock.now());
    const reply: OidcBeginResponse = { authorizationUrl: begun.authorizationUrl };
    return ok(reply, [setCookie(ctx.options.cookies.oidc, begun.transaction, maxAge)]);
  }),

  /**
   * One of two GET routes with an effect (the other is `/session`): the provider redirects the
   * browser here. The `state` check against the transaction cookie binds the callback to the
   * browser that began the flow.
   */
  oidcCallback: get(async (ctx) => {
    if (ctx.options.oidc === null) return failure("not_found");
    return callback(ctx, ctx.options.oidc);
  }),
};
