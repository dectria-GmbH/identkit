import type { SessionResponse, SignedOutResponse } from "../contract.js";
import { clearCookie, readToken } from "../cookies.js";
import { SessionRevokeFailed } from "../errors.js";
import { reportError } from "../options.js";
import { failure, ok, readBody, sameOriginRead } from "../http.js";
import { emptyBody } from "../schemas.js";
import { sessionInfo } from "./results.js";
import { get, post, type RouteTable } from "./route.js";

export const sessionRoutes: RouteTable<"session" | "signOut"> = {
  /**
   * Reads the session. identkit extends the idle time as on every use, so a request from
   * another site is refused before the token is read. It sets no cookie, also for a token that
   * is no longer valid, so it cannot race a parallel sign-in. Only sign-out clears the
   * session cookie.
   */
  session: get(async (ctx) => {
    if (!sameOriginRead(ctx.request, ctx.options.allowedOrigins)) return failure("invalid_origin");
    const token = readToken(ctx.request.headers, ctx.options.cookies.session);
    const view = token === null ? null : await ctx.identkit.sessions.validate(token);
    const reply: SessionResponse =
      view === null
        ? { status: "signed_out" }
        : { status: "signed_in", session: sessionInfo(view) };
    return ok(reply);
  }),

  /** Revokes the session and clears every cookie of the handler. */
  signOut: post(async (ctx) => {
    const body = await readBody(ctx.request, emptyBody, ctx.options.maxBodyBytes);
    if (!body.ok) return body.reply;
    const { cookies } = ctx.options;
    // The pending token of a half-finished sign-in ends on the server too, not only in the browser.
    const revokes = [
      { name: cookies.session, reason: "sign_out" },
      { name: cookies.pending, reason: "sign_out_pending" },
    ] as const;
    for (const { name, reason } of revokes) {
      const token = readToken(ctx.request.headers, name);
      if (token === null) continue;
      try {
        await ctx.identkit.sessions.revoke(token);
      } catch (error) {
        reportError(ctx.options, new SessionRevokeFailed(reason, error), ctx.request);
      }
    }
    const reply: SignedOutResponse = { status: "signed_out" };
    return ok(reply, Object.values(cookies).map(clearCookie));
  }),
};
