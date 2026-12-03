import type { SessionResponse, SignedOutResponse } from "../contract.js";
import { clearCookie, readToken } from "../cookies.js";
import { failure, ok, readBody, sameOriginRead } from "../http.js";
import { emptyBody } from "../schemas.js";
import { sessionInfo } from "./results.js";
import { get, post, type RouteTable } from "./route.js";

export const sessionRoutes: RouteTable<"session" | "signOut"> = {
  /**
   * Reads the session. identkit extends the idle time as on every use, so a request from
   * another site is refused before the token is read. A token that is no longer valid clears
   * the session cookie.
   */
  session: get(async (ctx) => {
    if (!sameOriginRead(ctx.request, ctx.options.allowedOrigins)) return failure("invalid_origin");
    const cookieName = ctx.options.cookies.session;
    const token = readToken(ctx.request.headers, cookieName);
    const view = token === null ? null : await ctx.identkit.sessions.validate(token);
    if (view === null) {
      const reply: SessionResponse = { status: "signed_out" };
      return ok(reply, token === null ? [] : [clearCookie(cookieName)]);
    }
    const reply: SessionResponse = { status: "signed_in", session: sessionInfo(view) };
    return ok(reply);
  }),

  /** Revokes the session and clears every cookie of the handler. */
  signOut: post(async (ctx) => {
    const body = await readBody(ctx.request, emptyBody, ctx.options.maxBodyBytes);
    if (!body.ok) return body.reply;
    const { cookies } = ctx.options;
    // The pending token of a half-finished sign-in ends on the server too, not only in the browser.
    for (const name of [cookies.session, cookies.pending]) {
      const token = readToken(ctx.request.headers, name);
      if (token !== null) await ctx.identkit.sessions.revoke(token);
    }
    const reply: SignedOutResponse = { status: "signed_out" };
    return ok(reply, Object.values(cookies).map(clearCookie));
  }),
};
