import type { SessionResponse, SignedOutResponse } from "../contract.js";
import { clearCookie, readToken } from "../cookies.js";
import { ok, readBody } from "../http.js";
import { emptyBody } from "../schemas.js";
import { sessionInfo } from "./results.js";
import { get, post, type RouteTable } from "./route.js";

export const sessionRoutes: RouteTable<"session" | "signOut"> = {
  /** Reads the session. It sets no cookie; identkit extends the idle time as on every use. */
  session: get(async (ctx) => {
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
    const token = readToken(ctx.request.headers, cookies.session);
    if (token !== null) await ctx.identkit.sessions.revoke(token);
    const reply: SignedOutResponse = { status: "signed_out" };
    return ok(reply, Object.values(cookies).map(clearCookie));
  }),
};
