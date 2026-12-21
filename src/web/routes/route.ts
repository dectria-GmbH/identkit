import type { AuthRouteName } from "../contract.js";
import type { Reply } from "../http.js";
import type { RateLimitRefusal, ResolvedOptions } from "../options.js";
import type { AuthIdentkit } from "../port.js";

export interface RouteContext {
  request: Request;
  identkit: AuthIdentkit;
  options: ResolvedOptions;
}

export interface Route {
  method: "GET" | "POST";
  handle(ctx: RouteContext): Promise<Reply>;
}

export type RouteTable<Name extends AuthRouteName> = { [K in Name]: Route };

export const post = (handle: Route["handle"]): Route => ({ method: "POST", handle });
export const get = (handle: Route["handle"]): Route => ({ method: "GET", handle });

/** The refusal of the host's `rateLimit` for this request, or null if it sets none. */
export async function hostRefusal(
  ctx: RouteContext,
  route: AuthRouteName,
): Promise<RateLimitRefusal | null> {
  if (!ctx.options.rateLimit) return null;
  return (await ctx.options.rateLimit({ request: ctx.request, route })) ?? null;
}

/** identkit's `clientKey` rule: 1 to 256 characters. A bad value is a host bug, not a 400. */
export async function clientKey(ctx: RouteContext): Promise<string> {
  const key: unknown = await ctx.options.clientKey(ctx.request);
  if (typeof key !== "string" || key.length < 1 || key.length > 256) {
    throw new Error("clientKey must return a string of 1 to 256 characters");
  }
  return key;
}

/** The `context` option of identkit's mail calls: present only if the host set `mailContext`. */
export async function mailContext(ctx: RouteContext): Promise<{ context?: unknown }> {
  const build = ctx.options.mailContext;
  return build ? { context: await build(ctx.request) } : {};
}
