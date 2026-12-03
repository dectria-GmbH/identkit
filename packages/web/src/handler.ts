import { AUTH_ROUTES, type AuthRouteName } from "./contract.js";
import { failure, originAllowed, rateLimited, toResponse, type Reply } from "./http.js";
import { resolveOptions, type AuthHandlerOptions, type ResolvedOptions } from "./options.js";
import type { AuthIdentkit } from "./port.js";
import { emailRoutes } from "./routes/email.js";
import { oidcRoutes } from "./routes/oidc.js";
import { passkeyRoutes } from "./routes/passkeys.js";
import type { Route, RouteTable } from "./routes/route.js";
import { sessionRoutes } from "./routes/session.js";
import { stepUpRoutes } from "./routes/step-up.js";

const ROUTES: RouteTable<AuthRouteName> = {
  ...emailRoutes,
  ...passkeyRoutes,
  ...stepUpRoutes,
  ...oidcRoutes,
  ...sessionRoutes,
};

/** The route for each path below the base path. */
const BY_PATH = new Map<string, { name: AuthRouteName; route: Route }>();
for (const [name, path] of Object.entries(AUTH_ROUTES)) {
  if (isRouteName(name)) BY_PATH.set(path, { name, route: ROUTES[name] });
}

function isRouteName(name: string): name is AuthRouteName {
  return Object.hasOwn(ROUTES, name);
}

/** identkit errors by their stable `code`, so a second copy of identkit maps the same way. */
function errorReply(error: unknown): Reply | null {
  if (!(error instanceof Error)) return null;
  if (error.name === "InvalidEmailError") return failure("invalid_request");
  const code: unknown = Reflect.get(error, "code");
  switch (code) {
    case "invalid_argument":
      return failure("invalid_request");
    case "method_not_allowed":
      return failure("not_allowed");
    case "not_configured":
      return failure("not_found");
    default:
      return null;
  }
}

async function dispatch(
  request: Request,
  identkit: AuthIdentkit,
  options: ResolvedOptions,
): Promise<Reply> {
  const path = new URL(request.url).pathname;
  const prefix = `${options.basePath}/`;
  const entry = path.startsWith(prefix)
    ? BY_PATH.get(path.slice(options.basePath.length))
    : undefined;

  // Every request that is not a GET is checked before anything else, also on unknown paths.
  if (request.method !== "GET" && !originAllowed(request, options.allowedOrigins)) {
    return failure("invalid_origin");
  }
  if (entry === undefined) return failure("not_found");
  if (request.method !== entry.route.method) return failure("method_not_allowed");

  if (request.method !== "GET" && options.rateLimit) {
    const refusal = await options.rateLimit({ request, route: entry.name });
    if (refusal) return rateLimited(refusal.retryAfterSeconds);
  }
  return entry.route.handle({ request, identkit, options });
}

/**
 * A Fetch handler for identkit's sign-in flows: `(request) => Promise<Response>`. Mount it at
 * `basePath` in a Next.js route handler, a Cloudflare Worker or Hono. It sets the cookies, checks
 * the `Origin` of every request that is not a GET, validates every body and answers with the
 * JSON contract of `@identkit/web/contract`. Throws `TypeError` for invalid options.
 */
export function createAuthHandler(
  identkit: AuthIdentkit,
  options: AuthHandlerOptions,
): (request: Request) => Promise<Response> {
  const resolved = resolveOptions(options);
  return async (request) => {
    try {
      return toResponse(await dispatch(request, identkit, resolved));
    } catch (error) {
      const known = errorReply(error);
      if (known) return toResponse(known);
      resolved.onError(error, request);
      return toResponse(failure("internal_error"));
    }
  };
}
