import { AUTH_ROUTES, type AuthRouteName } from "./contract.js";
import { failure, originAllowed, rateLimited, toResponse, type Reply } from "./http.js";
import {
  reportError,
  resolveOptions,
  type AuthHandlerOptions,
  type ResolvedOptions,
} from "./options.js";
import type { AuthIdentkit } from "./port.js";
import { emailRoutes } from "./routes/email.js";
import { oidcRoutes } from "./routes/oidc.js";
import { passkeyRoutes } from "./routes/passkeys.js";
import { hostRefusal, type Route, type RouteTable } from "./routes/route.js";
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

/**
 * identkit errors by their stable `code`, so a second copy of identkit maps the same way.
 * `report` is true for an error that points at the host's setup, not at the person's input.
 */
function errorReply(error: unknown): { reply: Reply; report: boolean } | null {
  if (!(error instanceof Error)) return null;
  if (error.name === "InvalidEmailError")
    return { reply: failure("invalid_request"), report: false };
  const code: unknown = Reflect.get(error, "code");
  switch (code) {
    case "invalid_argument":
      return { reply: failure("invalid_request"), report: false };
    case "method_not_allowed":
      return { reply: failure("not_allowed"), report: false };
    case "not_configured":
      return { reply: failure("not_found"), report: true };
    default:
      return null;
  }
}

/** The warning for a host that sets no `rateLimit`, once per handler. */
function noRateLimitWarning(): Error {
  const warning = new Error(
    "createAuthHandler: rateLimit is not set. identkit asks for a limit on every verify route. " +
      "Pass rateLimit, or `() => null` if an edge rule limits these routes.",
  );
  warning.name = "RateLimitNotSet";
  return warning;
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

  const ctx = { request, identkit, options };
  // A GET route that has an effect (the OIDC callback) asks the host's limit itself.
  if (request.method !== "GET") {
    const refusal = await hostRefusal(ctx, entry.name);
    if (refusal) return rateLimited(refusal.retryAfterSeconds);
  }
  return entry.route.handle(ctx);
}

/**
 * A Fetch handler for identkit's sign-in flows: `(request) => Promise<Response>`. Mount it at
 * `basePath` in a Next.js route handler, a Cloudflare Worker or Hono. It sets the cookies, checks
 * the `Origin` of every request that is not a GET, validates every body and answers with the
 * JSON contract of `identkit/web/contract`. Throws `TypeError` for invalid options.
 */
export function createAuthHandler(
  identkit: AuthIdentkit,
  options: AuthHandlerOptions,
): (request: Request) => Promise<Response> {
  const resolved = resolveOptions(options);
  let warned = resolved.rateLimit !== null;
  return async (request) => {
    if (!warned) {
      warned = true;
      reportError(resolved, noRateLimitWarning(), request);
    }
    try {
      return toResponse(await dispatch(request, identkit, resolved));
    } catch (error) {
      const known = errorReply(error);
      if (known) {
        if (known.report) reportError(resolved, error, request);
        return toResponse(known.reply);
      }
      reportError(resolved, error, request);
      return toResponse(failure("internal_error"));
    }
  };
}
