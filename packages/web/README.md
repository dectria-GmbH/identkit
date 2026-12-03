# @identkit/web

A Fetch handler for the sign-in flows of [identkit](../../README.md): `(request) => Promise<Response>`.
It sets the cookies, checks the `Origin` of every request that is not a GET, validates every body
and answers with a typed JSON contract. Mount it in a Next.js route handler, a Cloudflare Worker,
Hono or any runtime with `Request` and `Response`.

Status: 0.1.0, early development. Not published yet.

The handler calls only the user-facing part of identkit. It has no route for an administrative
call (accounts, passkey lists, revocations, API tokens, invitations). Build those routes yourself,
behind your own access control.

## Install

```sh
pnpm add @identkit/web identkit
```

`identkit` is a peer dependency (`^0.7.0`). `zod` 4 is a dependency.

## Mount the handler

Create identkit once per process (or per Worker isolate), then the handler.

```ts
// lib/auth.ts
import { createIdentkit } from "identkit";
import { createAuthHandler } from "@identkit/web";

export const identkit = createIdentkit({/* config, store, hasher, mail, audit, policy, ... */});

export const authHandler = createAuthHandler(identkit, {
  allowedOrigins: ["https://app.example"],
  // The client IP from a header that your own proxy sets. Use the IPv6 /64, not the full address.
  clientKey: (request) => request.headers.get("x-client-ip") ?? "unknown",
  oidc: { signedInUrl: "/", secondFactorUrl: "/sign-in/second-factor", errorUrl: "/sign-in" },
});
```

Next.js 16 (App Router), file `app/api/auth/[...identkit]/route.ts`:

```ts
import { authHandler } from "@/lib/auth";

export const GET = authHandler;
export const POST = authHandler;
```

Cloudflare Worker:

```ts
export default {
  fetch: (request: Request) => authHandler(request),
};
```

Hono:

```ts
app.all("/api/auth/*", (c) => authHandler(c.req.raw));
```

The default `basePath` is `/api/auth`. If you mount the handler at another path, set `basePath` to
it.

## Options

| Option                     | Default                | Meaning                                                                                                  |
| -------------------------- | ---------------------- | -------------------------------------------------------------------------------------------------------- |
| `allowedOrigins`           | required               | Full origins that may send requests that are not a GET. `https`, or `http` for `localhost` only.         |
| `clientKey`                | required               | The client key for identkit's send limits and code lockout. 1 to 256 characters.                         |
| `basePath`                 | `/api/auth`            | The path prefix of the routes.                                                                           |
| `mailContext`              | none                   | `(request) => context`. identkit passes the value to your mail sender, for example tenant and language.  |
| `rateLimit`                | none                   | `({ request, route }) => { retryAfterSeconds } \| null`. Your own limit, called before every POST route. |
| `cookieNames`              | see "Cookies"          | Other cookie names. Each must start with `__Host-`.                                                      |
| `maxBodyBytes`             | 16384                  | The largest request body. At most 1048576.                                                               |
| `limitedRetryAfterSeconds` | 300                    | `retryAfter` for a limit that has no end time (a locked address, a mail cap). An assumption.             |
| `oidc`                     | none (OIDC routes off) | Paths on your own origin for the OpenID Connect callback: `signedInUrl`, `secondFactorUrl`, `errorUrl`.  |
| `clock`                    | system clock           | Pass identkit's clock in tests, so that cookie lifetimes match.                                          |
| `onError`                  | none                   | Receives every unexpected error. The response never contains it.                                         |

`createAuthHandler` throws `TypeError` for an invalid option.

identkit asks for your own rate limit on the routes that verify a code. Use `rateLimit` for it:

```ts
rateLimit: async ({ request, route }) =>
  route === "emailVerify" ? myLimiter.check(request) : null,
```

## Routes

All paths are below `basePath`. The client import `@identkit/web/contract` has the paths
(`AUTH_ROUTES`) and every request and response type. It has no runtime dependency.

| Route                  | Method | Path                             | Body                             |
| ---------------------- | ------ | -------------------------------- | -------------------------------- |
| E-mail code: request   | POST   | `/email/request`                 | `{ email }`                      |
| E-mail code: verify    | POST   | `/email/verify`                  | `{ code }`                       |
| Sign-in link: request  | POST   | `/link/request`                  | `{ email }`                      |
| Sign-in link: inspect  | POST   | `/link/inspect`                  | `{ token }`                      |
| Sign-in link: redeem   | POST   | `/link/redeem`                   | `{ token }`                      |
| Passkey sign-in        | POST   | `/passkey/sign-in/options`       | `{}`                             |
|                        | POST   | `/passkey/sign-in/verify`        | `{ response }`                   |
| Second factor: passkey | POST   | `/second-factor/passkey/options` | `{}`                             |
|                        | POST   | `/second-factor/passkey/verify`  | `{ response }`                   |
| Second factor: TOTP    | POST   | `/second-factor/totp`            | `{ code }`                       |
| Passkey enrolment      | POST   | `/passkey/register/options`      | `{ enrollmentToken? }`           |
|                        | POST   | `/passkey/register/verify`       | `{ response, enrollmentToken? }` |
| Step-up: e-mail code   | POST   | `/step-up/email/request`         | `{}`                             |
|                        | POST   | `/step-up/email/verify`          | `{ code }`                       |
| Step-up: passkey       | POST   | `/step-up/passkey/options`       | `{}`                             |
|                        | POST   | `/step-up/passkey/verify`        | `{ response }`                   |
| Step-up: TOTP          | POST   | `/step-up/totp`                  | `{ code }`                       |
| OIDC: begin            | POST   | `/oidc/begin`                    | `{ provider, loginHint? }`       |
| OIDC: callback         | GET    | `/oidc/callback`                 | query from the provider          |
| Session                | GET    | `/session`                       | none                             |
| Sign out               | POST   | `/sign-out`                      | `{}`                             |

Notes:

- The passkey sign-in options serve a button and conditional mediation (passkey autofill) alike.
  Pass them to `navigator.credentials.get` with `mediation: "conditional"` for autofill.
- Passkey enrolment uses the session cookie as the grant. With `enrollmentToken` in the body, the
  token is the grant and no session is necessary.
- A link mail points to a page of your app, not to this handler. The page calls
  `/link/inspect` to show "Sign in as ...?" and calls `/link/redeem` when the person clicks the
  button. No GET redeems a link.
- `/oidc/begin` answers `{ authorizationUrl }`. The client navigates there itself. The provider
  then redirects the browser to `/oidc/callback`, and the handler redirects (303) to
  `signedInUrl`, `secondFactorUrl` or `errorUrl?error=<code>`. Set the redirect URI of the
  provider to `<origin><basePath>/oidc/callback`.
- A step-up rotates the session token. The new token replaces the session cookie in the same
  response.

## Responses

A successful route answers 200 with a JSON body. A result that needs the next step is also a 200,
for example `{ status: "second_factor_required", methods, expiresAt }`.

An error answers with a status code and `{ error }`:

| `error`                  | Status | When                                                                         |
| ------------------------ | ------ | ---------------------------------------------------------------------------- |
| `invalid_request`        | 400    | The body fails the schema, or identkit refuses an argument.                  |
| `invalid_code`           | 400    | A wrong code. The flow stays open.                                           |
| `expired`                | 400    | The flow, the pending sign-in or the code is gone. Start again.              |
| `invalid_link`           | 400    | The link is used, revoked or unknown.                                        |
| `invalid_credential`     | 400    | The passkey response fails.                                                  |
| `invalid_token`          | 400    | The enrollment token is not valid.                                           |
| `no_session`             | 401    | No valid session cookie.                                                     |
| `invalid_origin`         | 403    | The `Origin` header is missing or not in `allowedOrigins`.                   |
| `step_up_required`       | 403    | The operation needs a fresh step-up first.                                   |
| `not_allowed`            | 403    | The policy does not allow the method.                                        |
| `not_found`              | 404    | No such route, or the feature is not configured.                             |
| `method_not_allowed`     | 405    | The route exists with another method.                                        |
| `no_passkey`             | 409    | A passkey step-up for an account without a passkey.                          |
| `payload_too_large`      | 413    | The body is larger than `maxBodyBytes`.                                      |
| `unsupported_media_type` | 415    | A body that is not `application/json`.                                       |
| `rate_limited`           | 429    | Any limit. The body is `{ error, retryAfter }`, with a `Retry-After` header. |
| `internal_error`         | 500    | An unexpected error. It goes to `onError`, not into the response.            |

Every limit (cooldown, send limit, lockout, mail cap, your `rateLimit`) gives the same 429 shape,
so the answer does not tell which limit fired. A code or link request gives the same answer for
every address, so it does not tell whether an account exists.

## Cookies

| Cookie                         | Holds                                     | Lifetime                          |
| ------------------------------ | ----------------------------------------- | --------------------------------- |
| `__Host-identkit-session`      | the session token                         | browser session, see below        |
| `__Host-identkit-flow`         | the flow id of a sign-in code             | until the code expires            |
| `__Host-identkit-step-up-flow` | the flow id of a step-up code             | until the code expires            |
| `__Host-identkit-pending`      | the pending token of a second-factor step | until the pending sign-in expires |
| `__Host-identkit-oidc`         | the sealed OpenID Connect transaction     | until the transaction expires     |

Every cookie is `HttpOnly; Secure; SameSite=Lax; Path=/` and has no `Domain`. The session cookie
has no `Max-Age`: identkit's idle and absolute timeouts decide when the session ends. No token is
ever in a response body or in a URL.

To read the session in your own routes, use identkit's `readSessionToken` with the cookie name,
then `identkit.sessions.validate`:

```ts
import { readSessionToken } from "identkit";
import { DEFAULT_COOKIE_NAMES } from "@identkit/web";

const token = readSessionToken(request.headers, { cookieName: DEFAULT_COOKIE_NAMES.session });
const session = token ? await identkit.sessions.validate(token) : null;
```

`__Host-` cookies need HTTPS. For local development, use `https://localhost` (Next.js:
`next dev --experimental-https`).

## Request checks

In this order, for every request:

1. If the method is not GET, the `Origin` header must be in `allowedOrigins`. Else 403.
2. The path must be a route. Else 404.
3. The method must match the route. Else 405. Only `/session` and `/oidc/callback` answer GET.
4. Your `rateLimit` runs for every POST route.
5. The body must be at most `maxBodyBytes`, `application/json` and valid for the route's schema.

`/oidc/callback` is the only GET with an effect. The `state` parameter must match the sealed
transaction in the `__Host-identkit-oidc` cookie, which only the browser that began the flow
holds. The handler clears that cookie after every callback.

## Not built

- TOTP enrolment, recovery codes, passkey lists and every administrative call. Use identkit
  directly in your own routes for them.
- React hooks and ready screens. They come as separate packages.

## Development

From the repository root:

```sh
pnpm install
pnpm check:packages   # build, typecheck, lint and test every package
```

The tests run against identkit's in-memory store, a software authenticator and a fake OpenID
Connect provider (`identkit/testing`). They need no database and no network.
