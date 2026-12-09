# identkit/web

A Fetch handler for the sign-in flows of
[identkit](https://github.com/dectria-GmbH/identkit#readme): `(request) => Promise<Response>`.
It sets the cookies, checks the `Origin` of every request that is not a GET, validates every
body and answers with a typed JSON contract. Mount it in a Next.js route handler, a Cloudflare
Worker, Hono or any runtime with `Request` and `Response`.

The handler calls only the user-facing part of identkit. It has no route for an administrative
call (accounts, passkey lists, revocations, API tokens, invitations). Build those routes yourself,
behind your own access control.

## Install

```sh
pnpm add identkit
```

The handler is the `identkit/web` entry of the `identkit` package: one package, one version.
`zod` 4 is a dependency.

## Mount the handler

Create identkit and the handler once per process in Node. In a Cloudflare Worker, create both
per request (see "Cloudflare Worker" below).

```ts
// lib/auth.ts
import { createIdentkit } from "identkit";
import { clientKeyFromIp, createAuthHandler } from "identkit/web";

export const identkit = createIdentkit({/* config, store, hasher, mail, audit, policy, ... */});

export const authHandler = createAuthHandler(identkit, {
  allowedOrigins: ["https://app.example"],
  clientKey: (request) => {
    // The header that your own trusted proxy overwrites, for example `x-real-ip` behind nginx.
    const ip = request.headers.get("x-real-ip");
    if (ip === null) throw new Error("no client address");
    return clientKeyFromIp(ip);
  },
  rateLimit: ({ request, route }) => myLimiter.check(request, route),
  oidc: { signedInUrl: "/", secondFactorUrl: "/sign-in/second-factor", errorUrl: "/sign-in" },
});
```

`clientKey` is the key of identkit's send limits and code lockout. Take the address from a value
that only your own infrastructure sets. A header that the client can send (`X-Forwarded-For`, a
custom `x-client-ip`) lets an attacker pick a new key for every request and so skip every limit.
Behind a proxy of yours, read the value that the proxy overwrites. On Cloudflare, that is
`CF-Connecting-IP`. Throw if the value is missing: a shared fallback such as `"unknown"` puts
every client into one bucket. `clientKeyFromIp` keeps an IPv4 address and shortens an IPv6
address to its /64 prefix, so one client cannot spread over 2^64 keys. It throws `TypeError` for
text that is not an address.

With Cloudflare Pseudo IPv4 set to "Overwrite headers", `CF-Connecting-IP` can hold a pseudo IPv4
address for an IPv6 client. Read `CF-Connecting-IPv6` first then
([source](https://developers.cloudflare.com/network/pseudo-ipv4/)).

The default `basePath` is `/api/auth`. If you mount the handler at another path, set `basePath`
to it.

Next.js 16 (App Router), file `app/api/auth/[...identkit]/route.ts`:

```ts
import { authHandler } from "@/lib/auth";

export const GET = authHandler;
export const POST = authHandler;
```

Hono:

```ts
app.all("/api/auth/*", (c) => authHandler(c.req.raw));
```

### Cloudflare Worker

With `signInMailRecipients: "known"`, identkit needs a `mail.defer` that hands each send to
`ctx.waitUntil`. Else the response time shows whether a mail went out, and with it whether the
account exists. identkit holds no state of its own, so create it and the handler per request,
collect the deferred tasks, and pass them to `waitUntil` in `finally`, also when the handler
throws:

```ts
export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const tasks: (() => Promise<void>)[] = [];
    const identkit = createIdentkit({
      ...identkitOptions(env),
      mail: { ...mailSender(env), defer: (task) => void tasks.push(task) },
    });
    const handler = createAuthHandler(identkit, {
      allowedOrigins: [env.APP_ORIGIN],
      clientKey: (req) => {
        const ip = req.headers.get("cf-connecting-ip");
        if (ip === null) throw new Error("no client address");
        return clientKeyFromIp(ip);
      },
      rateLimit: ({ route }) => limit(env, route),
    });
    try {
      return await handler(request);
    } finally {
      // One macrotask later, so no synchronous sender work runs before the handler settles.
      ctx.waitUntil(scheduler.wait(0).then(() => Promise.all(tasks.map((task) => task()))));
    }
  },
} satisfies ExportedHandler<Env>;
```

In Node, call `setImmediate(() => task())` in `defer` instead. A task that never runs, because
the process ends first, loses the mail without a trace. Use a durable queue if that matters.

## Options

- `allowedOrigins` (required): full origins that may send requests that are not a GET. `https`,
  or `http` for `localhost` only.
- `clientKey` (required): the client key for identkit's send limits and code lockout, 1 to 256
  characters. See "Mount the handler".
- `rateLimit` (default none): `({ request, route }) => { retryAfterSeconds } | null`. Your own
  limit, called before every POST route and before the code exchange of `GET /oidc/callback`
  (route `oidcCallback`). A refusal answers 429, on the callback a redirect (303) to
  `errorUrl?error=oidc_failed`. Without it, `onError` gets one warning per handler. Pass
  `() => null` if an edge rule limits the routes.
- `basePath` (default `/api/auth`): the path prefix of the routes.
- `mailContext` (default none): `(request) => context`. identkit passes the value to your mail
  sender, for example tenant and language.
- `cookieNames` (default see "Cookies"): other cookie names. Each must start with `__Host-`.
- `maxBodyBytes` (default 16384): the largest request body. At most 1048576.
- `limitedRetryAfterSeconds` (default 300): `retryAfter` for a limit that has no end time (a
  locked address, a mail cap). Rounded up to a fixed step (see "Responses"). An assumption.
- `oidc` (default none, OIDC routes off): paths on your own origin for the OpenID Connect
  callback: `signedInUrl`, `secondFactorUrl`, `errorUrl`. A path must be plain: no control
  character, no backslash, no dot segment.
- `clock` (default system clock): pass identkit's clock in tests, so that cookie lifetimes match.
- `onError` (default none): `(error, { method, path }) => void | Promise<void>`. Receives
  every unexpected error, an identkit that is not configured, and the warning about a missing
  `rateLimit`. The response never contains the error. The second argument holds no header, so a
  log line cannot leak a cookie. An error that `onError` throws, or rejects with, is dropped, and
  the handler still answers.

`createAuthHandler` throws `TypeError` for an invalid option.

identkit asks for your own rate limit, per client and in total, on every route that takes a
guess or starts a ceremony. Limit all of them:

```ts
const LIMITED = new Set<AuthRouteName>([
  "emailVerify",
  "linkRedeem",
  "oidcCallback",
  "passkeySignInOptions",
  "passkeySignInVerify",
  "secondFactorPasskeyOptions",
  "secondFactorPasskeyVerify",
  "secondFactorTotp",
  "stepUpEmailVerify",
  "stepUpPasskeyVerify",
  "stepUpTotp",
]);

rateLimit: async ({ request, route }) => (LIMITED.has(route) ? myLimiter.check(request) : null),
```

The send routes (`emailRequest`, `linkRequest`, `stepUpEmailRequest`) have identkit's own send
limits through `clientKey`. `AuthRouteName` comes from `identkit/web/contract`.

## Routes

All paths are below `basePath`. The client import `identkit/web/contract` has the paths
(`AUTH_ROUTES`) and every request and response type. It has no runtime dependency.

Every route is a POST with a JSON body, except the two GET routes.

- E-mail code: `POST /email/request` `{ email }`, then `POST /email/verify` `{ code }`
- Sign-in link: `POST /link/request` `{ email }`, `POST /link/inspect` `{ token }` and
  `POST /link/redeem` `{ token }`
- Passkey sign-in: `POST /passkey/sign-in/options` `{}`, then `POST /passkey/sign-in/verify`
  `{ response }`
- Second factor: `POST /second-factor/passkey/options` `{}`,
  `POST /second-factor/passkey/verify` `{ response }` and `POST /second-factor/totp` `{ code }`
- Passkey enrollment: `POST /passkey/register/options` `{ enrollmentToken? }`, then
  `POST /passkey/register/verify` `{ response, enrollmentToken? }`
- Step-up by e-mail code: `POST /step-up/email/request` `{}`, then
  `POST /step-up/email/verify` `{ code }`
- Step-up by passkey: `POST /step-up/passkey/options` `{}`, then
  `POST /step-up/passkey/verify` `{ response }`
- Step-up by TOTP: `POST /step-up/totp` `{ code }`
- OpenID Connect: `POST /oidc/begin` `{ provider, loginHint? }` and
  `GET /oidc/callback` with the query from the provider
- Session: `GET /session`
- Sign out: `POST /sign-out` `{}`

A body refuses a key that the route does not list. The `response` of a passkey ceremony is the
`toJSON()` of the browser's credential. Fields of it that identkit does not read are dropped.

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

- `invalid_request` (400): the body fails the schema, or identkit refuses an argument.
- `invalid_code` (400): a wrong code. The flow stays open.
- `expired` (400): the flow, the pending sign-in or the code is gone. Start again.
- `invalid_link` (400): the link is used, revoked or unknown.
- `invalid_credential` (400): the passkey response fails.
- `invalid_token` (400): the enrollment token is not valid.
- `no_session` (401): no valid session cookie.
- `invalid_origin` (403): the `Origin` header is missing or not in `allowedOrigins`, or a
  `GET /session` comes from another site.
- `step_up_required` (403): the operation needs a fresh step-up first.
- `not_allowed` (403): the policy does not allow the method.
- `not_found` (404): no such route, or the feature is not configured.
- `method_not_allowed` (405): the route exists with another method.
- `no_passkey` (409): a passkey step-up for an account without a passkey.
- `payload_too_large` (413): the body is larger than `maxBodyBytes`.
- `unsupported_media_type` (415): a body that is not `application/json`.
- `rate_limited` (429): any limit. The body is `{ error, retryAfter }`, with a `Retry-After`
  header. A code check whose lock ends the flow (`POST /email/verify`, `POST /step-up/email/verify`)
  also clears the flow cookie and adds `flowEnded: true`: a new code starts a new flow, which the
  lock does not hold. No other limit sets `flowEnded`, also not your own `rateLimit`.
- `internal_error` (500): an unexpected error. It goes to `onError`, not into the response.

Every limit of identkit (cooldown, send limit, lockout, mail cap) gives the same 429 shape,
apart from `flowEnded` on a code lock. `flowEnded` tells only that the caller's own flow ended,
which the cleared cookie shows anyway; a flow exists for every address, so it tells nothing
about an account. The `retryAfter` of every identkit limit is rounded up to 300, 900, 3600 or
86400 seconds, so the exact value does not tell which limit fired. A resend cooldown is also
in the `resendAfter` of the last answer. Your own `rateLimit` gives its `retryAfterSeconds` as
it is.

A code or link request gives the same answer for every address, so it does not tell whether an
account exists. That holds only if the policy sets `signInMailRecipients: "known"` and your mail
sender has a `mail.defer` that hands each send to `ctx.waitUntil` (Worker) or `setImmediate`
(Node). Without `defer`, the response time shows whether a mail went out.

## Cookies

- `__Host-identkit-session`: the session token. A browser session, see below.
- `__Host-identkit-flow`: the flow id of a sign-in code. Until the code expires.
- `__Host-identkit-step-up-flow`: the flow id of a step-up code. Until the code expires.
- `__Host-identkit-pending`: the pending token of a second-factor step. Until the pending sign-in
  expires.
- `__Host-identkit-oidc`: the sealed OpenID Connect transaction. Until the transaction expires.

Every cookie is `HttpOnly; Secure; SameSite=Lax; Path=/` and has no `Domain`. The session cookie
has no `Max-Age`: identkit's idle and absolute timeouts decide when the session ends. No token is
ever in a response body or in a URL.

To read the session in your own routes, use identkit's `readSessionToken` with the cookie name,
then `identkit.sessions.validate`:

```ts
import { readSessionToken } from "identkit";
import { DEFAULT_COOKIE_NAMES } from "identkit/web";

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
4. Your `rateLimit` runs for every POST route. For `GET /oidc/callback` it runs in the route,
   before the code exchange; a refusal redirects to `errorUrl?error=oidc_failed`, and so does a
   `rateLimit` that throws (`onError` gets the error).
5. The body must be at most `maxBodyBytes`, `application/json` and valid for the route's schema.

Two GET routes have an effect:

- `/oidc/callback`: the `state` parameter must match the sealed transaction in the
  `__Host-identkit-oidc` cookie, which only the browser that began the flow holds. The handler
  clears that cookie after every callback.
- `/session`: identkit extends the idle time of a valid session, so the handler refuses a request
  from another site before it reads the token. If the browser sends `Sec-Fetch-Site`, the value
  must be `same-origin`. Else a present `Origin` must be in `allowedOrigins`. A client that sends
  neither header, for example a browser from before 2023 or a server, passes. In such a
  browser, a cross-site top-level navigation can extend the idle time, because the `SameSite=Lax`
  cookie travels with it, but the other site cannot read the answer. A token that is no longer
  valid gives `signed_out` and no `Set-Cookie`, so the route cannot race a parallel sign-in. Only
  sign-out clears the session cookie.

A sign-in revokes the session that the browser still holds, and a sign-out revokes the session and
a pending second-factor token on the server. Both are best effort: an error of identkit goes to
`onError` as a `SessionRevokeFailed` (exported by the package; the identkit error is its `cause`,
and its `reason` is `sign_in`, `sign_out` or `sign_out_pending`), the sign-in still answers
`signed_in` with the new cookie, and the sign-out still clears every cookie. If a sign-out revoke
fails, the session may stay valid on the server until its idle or absolute timeout. If the revoke
of the previous session fails at sign-in, that old session may stay valid outside the browser
until it times out. Alert on `SessionRevokeFailed` to catch both.

An async `onError` should return a native promise. The handler drops a rejection of any
thenable, but a native promise is the case that it is built for.

## Not built

- TOTP enrolment, recovery codes, passkey lists and every administrative call. Use identkit
  directly in your own routes for them.
- Ready screens. Headless React hooks and a typed browser client for these routes are in
  [`identkit/react`](react.md).

## Development

From the repository root:

```sh
pnpm install
pnpm check             # typecheck, lint, test and build; the tests are in test/web
pnpm check:workerd:web # the built handler in workerd, without nodejs_compat
```

The tests run against identkit's in-memory store, a software authenticator and a fake OpenID
Connect provider (`identkit/testing`). They need no database and no network.
