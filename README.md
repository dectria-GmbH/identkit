# identkit

Identity toolkit for TypeScript: accounts, e-mail codes, passkeys, TOTP, sessions, step-up and
approval evidence.

Status: early development, release 0.10.0. It covers sign-in by e-mail code or e-mail link,
invitations, send limits for sign-in mails, passkeys, TOTP (authenticator apps), recovery codes,
sign-in through an external OpenID Connect provider (Microsoft, Google or any other), sessions,
device sessions for apps, delegated agents, personal API tokens, short-lived JWTs for other
services, an OAuth authorization server for MCP clients, step-up, approval evidence at two levels,
an identity verification port, storage and an optional login UI (`identkit/web`, `identkit/react`).
See "Not built" for what comes later.

identkit is a library, not a server. The core has no HTTP framework dependency: you call it from
your own routes and set cookies yourself.

For a ready Fetch handler with the cookies and the browser routes of the sign-in flows, see
[`identkit/web`](docs/web.md). For headless React hooks and a typed browser client for those
routes, see [`identkit/react`](docs/react.md). Both are entries of the same package.

## Install

```sh
pnpm add identkit
```

For the PostgreSQL store, also install Kysely and a PostgreSQL driver such as `pg`:

```sh
pnpm add kysely pg
```

The Cloudflare D1 store (`identkit/d1`) needs no further package.

`identkit/react` needs React 19. React is an optional peer dependency: install it only if you
import `identkit/react`.

```sh
pnpm add react
```

Import paths:

```ts
import { createIdentkit } from "identkit"; // core
import { createAuthHandler } from "identkit/web"; // Fetch handler (server)
import { AUTH_ROUTES } from "identkit/web/contract"; // route table and types, safe for a browser
import { createAuthClient, useSession } from "identkit/react"; // headless React hooks (client)
import { createPostgresStore } from "identkit/postgres"; // see "Storage"
```

## Requirements

- ESM only.
- Root entry `identkit` and `identkit/testing`: Node.js 22.12 or later, or a runtime with the Web
  Crypto API (`globalThis.crypto`) such as Cloudflare Workers, also without `nodejs_compat`.
  They import no Node built-in module. CI checks this statically with `pnpm check:runtime` and
  runs the built entries in workerd without `nodejs_compat` with `pnpm check:workerd`.
- `identkit/postgres`: Node.js 22.12 or later, PostgreSQL 17 (the version the test suite runs
  against) and [Kysely](https://kysely.dev) 0.29 (optional peer dependency).
- `identkit/d1`: Cloudflare Workers with a D1 binding, also without `nodejs_compat`. It imports
  no Node built-in module (checked by `pnpm check:runtime`) and no Cloudflare package.

### Sync and async pairs

Web Crypto has no synchronous hash, HMAC or signature. A few functions that were synchronous
before Web Crypto support keep their signature and results, but they work only on Node: they
load `node:crypto` when called and throw `NodeCryptoUnavailableError` (code
`node_crypto_unavailable`) elsewhere. Each has an async sibling with the same result that works
everywhere:

| Node only, sync              | Any runtime, async                |
| ---------------------------- | --------------------------------- |
| `hashPayload`                | `hashPayloadAsync`                |
| `approvalChallenge`          | `approvalChallengeAsync`          |
| `generateTotpCode` (testing) | `generateTotpCodeAsync` (testing) |
| fake adapter `callbackFor`   | fake adapter `callbackForAsync`   |

`createSoftwareAuthenticator` (testing) has no async form: its `register` and `assert` sign with
`node:crypto` and need Node. identkit's own code uses only the async forms. On Web Crypto
runtimes, create keys with `crypto.getRandomValues(new Uint8Array(32))` instead of
`randomBytes(32)` from the quick start.

## Quick start

```ts
import { randomBytes } from "node:crypto";
import { createAesGcmSealer, createHmacHasher, createIdentkit, createMemoryStore } from "identkit";

const identkit = createIdentkit({
  config, // see "Configuration": every time and limit value is required
  policy: {
    signInMethods: ["email_otp", "passkey"],
    secondFactor: "if_enrolled",
    secondFactorMethods: ["passkey", "totp"],
    stepUpMethods: ["passkey", "totp"],
    approvalEvidenceLevels: ["signature"],
    createAccountOnFirstSignIn: true,
  },
  isPrivilegedAccount: (account) => adminEmails.has(account.email), // or () => false
  store: createMemoryStore(), // or createPostgresStore(db) or createD1Store(env.DB)
  hasher: createHmacHasher(secretKeyBytes), // at least 32 random bytes, kept secret
  sealer: createAesGcmSealer({ keys: { k1: sealKeyBytes }, activeKeyId: "k1" }), // for TOTP
  mail: { sendCode: async ({ to, code, expiresInMinutes }) => sendYourMail(to, code) },
  audit: { emit: (event) => auditLog.write(event) },
});

// Route "request code": answer `rate_limited` with HTTP 429
const requested = await identkit.emailSignIn.requestCode({ email, clientKey: clientIp });
// Route "verify code"
const result = await identkit.emailSignIn.verifyCode({ flowId, code });
if (result.status === "signed_in") setSessionCookie(result.token);

// Every authenticated request
const session = await identkit.sessions.validate(tokenFromCookie);
```

## Public API

`createIdentkit(options)` returns these services:

- `emailSignIn`: `requestCode({ email, clientKey, context? })`, `verifyCode({ flowId, code })`,
  `requestLink({ email, clientKey, context? })`, `inspectLink(token)`, `redeemLink({ token })`,
  `purge({ limit? })`. See "How the rules work" and "Sign-in links".
- `invitations`: `create({ email, displayName?, ref?, limitKey?, context? })`, `inspect(token)`,
  `accept({ token })`, `acceptForSession({ sessionToken, token })`,
  `resend(invitationId, { limitKey?, context? })`, `revoke(invitationId)`, `get(invitationId)`,
  `list({ ref?, email?, includeEnded?, limit? })`, `purge({ limit? })`. See "Invitations".
- `sendLimits`: `purge({ limit? })`. See "Send limits".
- `passkeys`: `startRegistration(grant)`, `finishRegistration(grant, response)`,
  `startSignIn()`, `finishSignIn(response)`, `startSecondFactor(pendingToken)`,
  `finishSecondFactor(pendingToken, response)`, `list(accountId)`, `remove(sessionToken, id)`,
  `revoke(accountId, id)`, `issueEnrollmentToken(accountId)`, `revokeEnrollmentTokens(accountId)`,
  `purge({ limit? })`.
- `totp`: `startEnrolment(sessionToken)`, `confirmEnrolment(sessionToken, { factorId, code })`,
  `verifySecondFactor(pendingToken, { code })`, `get(accountId)`, `remove(sessionToken)`,
  `revoke(accountId)` (also deletes pending enrolments), `reseal(accountId)`,
  `purge({ limit? })`.
- `recoveryCodes`: `generate(sessionToken)`, `remaining(sessionToken)`, `redeem(grant, { code })`,
  `status(accountId)`, `revoke(accountId)`. Only with the option `recoveryCodes`; see "Recovery
  codes" under "How the rules work".
- `stepUp`: `requestEmailCode(sessionToken, { context? })`,
  `verifyEmailCode(sessionToken, { flowId, code })`, `startPasskey(sessionToken)`,
  `finishPasskey(sessionToken, response)`, `verifyTotp(sessionToken, { code })`.
- `sessions`: `validate(token)`, `requireStepUp(token, { methods?, maxAgeSeconds? })`,
  `rotate(token)`, `revoke(token)`, `revokeById(id)`, `revokeAll(accountId, { exceptSessionId })`.
  See "Step-up per request".
- `approvals`: `start({ sessionToken, payloadHash, levels? })`,
  `verify({ sessionToken, payloadHash, levels?, response })` or
  `verify({ sessionToken, payloadHash, levels?, approvalId, code })`.
- `accounts`: `create({ email })`, `get(id)`, `findByEmail(email)`, `disable(id)` (also revokes
  the account's sessions, device sessions included, API tokens and agents, and ends its OAuth
  grants), `unlock(id)`, `unlockAddress(email)`.
- `identityVerification`: `start({ accountId, returnUrl })`, `handleCallback(payload)`,
  `refresh(verificationId)`, `get(verificationId)`.
- `oidc`: `begin({ provider, loginHint? })`, `finish({ transaction, params })`,
  `importLink(input)`, `listLinks(accountId)`, `removeLink(accountId, linkId)`. See "External
  sign-in (OpenID Connect)".
- `apiTokens`: `create({ accountId, name, scopes, expiresInDays })`, `verify(token)`,
  `list(accountId)`, `revoke({ accountId, tokenId })`, `revokeAll(accountId)`, `import(input)`.
  See "Personal API tokens".
- `oauth`: `metadata`, `wwwAuthenticate(input)`, `register({ body, addressKey? })`,
  `authorize.begin`, `authorize.approve`, `authorize.deny`, `token({ form, authorization })`,
  `revoke({ form, authorization })`, `validateAccessToken(token, { resource? })`,
  `listGrants(accountId)`, `revokeGrant({ accountId, grantId })`, `revokeAll(accountId)`,
  `getClient(clientId)`, `deleteClient(clientId)`, `importClient(input)`, `importGrant(input)`,
  `purge()`. See "OAuth authorization server (MCP clients)".
- `jwt`: `issue({ audience, source, ttlSeconds?, claims? })`,
  `sign({ audience, subject, expiresNotAfter?, ttlSeconds?, claims? })`,
  `verify(token, { audience, checkSource? })`, `jwks()`. See "JWT issuance".
- `devices`: `create({ sessionToken, deviceId, name?, platform?, publicKey?, id? })`,
  `validate(token)`, `challenge(token)`, `refresh({ token, proof? })`, `signOut(token)`,
  `list(accountId, { limit? })`, `revoke({ accountId, sessionId, by })`,
  `revokeAll(accountId, { exceptSessionId? })`. See "Device sessions".
- `agents`: `create({ sessionToken, name, scopes, expiresInDays, ref?, id? })`,
  `validate(token)`, `rotateToken({ sessionToken, agentId })`,
  `list(accountId, { includeEnded?, limit? })`, `get(agentId)`,
  `revoke({ accountId, agentId, by })`, `revokeAll(accountId, { by? })`, `import(input)`,
  `purge({ limit? })`. See "Delegated agents".

Administrative calls take bare ids and trust their caller. Expose them only to privileged code, or
check ownership yourself before you pass client input: all of `accounts`, `passkeys.list`,
`passkeys.revoke`, `passkeys.issueEnrollmentToken`, `passkeys.revokeEnrollmentTokens`,
`passkeys.purge`, `totp.get`, `totp.revoke`, `totp.reseal`, `totp.purge`,
`recoveryCodes.status`, `recoveryCodes.revoke`, `sessions.revokeById`, `sessions.revokeAll`,
`identityVerification.start`, `identityVerification.refresh`, `identityVerification.get`,
`oidc.importLink`, `oidc.listLinks`, `oidc.removeLink`, every `apiTokens` call except `verify`, and
`oauth.listGrants`, `oauth.revokeGrant`, `oauth.revokeAll`, `oauth.getClient`, `oauth.deleteClient`,
`oauth.importClient`, `oauth.importGrant`, `oauth.purge`, `sendLimits.purge`, `jwt.sign`,
`devices.list`, `devices.revoke` and `devices.revokeAll`, every `agents` call except `create`,
`validate` and `rotateToken`, and every `invitations` call except `inspect`, `accept` and
`acceptForSession`.

Standalone functions: `checkApprovalEvidence({ evidence, verifier | hasher })`,
`hashPayload(payload)`, `hashPayloadAsync(payload)`,
`approvalChallenge(nonce, payloadHash, accountId)`,
`approvalChallengeAsync(nonce, payloadHash, accountId)`, `normalizeEmail(input)`,
`parseConfig(input)`, `createAesGcmSealer({ keys, activeKeyId })`, `applyThrottle(state, at, rule)`,
`lockDuration(rule, lockCount)` and the type `ThrottleState` (for custom stores),
`microsoftProvider(options)`, `googleProvider(options)`, `oidcProvider(options)`,
`createJwksCache()`, `parseBearerToken(header)`, `readSessionToken(headers, { cookieName })`
(see "Cookies"), `apiTokenOptionsSchema`, `oauthOptionsSchema`,
`createWebCryptoJwtSigner(options)`, `jwtOptionsSchema`, `deviceOptionsSchema`,
`agentOptionsSchema`, `sendLimitOptionsSchema`, `signInLinkOptionsSchema`,
`invitationOptionsSchema`, `recoveryCodeOptionsSchema`,
`deviceProofInput(sessionId, challenge)` and the constants `DEVICE_PROOF_CONTEXT`,
`MICROSOFT_CONSUMER_TENANT_ID`, `JWT_ALGORITHMS` and `RESERVED_JWT_CLAIMS`. Constant
`TOTP_INTEROPERABLE_PARAMETERS` (`{ algorithm: "SHA1", digits: 6 }`).

The exported option schemas (`identkitConfigSchema`, `signInPolicySchema` and the `*OptionsSchema`
values above) are [zod](https://zod.dev) 4 schemas. identkit validates with zod 4 internally, so
your own code may use another zod version. Code that composes an exported schema into its own
schema must use zod 4. See [ADR 0001](docs/adr/0001-zod-4.md).

`checkApprovalEvidence` returns an object with a `status`. Switch on the exact status and
accept only the one you mean: the object is always truthy, so never use it as a boolean, and
never accept on `status !== "invalid"`. It takes exactly one options object and throws
`InvalidArgumentError` (code `invalid_argument`) for any other shape, also from untyped
JavaScript. It replaces `verifyApprovalEvidence` from the first increment, which is gone
without an alias, so an old call site fails instead of accepting.

Signature proofs stored from the first increment have no `level` field; `checkApprovalEvidence`
reports them as `invalid`. Add `level: "signature"` to them before you check them again.

`approvals.verify` returns `{ status: "approved", evidence }`. `evidence.level` comes from the
pending approval that `start` stored, never from the verify input; check it before you show or
use the evidence.

Subpath `identkit/postgres`: `createPostgresStore(db)`, `migrateIdentkit(db)`, `MIGRATIONS_DIR`.

Subpath `identkit/d1`: `createD1Store(db, options?)`, `migrateIdentkitD1(db)`, `D1_MIGRATIONS`,
`D1_DEFAULT_THROTTLE_RETRIES`, `D1ThrottleContentionError` and the types `D1DatabaseLike`,
`D1StoreOptions`, `D1Migration`.

Subpath `identkit/testing`: `createFakeClock`, `createRecordingMailSender({ defer? })` (it
records code mails in `sent`, link mails in `links` and invitation mails in `invitations`; with
`defer: true` it collects deferred tasks; `runDeferred()` runs them and `assertSettled()` throws
if one has not run, so a test cannot pass with a mail that never went out),
`createRecordingAuditSink`, `createFakeIdentityVerificationAdapter`,
`createSoftwareAuthenticator`, `createTestSealer`, `generateTotpCode`, `generateTotpCodeAsync`,
`createFakeOidcProvider`, `createOAuthTestClient` (registers a client and drives the
authorization step, the exchange, refresh and revocation like an MCP client),
`createPkcePair` and `createSoftwareDeviceKey(alg?)` (a device key pair for proofs of possession).
These are for tests and demos only.

Passkey options and responses use the WebAuthn JSON forms, so a browser can pass them to
`PublicKeyCredential.parseCreationOptionsFromJSON()` and send back `credential.toJSON()`.

## Sign-in policy

The operator chooses the methods. identkit enforces the policy on every call; it does not store
the policy or decide who may change it. Pass a function to apply policy changes at once.

Every field is required, except `signInMailRecipients`, whose default is `any`,
`privilegedSecondFactor`, whose default is `required`, and `recoveryCodes`, whose default is `all`.

| Field                        | Values                                         | Effect                                                                                                                                                                                          |
| ---------------------------- | ---------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `signInMethods`              | `email_otp`, `passkey`, `oidc`                 | Methods that may start a session. TOTP never starts a session on its own. `oidc` is sign-in through an external provider (`identkit.oidc`).                                                     |
| `secondFactor`               | `none`, `if_enrolled`                          | After an e-mail code: full session, or a pending state that needs a second factor if the account has one (passkey or TOTP).                                                                     |
| `secondFactorMethods`        | `passkey`, `totp` (one or both)                | Methods that may complete the pending state.                                                                                                                                                    |
| `stepUpMethods`              | `email_otp`, `passkey`, `totp`                 | Methods that may satisfy a step-up. `requireStepUp` can narrow the list, never widen it.                                                                                                        |
| `approvalEvidenceLevels`     | `signature`, `code-confirmation` (one or both) | Approval evidence levels accepted, exactly as listed. `["signature"]` refuses code confirmations; a code-only list refuses signatures. A call can narrow it with `levels`, never widen it.      |
| `createAccountOnFirstSignIn` | `true`, `false`                                | If false, an e-mail sign-in for an address without an account fails like a wrong code, unless the address has an open invitation.                                                               |
| `signInMailRecipients`       | `any`, `known`                                 | `any` (default): a sign-in code or link goes to every valid address. `known`: only to an active account or to an invited address without one. The answer is the same.                           |
| `privilegedSecondFactor`     | `required`, `as_policy`                        | `required` (default): a privileged account always needs a second factor. `as_policy`: a privileged account follows `secondFactor` and `secondFactorMethods` like any other account.             |
| `recoveryCodes`              | `all`, `non_privileged`, `off`                 | Who may generate and redeem recovery codes (option `recoveryCodes`). `all` (default): every account. `non_privileged`: accounts that `isPrivilegedAccount` calls not privileged. `off`: nobody. |

Recipients of sign-in codes and links:

- With `known`, a mail goes to an active account, or to an address without an account that has
  an open invitation. A disabled account gets none, also with an open invitation. Every other
  request still answers `sent`, runs the same store calls and records one audit event
  (`otp.send_refused` with reason `not_eligible`). The flow it stores has the digest of a random
  256-bit value, so no code or link verifies it.
- With `known`, `createAccountOnFirstSignIn: true` creates no account for an address without an
  account and without an open invitation: such an address never gets a mail. identkit accepts
  the combination.
- Without `mail.defer`, an eligible request waits for your mail provider and an ineligible one
  does not, so the response time shows whether a mail went out. Use `known` with `mail.defer`
  (see "Operator duties"), or with a sender that only queues the mail and returns.
- The policy is the place for this, not an option: a policy function can switch it at once, for
  example during a mail-bombing attack. Step-up codes are not affected; they go to the account
  of a live session.

Second factor after an e-mail code:

- The option `isPrivilegedAccount(account)` is required and must return a boolean (anything
  else fails the sign-in). The consumer decides who is privileged.
  A privileged account always needs a second factor, whatever `secondFactor` says. If it has
  none, the e-mail code yields no session: `second_factor_unavailable` with reason
  `enrolment_required`. Onboard such accounts with a passkey enrollment token, or enrol the
  factor before you mark the account privileged. If the hook throws, the sign-in fails.
- `privilegedSecondFactor: "as_policy"` turns the rule above off: a privileged account then
  follows `secondFactor` and `secondFactorMethods` like any other account. With
  `secondFactor: "none"`, it signs in with the e-mail code alone. identkit does not call
  `isPrivilegedAccount` at sign-in while this value is set. The value applies to e-mail codes,
  sign-in links, invitation accepts and external providers. Use it when operators sign in by
  e-mail code, and protect sensitive actions with a fresh step-up instead (see below and "Step-up
  per request" under "How the rules work").
- With `if_enrolled` (or a privileged account under `required`), every enrolled factor counts,
  also one that `secondFactorMethods` does not allow. If the account has factors but none is
  allowed, the answer is `second_factor_unavailable` with reason `method_not_allowed`, not a
  session from the code alone. So a change of `secondFactorMethods` cannot lower the sign-in of
  an account below its factors. A change of `secondFactor` to `none` does: non-privileged
  accounts then sign in with the e-mail code alone, whatever factors they have.
- A TOTP factor counts at sign-in even if the policy names TOTP only through
  `approvalEvidenceLevels`. With `if_enrolled` and no `totp` in `secondFactorMethods`, such an
  account gets `method_not_allowed`; list `totp` in `secondFactorMethods` if you let accounts
  enrol TOTP.
- `second_factor_required` lists the `methods` that can complete the sign-in. Only the holder of
  a valid code sees them.

OWASP ASVS 5.0.0 requirement 6.3.6 (Level 3) says e-mail is not used as an authentication
mechanism, and NIST SP 800-63B-4 does not accept e-mail as an out-of-band authenticator. An
e-mail code is a proof of control of the address, not an authenticator. With
`privilegedSecondFactor: "as_policy"`, a privileged account can hold a session from the e-mail
code alone. For sensitive actions, require a fresh step-up, for example by passkey:
`sessions.requireStepUp(token, { methods: ["passkey"] })`.

## Configuration

Every time and limit value is required configuration. identkit has no hidden defaults; the
option `sendLimits` is the only option that is on when you do not pass it (see "Send limits"
below). The example values below are what the tests use (the e-mail code rules: `budgetConfig`
in `test/helpers.ts`). Values marked "assumption" are not
confirmed by a standard or an owner decision; choose your own from your risk analysis.

| Setting                                   | Example                             | Bounds enforced                                                               | Source                                                                                                                                                                    |
| ----------------------------------------- | ----------------------------------- | ----------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `emailOtp.codeTtlSeconds`                 | 600                                 | 60 to 600                                                                     | Upper bound: OWASP ASVS 5.0.0 6.5.5 (out-of-band codes at most 10 minutes). Value: assumption at the bound.                                                               |
| `emailOtp.maxAttemptsPerCode`             | 5                                   | 1 to 10                                                                       | Assumption                                                                                                                                                                |
| `emailOtp.resendCooldownSeconds`          | 30                                  | 1 to 3600                                                                     | Assumption                                                                                                                                                                |
| `emailOtp.code`                           | `{ alphabet: "digits", length: 8 }` | `digits`: length 6 to 10. `base32` (Crockford, no I, L, O, U): length 6 to 12 | Design choice. 8 digits keep the numeric keypad; see "Guess odds" for each length                                                                                         |
| `emailOtp.lockout.maxFailures`            | 5                                   | 1 to 100                                                                      | Failures per window, per address and client (sign-in) or per address (step-up). Assumption.                                                                               |
| `emailOtp.lockout.maxConsecutiveFailures` | 10                                  | 1 to 100, at least `maxFailures`                                              | Failures since the last success, across windows. Upper bound taken from NIST SP 800-63B-4 (at most 100 consecutive failed attempts per authenticator). Value: assumption. |
| `emailOtp.lockout.windowSeconds`          | 900                                 | 60 to 86400                                                                   | Assumption                                                                                                                                                                |
| `emailOtp.lockout.lockSeconds`            | 900                                 | 60 to 86400                                                                   | Assumption                                                                                                                                                                |
| `emailOtp.lockout.maxLockSeconds`         | 86400                               | 60 to 30 days, at least `lockSeconds`                                         | Assumption                                                                                                                                                                |
| `emailOtp.addressAttempts.max`            | 20                                  | 1 to 1000, above the most checks `lockout` lets one client make in the window | Code checks per address and purpose and window, from every client. Assumption, see "Guess odds"                                                                           |
| `emailOtp.addressAttempts.windowSeconds`  | 86400                               | 3600 to 86400                                                                 | Assumption                                                                                                                                                                |
| `sessions.idleTimeoutSeconds`             | 900                                 | 60 to 604800 (7 days)                                                         | Assumption (ASVS 7.3.1 asks for a documented inactivity timeout, no value)                                                                                                |
| `sessions.absoluteTimeoutSeconds`         | 43200                               | 60 to 30 days, at least the idle timeout                                      | Assumption (ASVS 7.3.2 asks for a documented maximum lifetime, no value)                                                                                                  |
| `sessions.pendingTimeoutSeconds`          | 300                                 | 30 to 3600                                                                    | Assumption                                                                                                                                                                |
| `stepUp.validitySeconds`                  | 300                                 | 30 to 3600                                                                    | Assumption                                                                                                                                                                |
| `webauthn.challengeTtlSeconds`            | 300                                 | 30 to 600                                                                     | Assumption                                                                                                                                                                |
| `identityVerification.timeoutSeconds`     | 1800                                | 60 to 7 days                                                                  | Assumption                                                                                                                                                                |
| `enrollment.tokenTtlSeconds`              | 86400                               | 60 to 7 days                                                                  | Assumption                                                                                                                                                                |
| `totp.issuer`                             | text                                | 1 to 64 characters, no colon                                                  | Design choice: the name the authenticator app shows                                                                                                                       |
| `totp.algorithm`                          | `SHA1`                              | `SHA1`, `SHA256`, `SHA512`                                                    | RFC 6238 allows all three. `SHA1` is the interoperable value (assumption, see "TOTP")                                                                                     |
| `totp.digits`                             | 6                                   | 6 or 8                                                                        | RFC 4226 allows 6 to 8 digits. 6 is the interoperable value (assumption, see "TOTP")                                                                                      |
| `totp.driftSteps`                         | 1                                   | 0 to 1                                                                        | Upper bound: RFC 6238 section 5.2 recommends at most one time step. Value: assumption at the bound.                                                                       |
| `totp.enrolmentTtlSeconds`                | 600                                 | 60 to 900                                                                     | Assumption                                                                                                                                                                |
| `totp.approvalTtlSeconds`                 | 300                                 | 30 to 600                                                                     | Assumption                                                                                                                                                                |
| `totp.lockout.maxFailures`                | 10                                  | 1 to 100                                                                      | Failures per window. Assumption.                                                                                                                                          |
| `totp.lockout.maxConsecutiveFailures`     | 100                                 | 1 to 100, at least `maxFailures`                                              | Failures since the last success, across windows. Upper bound taken from NIST SP 800-63B-4 (at most 100 consecutive failed attempts per authenticator). Value: assumption. |
| `totp.lockout.windowSeconds`              | 900                                 | 60 to 86400                                                                   | Assumption                                                                                                                                                                |
| `totp.lockout.lockSeconds`                | 900                                 | 60 to 86400                                                                   | Assumption                                                                                                                                                                |
| `totp.lockout.maxLockSeconds`             | 86400                               | 60 to 86400 (1 day), at least `lockSeconds`                                   | Bound: owner decision, because anyone with the first factor can trigger the lock. Value: assumption.                                                                      |
| `recoveryCodes.count`                     | 10                                  | 1 to 20                                                                       | Codes per set. Assumption.                                                                                                                                                |
| `recoveryCodes.length`                    | 24                                  | 23 to 32 Crockford base32 characters (5 bits each)                            | Lower bound: 115 bits. OWASP ASVS 5.0.0 6.5.2 allows a standard hash for a lookup secret of 112 bits or more. Value: assumption (6 groups of 4).                          |
| `recoveryCodes.enrollmentTtlSeconds`      | 600                                 | 60 to 3600                                                                    | Lifetime of the enrollment token that a code yields. Assumption.                                                                                                          |
| `recoveryCodes.lockout.*`                 | as `totp.lockout`                   | as `totp.lockout`, but `maxLockSeconds` up to 30 days                         | Failed codes per account. Assumption.                                                                                                                                     |
| `oidc.transactionTtlSeconds`              | 600                                 | 60 to 1800                                                                    | Time between `begin` and `finish`. Assumption.                                                                                                                            |
| `oidc.clockSkewSeconds`                   | 60                                  | 0 to 300                                                                      | Tolerance for `exp`, `nbf` and `iat`. Assumption.                                                                                                                         |
| `oidc.jwksCacheSeconds`                   | 3600                                | 60 to 86400                                                                   | How long provider keys are used before a new fetch. Assumption.                                                                                                           |
| `oidc.jwksRefetchIntervalSeconds`         | 60                                  | 10 to 3600                                                                    | Least time between two key fetches for an unknown key id. Assumption.                                                                                                     |
| `oidc.httpTimeoutSeconds`                 | 10                                  | 1 to 60                                                                       | Timeout of each request to the provider. Assumption.                                                                                                                      |

Fixed values:

| Value                              | Setting                                                                 | Source                                                |
| ---------------------------------- | ----------------------------------------------------------------------- | ----------------------------------------------------- |
| Token and challenge entropy        | 256 bits from `node:crypto`                                             | ASVS 5.0.0 7.2.3 asks for at least 128 bits           |
| Hash key length                    | at least 32 bytes                                                       | Design choice (HMAC-SHA-256 key)                      |
| TOTP time step                     | 30 seconds                                                              | RFC 6238 section 5.2 recommends 30 seconds            |
| TOTP secret length                 | 20, 32 or 64 bytes (the hash output length for SHA-1, SHA-256, SHA-512) | RFC 4226 asks for at least 128 bits, recommends 160   |
| Sealer key length                  | exactly 32 bytes (AES-256)                                              | Design choice                                         |
| Code attempts per pending approval | 1                                                                       | Design choice: a wrong code ends the pending approval |

The section `oidc` is optional; every value inside it is required. It is needed only with the
option `oidc` (see "External sign-in (OpenID Connect)"). The same holds for the section
`recoveryCodes` and the option `recoveryCodes` (see "Recovery codes").

Options that are not configuration but are required: `isPrivilegedAccount` (see "Sign-in
policy"), and `sealer` whenever the policy names TOTP or the option `oidc` is set
(`secondFactorMethods`, `stepUpMethods`, or `code-confirmation` in `approvalEvidenceLevels`). With a
policy object, a missing sealer fails at
`createIdentkit`; with a policy function, at the first TOTP call.

`webauthn` also needs `rpId` (your host name), `rpName` and `origins` (full origins, https only,
plain http only for `localhost`).

### Send limits

The option `createIdentkit({ sendLimits })` limits sign-in mails per client. Unlike the values
above it has a default, so a deployment cannot forget it.

- `sendLimits.perClient`: default `{ max: 30, windowSeconds: 900 }` (an assumption). Bounds:
  `max` 1 to 10000, `windowSeconds` 60 to 86400. `null` turns the limit off.
- `perClient` applies only when the call passes a `clientKey` to `emailSignIn.requestCode` or
  `requestLink`; codes and links share one budget. The request after `max` in one window
  answers `{ status: "rate_limited", retryAfterSeconds }`, before identkit reads or writes
  anything for the address, so the answer is the same for every address. Answer it with
  HTTP 429. The result type `RequestSignInCodeResult` adds this member, so an exhaustive
  `switch` over `status` stops compiling. The store keeps a keyed hash of the `clientKey`, never
  the key itself.
- Everyone behind one address shares one budget: an office behind NAT, a carrier-grade NAT, or
  every request if your proxy's IP reaches identkit instead of the client's. Pass the client IP
  from a header that your own proxy sets, and the IPv6 /64, not the full address. Fixed windows
  allow up to twice `max` across a window edge.
- `sendLimits.perAddress`: default `{ max: 10, windowSeconds: 3600 }` and
  `sendLimits.perAddressClient`: default `{ max: 3, windowSeconds: 3600 }` (both assumptions;
  same bounds as `perClient`; `null` turns a limit off). They count the sign-in codes and links
  mailed to one address: in total, and from one client. `perAddressClient` keeps one client from
  filling `perAddress`: while `perAddress` is on, `perAddressClient` must be on too, and its
  `max` times the `perAddressClient` windows that one `perAddress` window overlaps must stay
  below `perAddress.max` (`createIdentkit` throws `InvalidArgumentError` otherwise). A request
  over a cap answers `{ status: "mail_limited" }`, without an end time. It writes no flow and
  sends no mail; it starts the client's cooldown, and a refusal by `perAddress` still counts
  against the client's own `perAddressClient`. The caps count before the recipient decision, so
  a known and an unknown address count alike. A request inside the cooldown counts nothing.
- A many-network attacker can fill `perAddress` with about 10 requests an hour and so pause
  mails to the address, links included, until the window ends. Raise `perAddress` if that
  matters more to you than mail flooding.
- Do not add your own limiter inside `mail.sendCode` or `sendSignInLink` that drops mails
  silently. identkit has already superseded the client's earlier code and answers `sent`, so the
  person waits for a mail that never comes. The caps above refuse before anything is written.
- identkit offers no deployment-wide limit on sign-in mails. A limit that refuses requests locks
  out every user once someone fills it; a limit that drops mails silently tells an attacker who
  counts the mails to their own account which addresses can receive one. Your mail provider's
  sending quota is the cost ceiling: alert on it.
- Step-up codes are not counted by any of these limits: they need a live session of the account,
  and the per-address cooldown and lockout apply.
- Call `sendLimits.purge({ limit? })` on a schedule. It deletes counters whose window started
  more than one day ago (a window is at most one day, so it never resets a running one), at most
  `limit` rows (default 1000, at most 10000), and returns how many. The OAuth registration
  counts are in the same table, so it deletes those too; `oauth.purge` deletes the same rows.

## How the rules work

E-mail codes:

- With `signInMailRecipients: "any"` (the default), the request path never reads account data.
  With `known`, it reads the account of every address in the same way. A known and an unknown
  address get the same answer and the same store calls; with `any` a code goes to both, with
  `known` only to an active account. An account is created or found only after a correct code.
- A code is stored as an HMAC over the flow id, purpose, address, session and code. It works
  once, for the flow that requested it, until it expires. Attempts are counted before the
  comparison, so concurrent guesses cannot exceed the limit. After the limit the flow locks.
- Codes have the format `emailOtp.code`: digits of length 6 to 10, or Crockford base32 of length
  6 to 12. A typed base32 code may use lower case, spaces and `-`; `O`, `I` and `L` count as `0`,
  `1` and `1`. A change of the format makes open codes of the old format fail as `invalid`, for
  at most `codeTtlSeconds`.
- Every sign-in code records the client that requested it: the keyed hash of `clientKey`, never
  the key. Wrong codes count at two levels, for known and unknown addresses alike:
  - Per client (`emailOtp.lockout`): a sign-in code counts against its address and the client
    that requested it, also when another caller sends the guess. A step-up code counts against
    its address: the session is the client.
  - Per address (`emailOtp.addressAttempts`): every code check of an address and purpose, from
    every client, counts in a fixed window. At `max`, every check answers `locked` and
    `requestCode` answers `locked` and sends nothing, until the window ends. A success does not
    reset this count; only an operator unlock does. It has no escalation.
- A check runs in this order: the client lock, the expiry, a read of the address count, the
  attempt on the flow, the client count, the address count, the comparison. A locked client
  spends nothing of the address count. A check that the read refuses spends neither an attempt
  of the flow nor a failure of the client. The read does not reserve: a check that passes it
  while another check takes the last of the count is refused at the address count, after it has
  spent its attempt and its failure. Of checks that pass the read at the same time, the address
  count still lets at most `max` compare.
- The client count has two limits:
  - Per window: after `maxFailures` failures in one window, the key locks for `lockSeconds`. A
    new window starts this count again.
  - Consecutive: after `maxConsecutiveFailures` failures since the last success, the key locks,
    whatever the windows. A new window does not start this count again. While the count is at
    the limit, the end of each lock lets exactly one attempt through. The attempt after it locks
    the key again, whatever its code; a correct code in that one attempt resets the counts.
    Between the two attempts the key does not show as locked, so a code request still gets a
    code.
- Each further lock of a key without a success in between lasts twice as long, up to
  `maxLockSeconds`. A success resets both counts and the lock length of its own key only.
  Example with the values above: one client gets at most 16 wrong codes in a day (5 and 5 in two
  windows without a lock, then one at the end of each lock of 900, 1,800, 3,600, 7,200, 14,400
  and 28,800 s). identkit computes this count from `lockout` and the address window, and refuses
  an `addressAttempts.max` at or below it, so one client never fills the address count. A short
  `maxLockSeconds` raises the count: with 3,600 s it is 35 a day. A client that keeps guessing
  gets about one per day after the first day, as its locks grow.
- `emailSignIn.purge` deletes an idle sign-in client count, with its consecutive count and its
  lock length, once its last failure window started and its lock ended more than a day plus
  `lockout.windowSeconds` ago. A client that stops and waits for that starts again with full
  counts. With the values above: 16 wrong codes until its last lock ends at 57,600 s, then the
  purge after 144,900 s (about 1.7 days), then 16 again. That is about 9.5 a day over time, not
  one per day, and its consecutive failures start from zero after each purge. The bound per
  address window still holds: the purge never deletes a count while the address window of its
  last checks can still be running, so one client gets at most 16 in any address window. The
  address count still bounds all clients together at `max` per window, and the guess odds below
  rest on it.
- identkit does not disable an address for good: every lock ends on time and every window ends.
  NIST SP 800-63B-4 asks that an authenticator allows at most 100 consecutive failed attempts.
  identkit holds that bound per address and client until the first consecutive lock; after it,
  one more attempt per lock, until a purge of the idle count starts it again. Over a longer time
  the bound is the address count: at most `max` per window from all clients, and a success does
  not reset it.
- The way out is the operator call `accounts.unlock(accountId)`, or `accounts.unlockAddress(email)`
  for an address without an account. It clears the locks, lock lengths and counts of every client
  key of the address, the step-up key, and the address count of both purposes, and, for `unlock`,
  the account's TOTP. It writes the audit event `lockout.released` before it clears anything, so a
  lock is never lifted without the event; if the call throws, some locks may be lifted and others
  not, so call it again. Restrict it to an operator role: whoever can call it can guess without
  limit. A passkey sign-in, a sign-in link and an invitation are not affected by the e-mail or
  TOTP locks or the address count (see "Sign-in links").
- One client's wrong codes lock only that client: other clients still get and check codes. An
  attacker with many networks (rotating IPs, many IPv6 /64s) can fill the address count and so
  pause code sign-in for the address until the window ends. With the values above that costs
  about four fresh client keys per window. Sign-in links, invitations, passkeys and
  `accounts.unlockAddress` stay open. The audit event `address.attempts_exhausted` marks it,
  once per address, purpose and window: alert on it.
- Set `maxLockSeconds` equal to `lockSeconds` to turn escalation off; the consecutive limit still
  applies.
- Add rate limits per client and in total for the verify routes in your HTTP layer. identkit
  binds a guess to the client that requested the code, not to the caller of `verifyCode`.
- A new code for the same address, purpose and client supersedes that client's earlier code.
  Another client's request never ends it. The resend cooldown applies per address, purpose and
  client too, so a `cooldown` answer tells the caller only about its own last request.
- So several codes can be open for one address, one per client. If someone else requests a code
  for an address, its owner gets a second mail; that code fails in the owner's flow as a wrong
  code. identkit does not mark which mail belongs to which request. Tell people in the mail text
  to ignore a code they did not ask for.
- A success resets only the counts of its own client key and leaves the address count, so wrong
  codes from another client cannot show whether the owner signed in.
- Sign-in mails are also capped per address (see "Send limits").
- The mail sender receives only the recipient, the code, the purpose, the lifetime and the
  caller's `context` (see "Mail context").

Guess odds: assume an attacker who knows the addresses and has unlimited networks. With
`addressAttempts` 20 per day, an address gets at most 7,300 guesses a year, whatever the owner
does. The chance that at least one guess hits in a year (a test computes these values):

| Code format          | One address  | Any of 50 addresses |
| -------------------- | ------------ | ------------------- |
| 6 digits             | 0.73 %       | 31 %                |
| 8 digits             | 0.0073 %     | 0.36 %              |
| 10 digits            | 0.000073 %   | 0.0036 %            |
| base32, 8 characters | 0.00000066 % | 0.000033 %          |

With 6 digits, no address count that a person can live with keeps the chance small, so use 8
digits or more. The values assume uniform guesses and no other limit; limits on your verify
routes lower them.

Sessions:

- Tokens are 256-bit random values. The store holds only their HMAC.
- `validate` applies the idle and the absolute timeout and extends the idle time.
- Every privilege change issues a new token and invalidates the old one: completing the second
  factor, every step-up, and `rotate`.
- A fresh sign-in counts as a step-up by the method used.
- A session waiting for its second factor is not a session: `validate` returns null for it.
- No idle end: set `idleTimeoutSeconds` equal to `absoluteTimeoutSeconds` (both at most 604800,
  7 days). The idle end then never comes before the absolute one, so a session lasts exactly the
  absolute time, used or not. A test checks this with 43200 seconds.
- The option `onAllSessionsRevoked(event)` is called after every `sessions.revokeAll`, also when
  `accounts.disable`, a passkey change, a TOTP change or `oidc.removeLink` calls it, and also
  when no session was live. It does not cover personal API tokens or OAuth grants:
  `sessions.revokeAll` leaves them live (see "Personal API tokens" and "OAuth authorization
  server"). `event` holds `accountId`, `exceptSessionId` (the session that stayed,
  or null) and `revokedSessionIds`. Use it to end sessions your application keeps itself, for
  example with a per-account version. It runs last: after the revocation and after the calling
  operation's own writes and audit events (the disable, the new or removed passkey, the TOTP
  change, the removed link). If it throws, the call throws `AllSessionsRevokedHookError` (after a
  rollback, `OperationRolledBackError`; see below), and everything identkit does is done: the
  identkit sessions stay revoked and the audit events are written, unless `auditError` is set
  (see below). Some calls cannot be repeated (a finished
  passkey registration or TOTP enrolment), so re-run the hook with
  `sessions.revokeAll(error.accountId, error.revokeAllOptions)`. One exception: if
  the error's `tokenRevocationError`, `grantRevocationError`, `agentRevocationError` or
  `enrollmentRevocationError` is set (only `accounts.disable` sets them), call
  `accounts.disable` again instead; it also runs the hook again (see "Personal API tokens").
  `revokeAll` is idempotent and calls the hook also when no session was live. Make the hook
  idempotent too. On such a re-run `revokedSessionIds` is empty, because the sessions are already
  revoked: do not depend on it to find the sessions to end.
- A TOTP enrolment or a passkey registration rolls back when its grant changed before it
  completed, and when the store fails after the new factor or passkey was stored (also on the
  revocation of the other sessions): identkit removes the factor or passkey and revokes every
  session of the account. A grant change is recorded with reason `grant_changed` and the call
  returns `denied`. If an error comes up on the way (the store's, the audit sink's or the
  hook's), the call throws `OperationRolledBackError` instead, with the first error as `cause`.
  Its `hookFailed` is true if the hook threw or the store failed before identkit could call it;
  then call `sessions.revokeAll(error.accountId, error.revokeAllOptions)` to finish the
  revocation and run the hook. `revokeAllOptions` is always `{}`, so that call also ends the
  session that started the operation.
- The rule for callers: if you catch `OperationRolledBackError`, the operation did not take
  effect. One exception: a rolled-back OAuth code exchange leaves the replaced grant ended (see
  "OAuth authorization server"). Any other error means that identkit did not roll back: what it
  wrote before the error stands, and `AllSessionsRevokedHookError` means that the operation's writes
  are complete. An
  error from `confirmEnrolment` or `finishRegistration` can also come before the activation, so
  after any other error check `totp.get` or `passkeys.list` before you tell the person that the
  factor or passkey is active. A rollback that cannot remove the new factor or passkey throws
  the store's error or `PasskeyCleanupError` (see Passkeys and TOTP below).
- The hook runs also when the audit sink throws, on the `session.revoked` events or on the
  operation's own events, so a failing sink cannot leave your application's sessions live.
  identkit still offers every other event of the operation to the sink (a refused
  `session.revoked` does not skip `account.disabled`, `totp.removed` or `passkey.registered`).
  Then the first sink error goes up after the hook ran. (With the option `recoveryCodes`, a
  failing store step of the cleanup joins it in an `AggregateError`; see "TOTP".) If the hook
  throws as well, `AllSessionsRevokedHookError` goes up, because only the hook needs a re-run,
  and its `auditError` holds that first sink error: the refused event is missing, and later
  events may be missing too if the sink stayed down. In `totp.confirmEnrolment`, `auditError` can
  also hold the throttle store's error from the reset after a successful enrolment. Without such a
  failure, `auditError` is undefined. In short: sink fails only, the sink's error goes up; hook
  fails only, `AllSessionsRevokedHookError` without `auditError`; both fail,
  `AllSessionsRevokedHookError` with `auditError`. After a rollback, each of these goes up as
  `OperationRolledBackError` instead.
- A sink error on the `session.revoked` events is not a failed revocation: the sessions are
  revoked. On the success path a TOTP enrolment or a passkey registration then stands, as when
  the sink refuses `totp.enrolled` or `passkey.registered`, and the sink's error goes up. On a
  rollback the sink's error goes up as the `cause` of `OperationRolledBackError`, unless an
  earlier error came first.

Step-up per request:

- `sessions.requireStepUp(token, { methods?, maxAgeSeconds? })` answers `{ ok: true, session }`
  or `{ ok: false, reason }` with `no_session` or `step_up_required`. Call it before every
  sensitive action.
- `methods` narrows the policy's `stepUpMethods` for this call; it never widens them. You can
  choose it per request, for example from a setting of the tenant.
- `maxAgeSeconds` can only shorten `stepUp.validitySeconds`: the smaller of the two applies. It
  must be an integer from 1 to 3600, else the call throws `InvalidArgumentError` before it reads
  the session. Use it for an action that needs a very recent proof.
- If the call requires `passkey` and the account has no passkey, the answer is
  `step_up_required`, as for any missing step-up. `stepUp.startPasskey` answers `no_passkey` for
  such an account, so your step-up page can tell the cases apart. The enrolment then has three
  steps: a fresh step-up by another method (for example `stepUp.requestEmailCode` and
  `stepUp.verifyEmailCode`), the passkey registration with the new session token
  (`passkeys.startRegistration`, `passkeys.finishRegistration`), and a passkey step-up
  (`stepUp.startPasskey`, `stepUp.finishPasskey`). A test runs this sequence.

```ts
// tenantMethod: "passkey", "totp" or "email_otp", from your tenant settings.
const checked = await ik.sessions.requireStepUp(sessionToken, {
  methods: [tenantMethod],
  maxAgeSeconds: 120,
});
if (!checked.ok) return askForStepUp(checked.reason); // your step-up page
```

Mail context:

- `emailSignIn.requestCode`, `emailSignIn.requestLink`, `stepUp.requestEmailCode`,
  `invitations.create` and `invitations.resend` take an optional `context`. identkit passes it
  unchanged, as the same reference, to `mail.sendCode`, `sendSignInLink` or `sendInvitation`, as
  the field `context` of the message. Use it to pick the template, the language or the sender
  address, for example by tenant.
- identkit never reads, stores, logs or audits `context`. A message gets no `context` field if
  the call passed none.
- With `mail.defer`, the deferred task sends the same message, `context` included. This holds
  for sign-in codes and sign-in links under `signInMailRecipients: "known"`. With `any`, and for
  step-up codes and invitations, identkit sends at once and does not defer.
- If identkit sends no mail (a cooldown, a send limit, a lock, or an address that the recipient
  policy `known` leaves out), it calls no sender, and `context` goes nowhere.

Passkeys:

- Registration asks for a discoverable credential with user verification and no attestation.
  identkit accepts only the `none` attestation format.
- The first passkey needs a full session with a fresh step-up. A further passkey needs a fresh
  passkey step-up. An enrollment token (single use, for onboarding or recovery) also allows
  registration. `recoveryCodes.redeem` issues one too (see "Recovery codes"). Adding or
  removing a passkey revokes the other sessions of the account.
- Enrollment tokens can be revoked. A new token revokes every earlier token of the account, and
  so do `passkeys.revoke`, `passkeys.revokeEnrollmentTokens`, `totp.revoke`,
  `recoveryCodes.revoke`, `accounts.disable` (`enrollment.revoked`, reason `account_disabled`),
  and, only with the option `recoveryCodes`, the removal of the account's last second factor. A
  registration that is using a token at that moment fails its next check after the insert and
  its passkey goes. A registration that passed its last check before the
  revocation keeps its passkey, so list the account's passkeys after a revocation. For a
  recovery, revoke the lost factor first, then issue the token. If the revocation in
  `accounts.disable` throws, the sessions still end and its error goes up after the token, grant
  and agent store errors (see "Personal API tokens"); `AllSessionsRevokedHookError` carries it as
  `enrollmentRevocationError`. Call `accounts.disable` again until it succeeds.
- Every challenge is single use, bound to its purpose, and expires. The challenges of
  registration, second factor, step-up and approval are also bound to a session. The challenge
  of the discoverable sign-in (`startSignIn`) has no session: any client can complete it with a
  registered passkey. Origin and RP ID checks protect it, as in plain WebAuthn.
- Assertions need user verification, a configured origin and the RP ID. Ceremonies in a
  cross-origin frame are refused. The signature counter must increase unless the authenticator
  always reports zero.
- After a passkey ceremony wrote its result, identkit checks again that the same credential (id,
  account and public key) is still registered and the account is active. A revocation that races
  with a sign-in, second factor, step-up or approval therefore yields no session, step-up or
  proof. A new passkey is stored as pending: no read sees it, so it cannot sign in, step up or
  approve. The registration applies its grant again after the insert and activates the passkey
  only if the session is still live and no other passkey appeared meanwhile; otherwise it
  deletes it. After the activation it checks once more; if the grant no longer holds, it deletes
  the passkey and ends every session of the account; an error on the way does the same, also a
  store error on the revocation of the other sessions after the last check (see Sessions for
  `OperationRolledBackError`). A crash in between leaves an unusable pending row.
- If the store fails on both deletes of that passkey, identkit tries twice to disable the
  account, ends all its sessions and throws: the passkey may still be active without a valid
  grant. The disable, as `accounts.disable`, also revokes the account's API tokens, agents and
  passkey enrollment tokens and ends its OAuth grants. The audit event
  `passkey.registration_failed` says `cleanup_failed_account_disabled` (with an
  `account.disabled` event, an `api_token.revoked` event per token, an `oauth.grant_ended` event
  per grant, an `agent.revoked` event per agent and an `enrollment.revoked` event) or, if the
  disable failed too,
  `cleanup_failed_disable_failed`. In the second case the account may still be active, so the
  passkey can sign in, or its API tokens, OAuth grants, agents or enrollment tokens may not be
  ended;
  `finishRegistration` then throws `PasskeyCleanupError`, which names the account and the
  credential, so your code learns it also when the audit sink was down. In both cases an
  operator first removes the passkey with `passkeys.revoke(accountId, credentialId)` (the
  credential id is in the error, or in `passkeys.list(accountId)`) and only then enables the
  account again in the store; identkit has no call to enable an account. Enabling it first
  brings the passkey back into use. After `cleanup_failed_disable_failed`, the operator also
  calls `accounts.disable(accountId)` until it succeeds before the account is enabled again;
  otherwise its API tokens, OAuth grants and enrollment tokens can come back into use.
- A registration that is already running is cancelled only by revocation, not by a token
  rotation: `rotate` and step-ups keep the session, so a registration started before them
  completes. Use `sessions.revokeById` or `revokeAll` to cut off a stolen session.
- Registration, removal and revocation of a passkey revoke sessions before the audit event and
  call `onAllSessionsRevoked` after it, also when the audit sink throws. So a failing audit sink
  skips neither the revocation nor the hook.
- An e-mail sign-in checks the second-factor rule again after it created the session, so a first
  passkey registered at the same moment cannot leave a full session from a code alone.

TOTP:

- TOTP follows RFC 6238 over HOTP (RFC 4226), with `node:crypto` HMAC and no other dependency.
  The tests check the RFC 6238 test vectors for SHA-1, SHA-256 and SHA-512.
- SHA-1, 6 digits and 30 seconds is the interoperable choice: several authenticator apps are
  reported to ignore the `algorithm` and `digits` parameters of a provisioning URI and always
  use these values. This is an assumption from common reports; identkit was not tested with
  real apps. An enrolled factor keeps its algorithm and digits when the configuration changes.
- Enrolment needs a full session with a fresh step-up; if the account has a passkey, a passkey
  step-up. It returns the secret (base32) and an `otpauth://` provisioning URI once, for a QR
  code that your UI renders. The factor stays pending, invisible to every check, until
  `confirmEnrolment` accepts a first valid code within `enrolmentTtlSeconds`, from the same
  session. The confirming code's time step is consumed. An account has at most one active TOTP
  factor; remove it before you enrol another.
- After the activation identkit checks the grant once more. If the session was revoked or its
  step-up lost meanwhile, the factor goes and every session of the account ends. The same
  cleanup runs if anything throws from the activation on, also an activation that committed
  and then lost its reply. If the store fails on every delete (two tries, then a delete of all
  the account's factors), identkit tries twice to disable the account, ends all its sessions
  and throws: the factor may still be active, and someone without the grant may know its
  secret. The disable, as `accounts.disable`, also revokes the account's API tokens, agents and
  passkey enrollment tokens and ends its OAuth grants. The audit event `totp.enrolment_failed`
  says `cleanup_failed_account_disabled` (with an `account.disabled` event, an
  `api_token.revoked` event per token, an `oauth.grant_ended` event per grant, an
  `agent.revoked` event per agent and an `enrollment.revoked` event) or, if the disable failed
  too,
  `cleanup_failed_disable_failed`: the account may still be active, or its API tokens, OAuth
  grants, agents or enrollment tokens may not be ended. On the error paths no enrolment grant
  may have been lost; the account is disabled all the same. An operator removes the factor with
  `totp.revoke(accountId)` and enables the account again in the store; identkit has no call to
  enable an account. After
  `cleanup_failed_disable_failed`, the operator first calls `accounts.disable(accountId)` until
  it succeeds; otherwise the account's API tokens, OAuth grants and enrollment tokens can come
  back into use.
- A code is accepted within `driftSteps` time steps on either side of the current one. All
  candidates are computed and compared in constant time.
- Replay: the store keeps the latest accepted time step per factor and accepts a step only if
  it is higher, in one atomic compare-and-set (a conditional `UPDATE` in PostgreSQL). So a step
  is accepted once, for any purpose: a code used for a sign-in, a step-up, an approval or the
  enrolment cannot be used again, also not by a parallel request, and an older step is refused
  after a newer one. RFC 6238 section 5.2 asks that an OTP is not accepted a second time.
- Failed codes count per account, across second factor, step-up and approval, because they all
  test the same secret. They are counted before the comparison, so parallel guesses cannot
  exceed the limit. The lock and its escalation work like the e-mail client lock; a success
  resets the count. Confirmation attempts count separately per account. Anyone who holds the
  first factor (a pending session) or a session can trigger the lock: a denial of service traded
  for brute-force protection. As for e-mail codes, every success (a second factor, a step-up or a
  code approval by the owner) gives a guesser `maxConsecutiveFailures` new attempts, and a
  persistent guesser keeps TOTP locked; `accounts.unlock(accountId)` lifts the lock. One lock
  covers sign-in, step-up and code approvals alike and lasts up to
  `totp.lockout.maxLockSeconds`, at most one day. A passkey and a recovery code still
  work while TOTP is locked. See "Operator duties".
- Adding or removing a second factor needs a fresh step-up with the strongest factor the
  account has: passkey, else TOTP; with no factor, any fresh step-up. So a first passkey on an
  account with only TOTP needs a TOTP step-up. Removing a passkey still needs a passkey step-up.
  The named step-up counts only while the policy still lists its method in `stepUpMethods`: if
  the operator drops it, only an administrative call (`passkeys.revoke`, `totp.revoke`, an
  enrollment token) can change the account's factors.
  Enrolment, removal and administrative revocation revoke the other sessions of the account (all
  of them for `revoke`). If that revocation fails, enrolment removes the factor again and ends
  every session; `revoke` ends all sessions also when it finds no factor, so a retry after an
  error completes it. Removal retries once. If the retry fails too, the factor stays removed and
  `remove` throws `SessionsNotRevokedError`. A retried `remove` within the step-up window
  answers `not_found` and still revokes the other sessions, as `passkeys.remove` does; after the
  window it answers `step_up_required`, so finish with
  `sessions.revokeAll(error.accountId, error.revokeAllOptions)`, which also runs the hook.
  With recovery codes on, the cleanup of the codes still runs. If it fails too, the `cause` of
  `SessionsNotRevokedError` is an `AggregateError` of the revocation error and the cleanup error,
  in this order; otherwise the cause is the revocation error. This cause aggregates any failure of
  the cleanup, also a sink error on the cleanup's own events: it follows a different rule than the
  thrown error. Errors of the audit sink keep the
  rule of "Audit events": the first sink error goes up, also from a sink that is down, and also
  if the sink refuses the cleanup's own events (`recovery_codes.revoked` and `enrollment.revoked`).
  With the option `recoveryCodes`, the call throws an `AggregateError` only when a store step of
  the cleanup fails and another step fails too. The store steps are the deletion of the codes, both
  passes that end enrollment tokens and the read of the account's factors. The calls are
  `passkeys.remove`, `passkeys.revoke`, `totp.remove`, `totp.revoke` and `recoveryCodes.revoke`.
  The `errors` of the `AggregateError` hold the errors in step order, the first failure first,
  and `auditError` of an `AllSessionsRevokedHookError` then holds it. It can nest in another one:
  read `errors` recursively. A cleanup step that throws a value that is no object goes up as
  `Error(String(value), { cause: value })`. Without the option, no error changes shape.
  If the first attempt committed and lost its reply, the retry finds no live session: the hook
  gets an empty `revokedSessionIds`, and no `session.revoked` event is recorded for the sessions
  that the first attempt revoked.
- A TOTP second factor or step-up checks after its write that the same factor is still the
  account's active factor. A removal that raced with the check yields no session and no step-up.

Recovery codes:

- Off unless you pass the option `recoveryCodes: { notify }` and the configuration section
  `recoveryCodes`, and apply the migration (PostgreSQL `0013_recovery_codes.sql`, D1
  `0010_recovery_codes.sql`). Without the option, every `recoveryCodes` call throws
  `NotConfiguredError`. With the option and no section, or a store without the member
  `recoveryCodes`, `createIdentkit` throws `NotConfiguredError`.
- `generate(sessionToken)` needs a full session, a second factor (passkey or TOTP) and a fresh
  step-up with the strongest factor of the account, as for a factor change (see "TOTP"). It
  returns `count` new codes and deletes the earlier set of the account. This is the only time the
  codes are visible. Each code has `length` Crockford base32 characters, drawn by rejection
  sampling over Web Crypto `getRandomValues`, shown in groups of four joined by `-`. `redeem`
  accepts lower case, spaces and hyphens, and reads O as 0 and I and L as 1. identkit stores only
  the keyed HMAC digest of each code, bound to the account.
- `redeem(grant, { code })` takes a pending sign-in (`{ pendingToken }`, after the first factor) or
  a full session (`{ sessionToken }`). The account must still have a second factor. A success
  spends the code and returns a single-use enrollment token that expires after
  `enrollmentTtlSeconds`, and `remaining`, the unused codes of the set. It revokes the pending
  sign-in and every earlier enrollment token of the account. A code works once: of concurrent
  redemptions of one code, exactly one succeeds. Every failure answers `invalid` or `locked`; the
  audit event has the reason.
- Scope: the enrollment token only registers a passkey (`passkeys.startRegistration` and
  `finishRegistration` with `{ enrollmentToken }`), which revokes every session of the account. It
  is no session, no step-up and no approval evidence. A code never removes a factor: revoke the lost
  one after the new passkey works. The new passkey then gives the passkey step-up for a new set.
- Failed codes count per account under `recoveryCodes.lockout`, before the comparison, as for TOTP.
  A malformed input (wrong length or a character outside the alphabet) counts no attempt. A success
  resets the count, and `accounts.unlock(accountId)` lifts the lock. Anyone with the first factor
  can lock it: a denial of service traded for brute-force protection.
- `notify` is required. identkit calls it after each `generate` and each redemption, after the
  audit events, with `{ accountId, kind, remaining }`, never a code. Tell the owner, for example by
  mail. If it throws, the call throws `RecoveryCodeNotifyError`: after `generate`, the new set is
  deleted (only that set, never one that a concurrent `generate` stored) and no code is returned.
  After a redemption, the code stays spent, and the enrollment token is revoked and not returned.
- The policy field `recoveryCodes` decides who may use them. `non_privileged`: identkit calls
  `isPrivilegedAccount`; a privileged account gets `not_allowed` from `generate` and `invalid` from
  `redeem`, and no code is spent. `off`: `generate` and `redeem` throw `MethodNotAllowedError`;
  `status`, `remaining` and `revoke` still work.
- When a passkey or TOTP removal or revocation leaves the account without a second factor, identkit
  deletes its codes (`recovery_codes.revoked`, reason `last_factor_removed`) and revokes its
  enrollment tokens (`enrollment.revoked`, reason `last_factor_removed`), so a token that a code
  produced does not outlive the last factor. `recoveryCodes.revoke` and `totp.revoke` also revoke
  the account's enrollment tokens, as `passkeys.revoke` does; `totp.revoke` does so also without
  the option. Before a passkey or TOTP factor
  becomes active on an account with no other active second factor, identkit deletes codes that an
  earlier failed cleanup left (`recovery_codes.revoked`, reason `stale_before_first_factor`). So
  printed codes never come back with a later factor. The rest of this runs only while the
  option `recoveryCodes` is set (see "Operator duties").
- After its writes, `generate` checks its grant again (session, factor and step-up) and deletes its
  own set if the grant is gone. After `notify` it checks that its set is still the stored one. If
  a concurrent `generate` replaced the set, or a concurrent `revoke` or last-factor removal
  deleted it, the call answers `denied` with reason `superseded` and shows no code: its codes are
  dead, and a replacing set stands. `redeem` checks the session, the account, a second factor and
  the spent code's set again after it issued the token, and revokes the token if one is gone.

Recovery codes and the standards:

- OWASP ASVS 5.0.0 6.5.1 (lookup secrets are usable once), 6.5.2 (a standard hash is allowed from
  112 bits; the minimum length gives 115 bits) and 6.5.3 (generated with a CSPRNG) hold for these
  codes.
- ASVS 5.0.0 6.4.4 (Level 2) asks for identity proofing at the enrolment level when a factor is
  lost. A recovery code is no identity proofing: it proves that the person holds a secret that the
  owner saved. If you need 6.4.4, set `non_privileged` or `off`, and recover through
  `identityVerification` and `passkeys.issueEnrollmentToken`.
- NIST SP 800-63B-4, section "Recovery at AAL2", allows one saved recovery code together with an
  authentication by a single-factor authenticator bound to the account. identkit's first factor is
  an e-mail code, a sign-in link or an external provider. NIST does not accept e-mail as an
  authenticator (see "Sign-in policy"), so a redemption after an e-mail first factor is not that
  option.
- NIST section "Saved Recovery Codes" asks for at least 64 bits, throttling and invalidation after
  use, and refers to Sec. 3.1.1.2 (salted password hashing) for storage. identkit stores a keyed
  HMAC bound to the account, not a salted password hash. That meets the look-up secret rule in
  Sec. 3.1.2.2, which allows an unsalted hash for secrets of at least 112 bits; the minimum code
  length gives 115 bits. It does not meet Sec. 3.1.1.2 as written. NIST also asks for a new code
  after each use. identkit does not issue one: `redeem` returns `remaining`, and your UI asks the
  owner to generate a new set after the new passkey works.
- NIST section "Account Recovery Notification" asks for a notification after every account
  recovery. That is why `notify` is required and fails closed.

Secret storage and rotation:

- A TOTP secret must be read back to verify a code, so it cannot be hashed. identkit stores it
  only sealed through the `SecretSealer` port: `seal(plaintext, context)` and
  `open(sealed, context)` with authenticated encryption. The context binds the value to its
  factor id and account, so a sealed secret copied to another row does not open.
- `createAesGcmSealer({ keys, activeKeyId })` uses AES-256-GCM with a random 96-bit IV per value
  and a 32-byte key per key id that you supply. It does not encrypt with that key directly: it
  derives one AES key per context with HKDF-SHA-256 (the context is the HKDF info). So OIDC
  transactions, OAuth consent tickets and each TOTP factor encrypt under separate keys, and the
  many seals that anonymous sign-in starts trigger do not count against the keys of the stored
  TOTP secrets. NIST SP 800-38D (section 8.3) limits a key with random IVs to 2^32 encryptions.
  The OIDC transaction context and the consent ticket context still have one key each per key
  id. Anonymous callers drive the transaction seals, and signed-in accounts the ticket seals. A
  key rotation resets both budgets. The sealed
  form is `v2.<keyId>.<iv>.<ciphertext>.<tag>`; key id and context are authenticated. A wrong
  key, a changed value or another context rejects with `SealedSecretError`, which carries no
  data. A TOTP check that cannot open the secret fails closed and throws.
- Values in the form `v1.<keyId>.` (identkit before 0.10.0, the configured key directly) still
  open. `totp.reseal(accountId)` seals such a secret again in the `v2` form.
- Rotation, in this order (identkit does not run this job for you):
  1. Add the new key and make it active, keeping the old one, on every instance. Count the
     waits of step 2 from when the last instance runs with the new active key: until then, an
     instance can still seal with the old key.
  2. Wait `totp.enrolmentTtlSeconds` plus five minutes. Every enrolment started under the old
     key is then confirmed or expired, so no pending factor sealed with it can still become
     active. The browser holds sealed values too: if OpenID Connect is on, also wait at least
     `oidc.transactionTtlSeconds`; if the OAuth server is on, also wait at least
     `oauth.consentSeconds`. A flow that began under the old key then has ended.
  3. Call `totp.reseal(accountId)` for every account with a TOTP factor; it opens with the old
     key and seals with the active one in the `v2` form (compare-and-set). It returns false only
     if the account has no active factor. If the secret changes during each of its attempts, it
     throws `TotpResealConflictError` (code `totp_reseal_conflict`); call it again.
  4. Call `totp.purge()` until it returns 0. It deletes the expired pending factors, the only
     rows that `reseal` does not reach.
  5. When no stored value starts with `v1.<oldKeyId>.` or `v2.<oldKeyId>.`, drop the old key.
- The plaintext secret leaves identkit only in the result of `startEnrolment`. It is not in
  any later result, error, audit event or log (identkit writes no logs); a test scans every
  emitted event, error and console call. identkit wipes its own buffer copies after use;
  JavaScript strings it returned once cannot be wiped.
- Implement `SecretSealer` yourself to keep the key in a key management service.

Approval evidence:

Two levels. Every evidence and every approval event carries `level`, so you can show and
report it. A signature is a proof; a code confirmation is a server record, not a proof.

Choosing the level:

- The policy lists the accepted levels (`approvalEvidenceLevels`). A call can pass `levels` to
  narrow them for one action, for example `levels: ["signature"]` for a high-value payment. Set
  `levels` in your server code, never from client input. A filter that leaves no level throws
  `MethodNotAllowedError`; a malformed one throws `InvalidArgumentError`.
- `start` picks the level, never the client: the strongest one that is allowed and that the
  account can use. That is `signature` if the account has a passkey, else `code-confirmation`
  if it has a TOTP factor.
- `verify` consumes only a pending approval that `start` stored, and the evidence gets that
  approval's level. The level must still be allowed by the policy and `levels` at that moment.

Level `signature`:

- The challenge is `SHA-256("identkit/approval/v1" || nonce || payloadHash || accountId)`. The
  person signs it with a passkey of the session's account. `verify` recomputes the challenge from
  the payload hash it receives, so a signature for one payload cannot approve another.
- The evidence holds the raw assertion and the nonce. `checkApprovalEvidence({ evidence,
  verifier })` checks it again later with a public key you supply: challenge, signature, RP ID,
  origin and counter, and returns `{ status: "verified", level: "signature" }`. It cannot check
  `verifiedAt`, and it cannot know that `credentialId` belonged to `accountId`: take the public
  key from your own record of that account's credentials.

Level `code-confirmation`:

- `start` returns an `approvalId` for one pending approval of the session's account. `verify`
  with the `approvalId` and a current TOTP code consumes the pending approval (one attempt) and
  the code's time step. It succeeds only for the same session, account and payload hash. After
  the code is accepted, identkit checks again that the factor is still active and the session
  still live, so a removal or revocation that raced with the check yields no evidence.
- The evidence holds `version`, `level`, `accountId`, `payloadHash`, `recordedAt`, the accepted
  `timeStep` and `mac`: an HMAC over these fields with the `SecretHasher` key. It holds no code.
- What this level does not give:
  - The code is not bound to the payload. It shows that someone with the account's TOTP secret
    entered a current code while the approval was pending, not that the person saw the payload.
  - The server holds the TOTP secret too, so the server, or anyone with its sealed store and
    key, could produce the same record.
  - A third party cannot check it. `checkApprovalEvidence({ evidence, hasher })` needs the
    deployment's `SecretHasher`, rejects a record whose HMAC does not match as `invalid`, and
    reports a matching one as `recorded_not_independently_verifiable`, never `verified`. That
    status means only that this deployment wrote the record and nobody changed it since.
- Use it where an authenticator app is the only second factor and a server record is enough.
  For evidence that others must be able to check, require level `signature`.

One account per person:

- An address belongs to at most one account.
- An identity verification result carries a stable person key. identkit stores its HMAC and
  links it to at most one account. A second account for the same person ends as `conflict`.
- A verification reads `verified` only after the person is linked. If the link fails, it reads
  `pending` and the next `refresh` completes it. Such a verification does not time out: it waits
  for the vendor to report success again.
- A success links no person if the account is no longer active (disabled or deleted after
  `start`) or the person key is blank: the verification ends as `failed` with the reason
  `account_disabled`, `no_account` or `invalid_person_key`. An account that holds this person
  already ends as `verified`, also if it was disabled after `start`: the person is linked
  already (for example after a link that did not finish). identkit cannot detect a key that is
  the same for every person; derive it from the person in your adapter.

## Sign-in links

A sign-in link is a single-use alternative to the code. Turn it on with the option
`signInLinks` and give the mail sender `sendSignInLink`:

```ts
const identkit = createIdentkit({
  ...options,
  signInLinks: { ttlSeconds: 600 }, // 60 to 600, default 600
  mail: { ...mailSender, sendSignInLink: (message) => mailLink(message) },
});
```

`createIdentkit` throws `NotConfiguredError("mail.sendSignInLink")` if the sender lacks the
method, and `InvalidArgumentError` for invalid options. Without the option, `requestLink`,
`inspectLink` and `redeemLink` throw `NotConfiguredError("signInLinks")`.

- `signInLinks.ttlSeconds`: default 600, bounds 60 to 600. Upper bound: OWASP ASVS 5.0.0 6.5.5
  (out-of-band secrets at most 10 minutes, as codes). Value: assumption at the bound.

Route pattern:

1. `requestLink({ email, clientKey })` answers `sent`, `cooldown`, `rate_limited` or
   `mail_limited`, like `requestCode`. It returns no token and no flow id: only the mailbox gets
   the link.
2. Your sender builds the link with the token in the URL fragment
   (`https://app.example/sign-in/link#<token>`), so the token is not sent to a server, not logged
   and not in a `Referer` header.
3. The GET of that page renders a page with a button. Its script reads the fragment, removes it
   with `history.replaceState`, and may call your route for `inspectLink(token)` to show "Sign in
   as person@example.org?". Serve the page with `Referrer-Policy: no-referrer`.
4. The button sends the token in a POST body to your route, which calls `redeemLink({ token })`
   and sets the session cookie. Never redeem on the GET and never submit the form
   automatically.

Send the token to the `inspectLink` and `redeemLink` routes in a POST body or a header, never in
a query string: servers, proxies and browsers log URLs.

`inspectLink` reads only: it never consumes the link and writes nothing. It answers `valid` with
the address and `expiresAt`, or `invalid`. If the policy does not allow `email_otp`, it throws
`MethodNotAllowedError`, as `redeemLink` does. Show the address, so a person who got a link from an
attacker sees whose account it signs in to.

`redeemLink` answers like `verifyCode`: `signed_in`, `second_factor_required`,
`second_factor_unavailable`, or `{ status: "failed", reason: "invalid" | "expired" }`. A link
works once. The session records an `email_otp` step-up, as after a code. A disabled account, or
an unknown address when no account may be created, answers `failed` with reason `invalid`.

The device that calls `redeemLink` gets the session. A link opened on another device signs in
that device, not the one that asked for it: identkit has no mode that signs in the waiting
device (see "Not built").

Mail scanners: a scanner that only fetches the page changes nothing. A scanner that runs scripts
and clicks the button redeems the link, and the scanner's client gets a live session for the
account, or a pending second-factor step if the account has one, as with an invitation. The
person then requests a new link.

Rules that differ from codes:

- The client lock and the address count apply to codes only. A code can be guessed, a 256-bit
  link cannot, and a lock on links would let anyone who types wrong codes for an address also
  block its links. `accounts.unlock` has nothing to reset for links.
- The resend cooldown is shared: one sign-in mail per address, client and cooldown, code or link.
  A new link ends the earlier open link of the address and client, and a new code the earlier
  code. A link does not end a code and a code does not end a link, so after a cooldown both can
  be open; each works once.
- `sendLimits.perClient`, `perAddress` and `perAddressClient` count codes and links together.
- The recipient policy `signInMailRecipients` applies to links as to codes.
- A wrong secret writes nothing, so someone who knows a link id (the `flowId` of its audit
  events) cannot end the link. Limit the `redeemLink` route in your HTTP layer like every verify
  route.

Device apps: pass the session token from `redeemLink` to `devices.create`. With
`endSourceSession` (the default) that call ends the interactive session.

A disabled account cannot redeem a link. `sessions.revokeAll` does not end open links: a link
lives at most `signInLinks.ttlSeconds` and goes to the account's mailbox, and whoever controls
the mailbox can request a new one anyway.

Rolling deploy: a release without sign-in links fails a request that reads a link row. Deploy
this release to every instance before you set `signInLinks`.

## Invitations

`identkit.invitations` invites a person by e-mail. identkit stores the invitation, mails its link
through `mail.sendInvitation`, and creates the account when the person accepts. An invited person
has no account before that: the invitation is the only state.

```ts
const identkit = createIdentkit({
  ...options, // a store with invitations: the memory, PostgreSQL and D1 stores have it
  invitations: { existingAccounts: "sign_in_required", onAccepted: grantMembership },
  mail: {
    ...mailSender,
    sendInvitation: (message) => mailInvitation(message),
  },
});

// Route "invite": an administrator, or a member you allow to invite.
const created = await identkit.invitations.create({
  email: "person@example.org",
  displayName: "Person", // optional, shown in the mail and on the accept page
  ref: teamId, // optional: your own grouping, for example a team
  limitKey: inviterId, // optional: your id of the inviter, for the per-inviter limit
});
```

`createIdentkit` throws `NotConfiguredError("store.invitations")` for a store without
`invitations`, `NotConfiguredError("mail.sendInvitation")` for a sender without the method, and
`InvalidArgumentError` for invalid options. Without the option, every `identkit.invitations` call
throws `NotConfiguredError`.

- `invitations.ttlSeconds`: lifetime of an invitation and of each resent link. Default 7 days,
  bounds 1 hour to 30 days. Assumption.
- `invitations.existingAccounts`: `refuse` (default) or `sign_in_required`; see below.
- `invitations.resendCooldownSeconds`: seconds between two mails of one invitation. Default 60,
  bounds 1 to 3600. Assumption.
- `invitations.retentionDays`: `purge` deletes invitations accepted, ended or expired this many
  days ago. Default 30, bounds 1 to 3650. Assumption.
- `invitations.onAccepted`: optional hook; without it, read `invitations.get`.

`create` answers `created`, `account_exists` (with `existingAccounts: "refuse"` and an account
for the address), `already_open` (an open invitation for this address and `ref` exists; use
`resend`) or `rate_limited`. If the mail throws, the call throws and the invitation stays open;
`resend` sends it after the cooldown. If the open invitation of the address changes twice during
the call, it throws `InvitationChangedError` (code `invitation_changed`) and creates nothing;
call `create` again. The failed call still counts against the invitation limits.

`existingAccounts` decides only what `create` does with an address that has an account:
`refuse` answers `account_exists`; `sign_in_required` creates the invitation, and its `accept`
answers `sign_in_required`.

If people who are not administrators can invite, set `existingAccounts: "sign_in_required"`.
Every address then takes the same path: an invitation and a mail. With `refuse`, the invite form
tells the inviter who has an account. Mapping `account_exists` to the `created` answer hides the
status but not the time: `account_exists` stores nothing and sends no mail, so it answers
faster.

Route pattern for the link:

1. Your sender puts the token into the URL fragment (`https://app.example/invitation#<token>`).
   The page removes it with `history.replaceState`, is served with `Referrer-Policy:
   no-referrer`, and may call `invitations.inspect(token)` to show who is invited and when the
   invitation ends. `inspect` reads only. Its `invitationId` is for display and support: no call
   accepts an invitation by its id.
2. A button sends the token in a POST body to your route, which calls
   `invitations.accept({ token })`. Never accept on the GET and never submit automatically.

`accept` handles the invitation of this token and only that one:

- No account for the address: identkit creates the account, marks the invitation accepted,
  records `invitation.accepted`, runs `onAccepted`, and then signs the person in (`signed_in`,
  `second_factor_required` or `second_factor_unavailable`). The session records no step-up. If
  the policy does not allow `email_otp`, it answers `accepted` without a session; onboard the
  account with a passkey enrollment token.
- An active account holds the address: identkit writes nothing and answers
  `sign_in_required`. Keep the token, sign the person in as usual, then accept with
  `acceptForSession`.
- A disabled account: the invitation ends, and the answer is `failed` with reason `invalid`.
- A wrong, used or ended token answers `failed` with reason `invalid`; an expired one `expired`.
  A second submit of the same token answers `invalid`; the person then signs in.

`acceptForSession({ sessionToken, token })` accepts for a signed-in person whose account holds
the invitation's address. It creates no session. It answers `accepted` (also for a second
submit by the same account), `no_session` (no live interactive session, or the account is not
active), or `failed` (`invalid` for a wrong token or another address, `expired`).

The consent step is yours:

- Keep the invitation token from the URL fragment across the sign-in, and never accept an
  invitation from an id in a URL or a query parameter. Store the token in `localStorage` with an
  expiry (delete it after use or at the invitation's `expiresAt`), or in server-side state of the
  not-yet-signed-in visit. `sessionStorage` is not enough: a sign-in link opens a new tab.
- After the sign-in, show the invitation again (who invites, to what) and call
  `acceptForSession` only when the person clicks to accept. Never call it automatically after a
  sign-in: that undoes the consent step. A person who is already signed in when they open the
  invitation link accepts on the same page, with `acceptForSession`.
- Call `acceptForSession` only from a POST route with your CSRF protection: it acts on the
  session of the browser that sends it.

`onAccepted({ invitation, account, accountCreated })` runs once per invitation, in the call that
won, after the event `invitation.accepted`. It runs before the sign-in, so a role it grants
counts in `isPrivilegedAccount`. If it throws, the call throws `InvitationHookError` (code
`invitation_hook_failed`, with `accountId`, `invitationId` and `cause`). Any other error after the
accept is stored reaches the caller unchanged. In every case the account and the acceptance stand
and the call returns no session. What ran depends on where the error came from:

- The audit sink refused `account.created` or `invitation.accepted`: `onAccepted` did not run.
  Run your logic from `invitations.get(id)`.
- `onAccepted` threw: run your logic again from `invitations.get(id)`.
- The policy source or the sign-in of the new account failed (`accept` only): `onAccepted` ran.
  Ask the person to sign in. A retry of `accept` answers `failed`.

An account is created at the first e-mail sign-in (code or link) if `createAccountOnFirstSignIn`
is true or the address has an open invitation. The sign-in accepts no invitation: the person
accepts each one with its link or with `invitations.acceptForSession`.

Why `accept` writes nothing for an existing account: an invitation lives for days, and a mail
scanner that runs scripts may click the button. A session or an acceptance from that click would
make the invitation a multi-day credential. For an address without an account, a scanner that
opens the invitation and clicks the button creates the account and accepts the invitation; the
session goes to the scanner's client, as with a sign-in link. The invitation then has the effect
the inviter asked for. The person signs in with a code or a link.

Administration: `resend(invitationId, { limitKey? })` mails a new link with a new lifetime; the
old link stops working. It answers `sent`, `not_open`, `cooldown` or `rate_limited`. `revoke`,
`get`, `list({ ref?, email?, includeEnded?, limit? })` and `purge({ limit? })` complete the set.
When an inviter loses the right to invite, revoke the open invitations you created for them
(keep the invitation ids by inviter).

Send limits for invitation mails (`create` and `resend`), in the option `sendLimits`. Each is a
fixed window like `perClient`; `null` turns it off. The values are assumptions.

| Option                   | Default        | Applies to                              |
| ------------------------ | -------------- | --------------------------------------- |
| `invitationsPerLimitKey` | 50 per 3600 s  | calls that pass a `limitKey`            |
| `invitationsPerRef`      | 200 per 3600 s | invitations with a `ref`                |
| `invitationsCap`         | `null` (off)   | every invitation mail of the deployment |

The limits count before the account read and before the invitation is stored, so an
`account_exists` or `already_open` answer uses budget too, and the limit also caps probing for
accounts. They need the store member `windowCounts`, as `perClient` does.

## External sign-in (OpenID Connect)

identkit signs people in through an external OpenID Connect provider with the authorization code
flow, PKCE (S256), `state` and `nonce`. It is a client only: it issues no tokens, and it keeps no
provider tokens (no refresh token, no access token for APIs).

Before you turn on the option `oidc`, deploy this release to every instance and finish any
gradual deployment. An earlier release cannot read a session whose method is `oidc` and fails
it; a rollback after the first OIDC sign-in fails those sessions too (see Storage).

```ts
import { createJwksCache, googleProvider, microsoftProvider } from "identkit";

// Module scope: on Workers the keys then survive between requests of one isolate.
const jwksCache = createJwksCache();

const identkit = createIdentkit({
  ...options, // config with the `oidc` section, a sealer, a store with links
  policy: { ...policy, signInMethods: ["email_otp", "passkey", "oidc"] },
  oidc: {
    providers: [
      microsoftProvider({
        clientId,
        clientSecret,
        redirectUri: "https://app.example/auth/callback",
      }),
      googleProvider({
        clientId: gId,
        clientSecret: gSecret,
        redirectUri: "https://app.example/auth/callback",
      }),
    ],
    jwksCache,
  },
});

// Route "sign in with Microsoft"
const { authorizationUrl, transaction } = await identkit.oidc.begin({ provider: "microsoft" });
setCookie("__Host-oidc", transaction, {
  httpOnly: true,
  secure: true,
  sameSite: "Lax",
  maxAge: 600,
});
redirect(authorizationUrl);

// Route "callback"
const result = await identkit.oidc.finish({
  transaction: cookie("__Host-oidc"),
  params: new URL(request.url).searchParams,
});
// Single use: clear the transaction cookie after every finish, success or failure.
deleteCookie("__Host-oidc");
if (result.status === "signed_in") setSessionCookie(result.token);
```

Providers:

- `microsoftProvider({ clientId, clientSecret, redirectUri, tenant?, allowedTenants?, upnAsAddress?,
  allowGuests?, prompt? })`:
  Microsoft identity platform v2.0. `tenant` is `common` (default), `organizations`,
  `consumers` or a tenant id. Scopes `openid email profile`, `prompt=select_account` by default.
  The multi-tenant endpoints sign tokens for every tenant, so identkit checks that `iss` is
  `https://login.microsoftonline.com/{tid}/v2.0` for the token's own `tid`. `allowedTenants`
  limits sign-in to those tenant ids. `allowGuests` (default false) lets a guest, and a subject
  whose `idp` identkit cannot classify, bind by address, but never a personal account; see the
  binding rules.
- `googleProvider(options)`: `options` has `clientId`, `clientSecret`, `redirectUri` and the
  optional `hostedDomains`, `trustUnhostedVerifiedEmail` and `prompt`. Issuer
  `https://accounts.google.com` (also accepted without `https://`, as Google documents).
  `hostedDomains` limits sign-in to those Workspace domains (`hd` claim). A first sign-in binds
  only an address that Google hosts (see binding rule 4). `trustUnhostedVerifiedEmail` (default
  false) also binds a verified address that Google does not host. Risk: a former holder of such
  a mailbox, who still has a Google account with that address, can then sign in to the identkit
  account of its current owner.
- `oidcProvider({ id, issuer, authorizationEndpoint, tokenEndpoint, jwksUri, clientId, clientSecret,
  redirectUri, scopes?, tokenEndpointAuthMethod?, algorithms?, prompt? })`:
  any other provider. No discovery request: you give the endpoints. `iss` must equal `issuer`.
- The client secret is not a property of the returned object; identkit sends it only to the
  token endpoint. Endpoints and the redirect URI must be https (plain http only for localhost).
  identkit follows no redirect from a provider endpoint: a redirect fails the request, so the
  secret never goes to a redirect target.
- Every factory takes `extraAudiences` (default none): audiences besides the client id that you
  trust in an ID token. A token with any other audience is refused.

The flow:

- `begin` returns the authorization URL and `transaction`: state, nonce and PKCE verifier, sealed
  with your `SecretSealer` (AES-256-GCM, its own context). identkit stores nothing at `begin`.
  Keep `transaction` in a short-lived cookie (`__Host-` prefix, `HttpOnly`, `Secure`,
  `SameSite=Lax`, since the callback is a top-level GET from the provider). The cookie binds the
  flow to the browser that started it: a callback with another flow's `state` fails
  (`state_mismatch`) before any request to the provider.
- identkit keeps no state per flow, so it cannot make `transaction` single use: within its
  lifetime it opens again for another code from the same authorization URL. So clear the cookie
  after `finish`, whatever the result. Serve the callback route with `Referrer-Policy:
  no-referrer`, and never redirect from it to a value from the query: a code that leaks from the
  callback URL (Referer header, logs, an open redirect) could otherwise complete a flow that an
  attacker started (RFC 9700, section 4.5.3). PKCE and the nonce do not help there, because the
  attacker started that flow.
- `finish` opens the transaction, checks its lifetime and `state`, exchanges the code with the
  verifier (client secret by `client_secret_post` for the presets, `client_secret_basic` by
  default for `oidcProvider`), and verifies the ID token: signature with the provider's keys
  (RS256 with at least 2048 bits; ES256 for `oidcProvider` if listed in `algorithms`; never
  `none` or HMAC; a token with `crit` is refused; keys come only from the configured JWKS URI),
  `iss`, `aud` contains the client id and no audience outside `extraAudiences`, `azp` is the
  client id when present and required with several audiences, `exp`, `nbf` and `iat` with
  `clockSkewSeconds`, and `nonce`. An RSA key must have at least 2048 bits and the exponent 65537.
  Provider responses are limited in bytes.
- Keys are cached per JWKS URI for `jwksCacheSeconds`. A token with an unknown key id causes one
  more fetch, at most one per `jwksRefetchIntervalSeconds`. Concurrent fetches are shared. So one
  `finish` makes at most two outgoing requests (token and keys), and one with a warm cache. Pass
  one `createJwksCache()` from module scope; without it each identkit instance has its own cache,
  which on Workers means one per request.
- Results: `signed_in` (with `accountCreated` and `linkCreated`), `second_factor_required`,
  `second_factor_unavailable`, `refused` with a reason (`organization_not_allowed`,
  `consumer_tenant`, `guest_account`, `unclassified_idp`, `unverified_address`,
  `unhosted_address`, `no_account`, `account_disabled`, `account_has_link`, `refused_by_hook`) or
  `failed` with a reason (`invalid_transaction`, `transaction_expired`, `state_mismatch`,
  `provider_error` with the provider's `error` code if it is a plain word, `missing_code`,
  `token_request_failed`, `keys_unavailable`, `invalid_id_token`). Only the person who completed
  the provider's sign-in sees a refusal, and it names only their own address's state, so identkit
  returns the reason.
- Behaviour change: `unclassified_idp` is new. A Microsoft guest whose `idp` is not exactly a
  Microsoft STS URI and not `google.com`, `facebook.com`, `mail` or `ExternalAzureAD` (for example a
  SAML/WS-Fed guest) was refused with `guest_account` before and now gets `unclassified_idp`. A
  guest with `acct` 1, the STS URI of another tenant, or one of those four values keeps
  `guest_account`. An exhaustive `switch` over `OidcRefusal` needs the new case. Three more changes:
  `acct` 0 with such an unknown `idp` form now binds by `email` with `xms_edov` true without
  `allowGuests` (before: `guest_account`). An `idp` of `Microsoft account` now refuses with
  `consumer_tenant`, also with `allowGuests: true` (before: it bound by `email` with `allowGuests`).
  And spellings of the own tenant's STS URI that identkit accepted before (for example without the
  trailing slash, without `/v2.0`, or with an upper-case host) were members and are now
  unclassified: without `acct` 0 or `allowGuests` they are refused with `unclassified_idp`, and they
  never bind by `preferred_username`.

Links, never the address:

- identkit links an account to a subject at the provider, never to the address: Microsoft by
  tenant id and object id (`tid`, `oid`), Google by `sub`, other providers by issuer and `sub`. A
  subject belongs to at most one account (unique link key). A known subject signs in to its
  account, whatever its token says about the address. A disabled account is refused.
- `linksPerAccount` (option, default `one`): an account holds at most one link, so an account
  linked to one provider cannot sign in with another, and a second subject with the same address
  (for example a guest account or a re-created user) does not bind. `any` allows several.

First binding (no link for the subject yet), in this order:

1. `allowedTenants`, a tenant authority, or `hostedDomains` refuse other organizations
   (`organization_not_allowed`), for every sign-in, linked or not.
2. Microsoft personal accounts never bind (`consumer_tenant`), also with `allowGuests: true`: a
   token of the consumer tenant (`9188040d-6c67-4c5b-b112-36a304b66dad`), and a personal account
   invited as a guest into a work tenant (`idp` is `live.com`, a host under `live.com`,
   `Microsoft account`, or an STS URI of the consumer tenant). This is identkit's requirement,
   not a claim that Microsoft leaves their address unchecked: a personal account belongs to no
   organization's tenant, so no tenant administrator has verified the domain of its address, which
   is what `xms_edov` reports for a work account. A link you import for one still signs in.
3. Microsoft guests never bind by default (`guest_account`): a user who is homed in another
   tenant or at another identity provider and signs in to your authority tenant (relevant with a
   tenant id as `tenant`). identkit classifies the subject in this order, after rule 2:
   1. The optional claim `acct` is 1 (number or string): a guest. Microsoft's optional claims
      reference: "If the user is a member of the tenant, the value is `0`. If they're a guest,
      the value is `1`." Other values than 0 and 1 are ignored.
   2. `idp` is exactly the STS URI of another tenant, or `google.com`, `facebook.com`, `mail` or
      `ExternalAzureAD` (trimmed, case ignored; Microsoft lists these as the Identities of
      Google, Facebook, email one-time-passcode and other-tenant users, and identkit infers that
      `idp` carries the same value): a guest, also with `acct` 0.
   3. `idp` is absent or equal to `iss` (Microsoft documents `idp` as equal to the issuer except
      for users from another tenant), or exactly the STS URI of the token's own tenant: a member.
   4. Any other `idp`: unclassified. Without `acct` 0 the first binding is refused with
      `unclassified_idp`, so an unknown form still fails closed, but you can tell it apart from a
      recognised guest. With `acct` 0 the subject binds only by `email` with `xms_edov` true, never
      by `preferred_username`.

   An STS URI is exactly `https://sts.windows.net/{tenant id}/` or
   `https://login.microsoftonline.com/{tenant id}/v2.0`. Only the tenant id compares without
   regard to case. Any other spelling (a port, userinfo, another case of the host, a query, extra
   path segments) is unclassified.

   Why `acct` 0 admits only an unclassified `idp`, and only by `xms_edov`: Microsoft also gives
   userType Member to "external members", B2B users homed in another tenant or at another
   identity provider whom an administrator switched to Member (for example by cross-tenant sync).
   Microsoft does not document how `acct` is computed; identkit's reading is that it follows
   userType, so an external member can carry `acct` 0. So `acct` 0 never overrides a positive
   guest signal, and it never makes `preferred_username` an address. Microsoft documents that
   SAML/WS-Fed accounts have no verified domain (`xms_edov`), so such an account stays refused.

   With `allowGuests: true` a guest or an unclassified subject (except a personal account, see
   rule 2) binds by `email` with `xms_edov` true, never by `preferred_username`. A link you import
   for one still signs in.
   Limit: Microsoft does not document the `idp` value for a member of a federated domain (a
   tenant domain that signs in at AD FS or another identity provider). If Entra puts the
   federation provider there, such a member is unclassified, and without `acct` its first
   binding is refused with `unclassified_idp`. You can tell: the person gets `refused` with
   `unclassified_idp`, and the audit sink records `oidc.binding_refused` with that reason. Ways
   out:
   - Add both optional claims `acct` and `xms_edov` (with `email`) to the ID token. In the
     Microsoft Entra admin center, open the app registration, then Manage, Token configuration,
     Add optional claim, token type ID, and select `acct`, `email` and `xms_edov`. In the manifest
     these are entries such as `{ "name": "acct" }` under `optionalClaims.idToken`. By Microsoft's
     member/guest definition a member of a federated domain is a member of the tenant, so
     identkit expects `acct` 0 for it; this is not a documented `idp` or `acct` value for
     federated domains. Its address is on a domain verified in your tenant, so `xms_edov` should
     be true and it binds by `email`.
   - Import a link for the person (`oidc.importLink`; a linked subject signs in).
   - Set `allowGuests: true`, which also lets real guests bind by a verified address.

   Limit: if a tenant administrator could configure a SAML/WS-Fed identity provider whose Issuer
   URI equals the tenant's own issuer or STS URI, and its users' `idp` carried that URI, identkit
   would classify them as members, which with `upnAsAddress` bind by `preferred_username`
   (Microsoft does not document that Entra allows such an Issuer URI).

4. The address must be verified by the provider (`unverified_address` otherwise): Google and
   other providers by `email_verified` true. For Google, the address must also be one that
   Google hosts (`unhosted_address` otherwise): it ends in `@gmail.com` (case ignored), or the
   token has an `hd` claim equal to the address's domain (case ignored; a Google Workspace
   account). Google's guide
   (https://developers.google.com/identity/gsi/web/guides/verify-google-id-token) names as
   authoritative: "`email` has a `@gmail.com` suffix, this is a Gmail account" and
   "`email_verified` is true and `hd` is set, this is a Google Workspace account". It adds: "When
   `email` does not contain a `@gmail.com` suffix and `hd` is absent, Google is not
   authoritative", and `email_verified` "can also be true as Google initially verified the
   user". So a former holder of a third-party mailbox could still carry a verified address.
   identkit is stricter than Google's rule: `hd` must equal the address's domain, so that a
   Workspace account binds only addresses of its own domain. `googlemail.com` does not count,
   because Google does not name it there. identkit has no flow to link Google to an account
   that is signed in, so a person with an unhosted address signs in with an e-mail code
   instead; Google sign-in works for them only through a link you import with
   `oidc.importLink`. `trustUnhostedVerifiedEmail: true` turns this check off; `email_verified`
   stays required. Limit, from the stricter rule: a Workspace user whose address is on another
   domain than `hd` (for example a secondary domain, if Google reports the primary domain in
   `hd`) is refused too. For `oidcProvider`, identkit cannot tell which addresses the provider
   is authoritative for: it trusts `email_verified`, so use such a provider only if it verifies
   addresses for you, or refuse others in `mayBind`. Microsoft by `email` with the optional claim
   `xms_edov` true (add the optional claims `email` and `xms_edov` to the app registration). With
   `upnAsAddress: true`, Microsoft also binds a member by `preferred_username` when `xms_edov` is
   missing (never a guest, an unclassified subject, or one that only `acct` 0 admits, see rule 3).
   Entra accepts as a user principal name suffix only a domain verified in the tenant, but
   Microsoft documents `preferred_username` as mutable and not meant for authorization, so this
   is your decision; it stays off by default. The address must also stay the same under
   identkit's normalization except for ASCII case: an address that NFC or Unicode lowercase
   would change (for example the Kelvin sign, which lowercases to `k`) does not bind,
   because it could turn into another account's address. An address with non-ASCII characters
   (in the local part or the domain) does not bind either: identkit's address check accepts only
   ASCII addresses.
5. The account of that address. If there is none, identkit creates one if the policy's
   `createAccountOnFirstSignIn` is true, as for e-mail codes, else `no_account`. A disabled
   account is refused. With `linksPerAccount: "one"`, an account that has a link is refused
   (`account_has_link`).
6. `mayBind(request)` (option): your own rule, for example refused subjects or a rebind window
   after an administrative reset. It gets the provider, kind, issuer, subject, tenant id, the
   address and the account (or null). It runs last and can only refuse (`refused_by_hook`). It
   must return a boolean; anything else fails the sign-in. It is not called for a subject that has
   a link.

Concurrent first sign-ins of one subject leave one link; each signs in to the linked account.

Session: the session records `oidc` as its method and has no step-up: identkit cannot vouch for
what the provider checked. The second-factor rule of e-mail codes applies (policy `secondFactor`
and `isPrivilegedAccount`). Require a step-up with your own methods before sensitive actions.

Migration from your own provider sign-in:

- `oidc.importLink(input)` records the link of an existing account, so the person signs in to
  the same account. `input` is `{ accountId, provider: "microsoft", tenantId, objectId }`,
  `{ accountId, provider: "google", subject }` or
  `{ accountId, provider: "oidc", issuer, subject }`. It is idempotent:
  `imported`, `already_linked`, `linked_elsewhere` (the subject belongs to another account),
  `account_has_link` (with `linksPerAccount: "one"`), `no_account` or `account_disabled` (the
  account is not active; nothing is stored). It throws `InvalidArgumentError` if no configured
  provider signs in the link: none of its kind, or for `oidc` none with its issuer. Run it before
  you switch the sign-in over. It trusts its caller: it does not ask `mayBind` and does not apply
  a provider's tenant or domain rules (`tenant`, `allowedTenants`, `hostedDomains`), so a link
  that these rules refuse at the token check never signs in. A link of an account that you
  disable later stays and signs in again once you enable the account, like a link bound at sign-in.
- `oidc.removeLink(accountId, linkId)` removes a link and revokes every session of the account.
  The subject can then bind again by its address, so use `mayBind` if a reset must not allow
  that at once.

## Personal API tokens

A personal API token lets a script or another service act for an account without a session. The
owner creates it, sees it once, and sends it as a bearer token. identkit checks it; your code
decides what its scopes allow.

```ts
const identkit = createIdentkit({
  ...options, // a store with apiTokens: the memory, PostgreSQL and D1 stores have it
  apiTokens: { prefix: "pat_", allowedScopes: ["items:read", "items:write"] },
});

// Route "create token": the person is signed in, with a fresh step-up.
const created = await identkit.apiTokens.create({
  accountId: session.accountId,
  name: "deploy script",
  scopes: ["items:read"],
  expiresInDays: 30,
});
if (created.status === "created") showOnce(created.token);

// Every API request
const result = await identkit.apiTokens.verify(
  parseBearerToken(request.headers.get("authorization")) ?? "",
);
if (result.status !== "valid") return new Response(null, { status: 401 });
// result.accountId, result.tokenId, result.scopes
```

Without the option `apiTokens`, every `identkit.apiTokens` call throws `NotConfiguredError`.
`createIdentkit` throws `NotConfiguredError` if the store has no `apiTokens`, and
`InvalidArgumentError` for an invalid option.

Options (configurable; the defaults are design choices, not values from a standard):

| Option                      | Default       | Bounds                                                       |
| --------------------------- | ------------- | ------------------------------------------------------------ |
| `prefix`                    | required      | a letter, then letters, digits or `_`; at most 32 characters |
| `allowedScopes`             | required      | 1 or more, no repeats; each 1 to 128 visible ASCII, no space |
| `allowedExpiryDays`         | `[7, 30, 90]` | 1 or more, no repeats; each 1 to 3650                        |
| `maxActiveTokensPerAccount` | 5             | 1 to 1000                                                    |
| `lastUsedIntervalSeconds`   | 3600          | 0 to 86400                                                   |
| `acceptLegacyDigests`       | `false`       | see "Import"                                                 |
| `onAuditError`              | none          | a function; see "Audit and errors"                           |

The token:

- A token is the prefix and 43 base64url characters from 32 random bytes (256 bits). The whole
  token matches `^<prefix>[A-Za-z0-9_-]{43}$`. Choose a distinct prefix, so that secret scanners
  can find a leaked token.
- `create` returns the token once. The store keeps only its HMAC (the `SecretHasher`, purpose
  `api-token`), never the token. No result, error or audit event after `create` holds the token
  or its digest.
- `parseBearerToken(header)` returns the token of an `Authorization: Bearer <token>` header, or
  null. It does not check the format; `verify` does.

Rules:

- `create` takes a name (1 to 64 characters; no control characters, no format characters such as
  bidi controls and zero-width characters, no lone surrogates and no line or paragraph
  separators, so a list shows the name as it reads; and not blank: at least one character other
  than white space, U+00A0 and the invisible fillers U+034F, U+115F, U+1160, U+2800, U+3164 and
  U+FFA0), scopes (a non-empty set from
  `allowedScopes`, stored in the given order) and `expiresInDays` (one of `allowedExpiryDays`).
  Invalid input throws `InvalidArgumentError`. It returns `limit_reached` if the account has
  `maxActiveTokensPerAccount` active tokens (not revoked and not expired). Every store enforces
  the limit atomically: parallel creates never leave more active tokens.
- `verify` refuses a value that is not a string of the configured format (`malformed`) before
  any digest or read. Then it makes one indexed read by digest, which also returns the status
  of the account, and compares the stored digest again in constant time. It refuses `unknown`,
  `revoked`, `expired` (at `expiresAt` and after) and `account_disabled`. If more than one stored
  token matches (one token imported twice, see "Import"), it refuses `ambiguous`, whatever the
  state, account or scopes of the copies: it never picks one. It looks for the legacy digest of
  the token also when `acceptLegacyDigests` is off, so a second copy refuses the token in either
  setting; a legacy copy alone verifies only while the option is on.
- `verify` returns the account id, the token id, `expiresAt` and the stored scopes that
  `allowedScopes` still lists, in stored order. If you remove a scope from `allowedScopes`,
  tokens lose it at once (fewer rights, never more). A token with no listed scope left is
  refused (`no_allowed_scope`). `list` shows the scopes as stored.
- Scopes are opaque strings: identkit gives them no meaning. Check them in your code on every
  request. If an agent acts for a person with narrower rights, intersect the token's scopes with
  that grant before you act.
- `verify` writes `lastUsedAt` at most once per `lastUsedIntervalSeconds`, with a conditional
  write, and records `api_token.used` only then. So a verify is one read and at most one write.
  Of concurrent verifies, one writes.
- A revocation takes effect for every verify that starts after it. identkit does not delete rows:
  `list` shows tokens that are not revoked, expired ones included.
- Measured with `pnpm check:workerd` on 2026-11-27 (memory store, so without database time):
  `apiTokens.verify` takes 0.0102 ms wall time per call in workerd and 0.0335 ms CPU time per call
  on Node; `sessions.validate` took 0.0105 ms and 0.0291 ms in the same run. Every verify computes
  the keyed HMAC and the unkeyed SHA-256 of the token (to find a legacy copy, see "Import"); the
  figures include both. Workers Free allows 10 ms
  CPU time per HTTP request (Cloudflare,
  [Workers limits](https://developers.cloudflare.com/workers/platform/limits/), read 2026-11-27).

Accounts and sessions:

- `accounts.disable` revokes every token of the account (reason `account_disabled`), also when
  the option `apiTokens` is not set, if the store has `apiTokens`. And `verify` refuses a token
  whose account is not active. `create` and `import` read the account status again after the
  insert and delete the new token if the account is no longer active (`account_disabled`), so a
  parallel disable leaves no token that a later re-enable brings back. If that read throws,
  its error goes up and the token stands until `accounts.disable` runs again. If the delete
  throws, they revoke the token as best effort and the delete's error goes up. If the
  revocation fails too, the token stands until `accounts.disable` runs again.
  If the token revocation throws (for example on a schema without the token table),
  `accounts.disable` still revokes the sessions, offers its events to the sink and runs
  `onAllSessionsRevoked`. The error that goes up, in this order:
  - If the session revocation throws, its error goes up. The hook has not run, and the token
    store's error is dropped.
  - Else, if the hook throws, its `AllSessionsRevokedHookError` goes up. If the token
    revocation failed too, the error carries the store's error as `tokenRevocationError`, and
    its message says to call `accounts.disable` again and includes the store error's message.
    An `Error` in that field serializes to `{}` in JSON, so log the message.
  - Else, if the sink refused an event, the sink's error goes up unchanged, and the token
    store's error is dropped.
  - Else the token store's error goes up.

  A failed hook leaves your application's sessions live, and a refused event is lost for good.
  The tokens stay unusable while the account is disabled, but they are not revoked. So after
  any error from `accounts.disable`, call it again until it succeeds. Until then the account's
  API tokens may not be revoked, and enabling the account again directly in the store brings
  them back. The retry repeats every step: it reports a token store error that persists,
  revokes the remaining tokens, records their `api_token.revoked` events and runs the hook
  again. It does not record `account.disabled` or `session.revoked` again, also not when the
  sink refused them the first time.

- Tokens are separate from sessions. `sessions.revokeAll`, a passkey or TOTP change and
  `oidc.removeLink` do not revoke tokens (except a passkey or TOTP cleanup that disables the
  account, see "Passkeys" and "TOTP"), and `onAllSessionsRevoked` is not called for tokens.
  Call `apiTokens.revokeAll(accountId)` where a sign-out everywhere must also end tokens, for
  example after an account takeover.
- Every call except `verify` takes a bare account id and trusts its caller. Check the person
  first: a session, and a fresh step-up for `create`.

Audit and errors:

- `api_token.created` and `api_token.imported` (with `tokenId` and `scopes`; the import also with
  `method`, the digest algorithm), `api_token.revoked` (with `reason`: `revoked`, `revoked_all`
  or `account_disabled`) and `api_token.used`.
- If the sink refuses the event of `create` or `import`, identkit deletes the new token and throws
  `OperationRolledBackError` (`hookFailed` false): nothing took effect. If that delete fails, the
  store's error goes up and the token stands; a created token is then unusable, because its
  plaintext was never returned, and it counts against the limit until you revoke it. An imported
  token is different: its holder already has the plaintext, so the token verifies at once, and
  no `api_token.imported` record exists. A retry of the import returns `already_imported` and
  records nothing. So after such an error, either revoke the token (`list` shows it with
  `source: "import"`; its owner then needs a new one), or keep it and record the import in your
  own log.
- If the sink refuses `api_token.revoked`, the revocation stands and the sink's error goes up.
  `revokeAll` and `accounts.disable` offer every event to the sink before the first error goes
  up.
- `api_token.used` is the one exception to the sink contract (see "Audit events"): it is best
  effort. If the sink refuses it, `verify` still returns `valid`, and identkit passes the error and
  the event to the option `onAuditError(error, event)`; without the option the error is dropped.
  `verify` awaits `onAuditError` and drops what it throws. The reason: the event is recorded on
  the path of every API request, and a sink outage must not fail every request that a token
  authenticates. The authentication decision does not depend on the event, and `lastUsedAt` is
  written before it, so the next verify in the interval records nothing; the refused event is
  lost. Report it from `onAuditError` if you need it.

Import:

- `import(input)` records a token from an earlier system, with `accountId`, `name`, `scopes`,
  `expiresAt` (in the future, at most the longest `allowedExpiryDays` from now), optional
  `createdAt` and `lastUsedAt` (neither in the future, and `lastUsedAt` not before a given
  `createdAt`; a future `lastUsedAt` would stop every `lastUsedAt` write and `api_token.used`
  event until that date), and exactly one of:
  - `token`: the plaintext in the configured format. identkit stores its HMAC, as for a new
    token. Prefer this form.
  - `sha256Digest`: the unkeyed SHA-256 hex digest of the whole token. identkit stores it as a
    legacy digest. This needs `acceptLegacyDigests: true`; without it, `import` throws
    `NotConfiguredError`.
- Results: `imported`, `already_imported` (idempotent), `revoked` (the account held it and it
  was revoked; it stays revoked), `digest_taken` (another account holds it), `expired`,
  `limit_reached`, `no_account` or `account_disabled`. Imports count against
  `maxActiveTokensPerAccount`; raise it for the migration if accounts hold more tokens.
- Imported tokens must have the configured format, or they never verify.
- `name` follows the rules of `create`. A source token whose name is blank after the check for
  blank characters (for example only spaces or Hangul fillers) fails to import with
  `InvalidArgumentError`; give it a name first.
- A legacy digest is weaker than the HMAC: whoever can read the table can test guesses offline
  without a key. With 256-bit random tokens that is no practical attack, but a token from an
  earlier system may have less entropy than its format suggests. Rotate legacy tokens out:
  `list` marks them `legacyDigest: true`; ask the owners to create new tokens, revoke the legacy
  ones after a deadline, then set `acceptLegacyDigests: false`. That stops every legacy token at
  once. identkit does not replace a legacy digest on use.
- A row verifies only with the digest of its own algorithm: a legacy row never matches the HMAC
  of a token, and a keyed row never matches its SHA-256.
- One token, one row. An import with `token` also looks for the legacy digest of that token (also
  when `acceptLegacyDigests` is off now), so it reports `already_imported`, `revoked` or
  `digest_taken` for a token that an earlier import stored as a legacy digest. A revoked copy
  keeps the token revoked. The other direction has a limit: an import with `sha256Digest` cannot
  find a keyed row of the same token, because the HMAC needs the plaintext. If you import one
  token in both forms in that order (or both at once), `verify` refuses it as `ambiguous`,
  whether `acceptLegacyDigests` is on or off, and revoking one copy does not change that: both
  rows stay. Import each token in one form only. A token stored twice stays unusable; its owner
  creates a new one. The two copies can sit on different accounts, and `list(accountId)` shows
  only the copies of that account (`legacyDigest: true` marks a legacy copy). To move a legacy
  token to the HMAC, the owner creates a new token; identkit does not replace a stored digest.

## OAuth authorization server (MCP clients)

`identkit.oauth` is an OAuth 2.1 authorization server for clients such as MCP clients: discovery
documents (RFC 8414, RFC 9728), dynamic client registration (RFC 7591), the authorization code
flow with PKCE (S256 only), refresh token rotation, revocation (RFC 7009) and the access token
check of your protected resource. identkit makes every decision that carries a security
property. Your code routes, reads bodies, renders the consent page and writes responses.

```ts
const identkit = createIdentkit({
  ...options, // a store with oauth (the built-in stores have it) and a sealer
  oauth: {
    issuer: "https://example.com",
    resources: ["https://example.com/mcp"],
    defaultScopes: ["mcp:read"],
    optInScopes: ["mcp:events"],
  },
});
const { oauth } = identkit;

// GET oauth.metadata.authorizationServerPath() and oauth.metadata.protectedResourcePath():
// answer with oauth.metadata.authorizationServer() and oauth.metadata.protectedResource().

// POST /oauth/register (cap the body size before you read it)
const registered = await oauth.register({ body: await readText(request, 8192), addressKey: ip });

// GET /oauth/authorize: sign the person in first, with this URL as the return target.
const begun = await oauth.authorize.begin({
  params: url.searchParams,
  accountId: session.accountId,
});
// "consent": render the page, with the ticket in a hidden field. Else render the error on your
// own page: never redirect it.
renderAuthorizePage(begun);

// POST /oauth/authorize (the consent form)
const decided = approved
  ? await oauth.authorize.approve({ ticket, accountId: session.accountId, optInScopes })
  : await oauth.authorize.deny({ ticket, accountId: session.accountId });
if (decided.status === "redirect") return Response.redirect(decided.location, 303);

// POST /oauth/token and POST /oauth/revoke
const form = new URLSearchParams(await request.text());
const result = await oauth.token({ form, authorization: request.headers.get("authorization") });
return Response.json(result.body, { status: result.httpStatus, headers: result.headers });

// Every request of the protected resource
const bearer = parseBearerToken(request.headers.get("authorization"));
const checked = await oauth.validateAccessToken(bearer ?? "", {
  resource: "https://example.com/mcp",
});
if (checked.status !== "valid") {
  const challenge = oauth.wwwAuthenticate({ tokenPresented: bearer !== null });
  return new Response(null, { status: 401, headers: { "WWW-Authenticate": challenge } });
}
// checked.accountId, checked.clientId, checked.grantId, checked.scopes
```

Without the option `oauth`, every `identkit.oauth` call throws `NotConfiguredError`.
`createIdentkit` throws `NotConfiguredError` if the store has no `oauth` or the option `sealer` is
missing, and `InvalidArgumentError` for an invalid option or a prefix that overlaps
`apiTokens.prefix`.

Routes (the endpoint paths are options; the well-known paths follow from `issuer` and
`resources`):

| Route                                      | Method    | Call                                                  |
| ------------------------------------------ | --------- | ----------------------------------------------------- |
| `metadata.authorizationServerPath()`       | GET       | `metadata.authorizationServer()`                      |
| `metadata.protectedResourcePath(resource)` | GET       | `metadata.protectedResource(resource)`                |
| `/oauth/register`                          | POST      | `register({ body, addressKey? })`                     |
| `/oauth/authorize`                         | GET, POST | `authorize.begin`, then `authorize.approve` or `deny` |
| `/oauth/token`                             | POST      | `token({ form, authorization })`                      |
| `/oauth/revoke`                            | POST      | `revoke({ form, authorization })`                     |

Endpoint calls return `{ httpStatus, body, headers }`. Write `body` as JSON (an empty body if it
is null) with that status and those headers. The headers hold `Cache-Control: no-store` and
`Pragma: no-cache` on every answer, `WWW-Authenticate: Basic realm="..."` on an
`invalid_client` after a Basic attempt, and `Retry-After` on a 429. Error bodies hold an RFC
error code and a fixed English `error_description`, never an echo of the input. identkit
suggests the status; you may change it.

Options (configurable; the defaults are design choices and common MCP client behaviour, not
values from a standard):

| Option                                | Default                                                                | Bounds and notes                                                                                                                                                  |
| ------------------------------------- | ---------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `issuer`                              | required                                                               | one static `https:` URL without query, fragment or trailing slash (`http:` only on `localhost` and `127.0.0.1`). Never derive it from a request (RFC 9207 mix-up) |
| `resources`                           | required                                                               | 1 to 8 URLs, same form as `issuer`. The first is the default `resource` of a request                                                                              |
| `resourceName`                        | none                                                                   | `resource_name` in the RFC 9728 document                                                                                                                          |
| `endpoints`                           | `/oauth/authorize`, `/oauth/token`, `/oauth/register`, `/oauth/revoke` | paths, or absolute URLs on the issuer's origin. `register: null` turns registration off                                                                           |
| `defaultScopes`                       | required                                                               | 1 or more; granted on every grant. RFC 6749 scope tokens: visible ASCII without space, `"` and `\`, at most 128                                                   |
| `optInScopes`                         | `[]`                                                                   | granted only if `approve` names them; none may be a default scope                                                                                                 |
| `accessTokenSeconds`                  | 3600                                                                   | 60 to 86400                                                                                                                                                       |
| `refreshTokenSeconds`                 | 2592000 (30 days)                                                      | 3600 to 31536000; capped at the grant's end                                                                                                                       |
| `grantSeconds`                        | 7776000 (90 days)                                                      | the absolute end of a grant; at least `refreshTokenSeconds`                                                                                                       |
| `codeSeconds`                         | 300                                                                    | 30 to 600                                                                                                                                                         |
| `consentSeconds`                      | 600                                                                    | 60 to 3600                                                                                                                                                        |
| `refreshRaceGraceSeconds`             | 30                                                                     | 0 to 120; 0 turns the grace off                                                                                                                                   |
| `maxGrantsPerAccount`                 | 10                                                                     | 1 to 1000; live grants of other clients than the one at hand                                                                                                      |
| `refreshTokens`                       | `"always"`                                                             | `"always"` (every client gets one, as common MCP clients expect) or `"if_registered"` (only clients whose `grant_types` has `refresh_token`)                      |
| `registration.maxPerDay`              | 1000                                                                   | per deployment and UTC day                                                                                                                                        |
| `registration.maxPerAddressPerDay`    | 30                                                                     | per `addressKey` and UTC day; skipped without `addressKey`                                                                                                        |
| `registration.maxBodyBytes`           | 8192                                                                   | 1024 to 65536 UTF-8 bytes                                                                                                                                         |
| `registration.maxRedirectUris`        | 5                                                                      | 1 to 20                                                                                                                                                           |
| `registration.maxRedirectUriLength`   | 512                                                                    | 64 to 2048                                                                                                                                                        |
| `registration.defaultAuthMethod`      | `client_secret_basic`                                                  | the RFC 7591 default; one of `allowedAuthMethods`                                                                                                                 |
| `registration.allowedAuthMethods`     | `none`, `client_secret_basic`, `client_secret_post`                    | 1 or more                                                                                                                                                         |
| `redirectUris.allowIpv6Loopback`      | `false`                                                                | accept `http://[::1]` redirect URIs                                                                                                                               |
| `redirectUris.allowPrivateUseSchemes` | `false`                                                                | accept RFC 8252 schemes such as `com.example.app:/cb`                                                                                                             |
| `clientRetention.unusedDays`          | 30                                                                     | 1 to 3650; see `purge`                                                                                                                                            |
| `clientRetention.idleDays`            | 180                                                                    | 1 to 3650; see `purge`                                                                                                                                            |
| `prefixes`                            | `ikc_`, `ikcs_`, `ikac_`, `ikat_`, `ikrt_`                             | client id, client secret, code, access token, refresh token; as `apiTokens.prefix`; distinct, none a prefix of another or of `apiTokens.prefix`                   |
| `admit`                               | none                                                                   | a policy that can refuse; see "Rules"                                                                                                                             |
| `legacy`                              | none                                                                   | see "Import and legacy tokens"                                                                                                                                    |
| `acceptLegacyClientSecrets`           | `false`                                                                | see "Import and legacy tokens"                                                                                                                                    |
| `onAuditError`                        | none                                                                   | receives a refused `oauth.token_refreshed`; see "Audit and errors"                                                                                                |
| `onStoreError`                        | none                                                                   | receives a failed best-effort store write; see "Audit and errors"                                                                                                 |
| `basicRealm`                          | the issuer's host                                                      | the realm of `WWW-Authenticate: Basic`                                                                                                                            |

Token formats. Every secret is an opaque random string with its own prefix. The store keeps only
its HMAC (the `SecretHasher`, under the purposes `oauth-client-secret`, `oauth-code`,
`oauth-access-token`, `oauth-refresh-ref` and `oauth-refresh-token`), never the secret:

- client id: `ikc_` and 22 base64url characters (16 bytes); not secret;
- client secret: `ikcs_` and 43 characters (32 bytes), for a confidential client; it never
  expires (`client_secret_expires_at: 0`);
- authorization code: `ikac_` and 43 characters;
- access token: `ikat_` and 43 characters, one store row per issued token;
- refresh token: `ikrt_`, a 22-character ref, `.` and a 43-character secret. The ref is fixed per
  grant and finds it in one read; the secret changes on every rotation.

The registration limits count in the store member `windowCounts`, in one window per UTC day,
with the keys `oauth:registrations` and `oauth:registrations:address:<digest>`. The limit per
address stores a keyed digest of `addressKey` (purpose `oauth-registration-address`), never the
value. No token is a JWT: a resource server must call
`validateAccessToken`, which also makes every revocation take effect at once. The hasher key
now protects these digests too; identkit does not support rotating it.

Rules:

- Raw input. `authorize.begin`, `token` and `revoke` take the raw parameters and the raw
  `Authorization` value; `register` takes the raw body text. Pass `URLSearchParams`: identkit then
  refuses a parameter sent twice (`invalid_request`). A record cannot show a repeat; its parser
  has picked one value already. `register` refuses a body over `maxBodyBytes`, but cap the read
  yourself before you buffer it: identkit cannot stop an upload it never sees.
- Registration. Redirect URIs must be absolute, without fragment or user info, `https:` (or
  `http:` on `localhost` and `127.0.0.1`, any port), with an ASCII host that equals its parsed
  form: Unicode hosts, punycode labels (`xn--`), percent-encoding in the host, upper case, dot
  segments and written-out default ports are refused. `grant_types` must hold
  `authorization_code` (and `refresh_token` at most), `response_types` must be `["code"]`.
  `client_name` loses control, format, bidi and separator characters and is cut at 100. The day
  limits count atomically; the 429 says `temporarily_unavailable`.
- Authorization. Errors never redirect: `begin` returns `invalid` for your own page (RFC 9700
  4.11.2). The request must name a registered redirect URI, or leave it out if the client has
  exactly one. A loopback registration accepts any port, never another host: `localhost` and
  `127.0.0.1` do not match each other. `code_challenge_method` must be `S256`. `resource`
  (RFC 8707) must be one of `resources`; without it the grant is for the first. The request's
  `scope` only marks opt-in scopes as requested (`requestedOptInScopes`); the consent decides.
  `approve` and `deny` redirect with `iss` (RFC 9207) and the `state` that was sent. A `state`
  over 1024 characters or with a control character is `invalid_request`. A request whose consent
  ticket would be over 8192 characters (many long opt-in scopes and a long redirect URI) is
  `invalid_request` at `begin`, so the person never approves a ticket that cannot open.
- The consent ticket is sealed with the sealer (context `identkit/oauth/consent/v1`, a NUL and
  the issuer) and bound to the account. A ticket of a server with another issuer does not open,
  also with the same sealer keys. It is the form's CSRF token too: an attacker can get one only
  for an own account.
  It is not single use; a second approve issues another code for the same client, which equals
  a second click. Tickets sealed with a key you remove from the sealer's `keys` fail as
  `invalid_ticket`, so remove an old key no earlier than `consentSeconds` after the switch.
- Code exchange. A code works once. The first attempt uses it up, also a failed one, so a wrong
  verifier burns it. A code that comes back after its exchange ends the grant it created
  (`code_reuse`, RFC 6749 4.1.2). The code is bound to its client, its redirect URI (required at
  the token endpoint if the authorization request named it, and equal when sent), its PKCE
  challenge and its resource. An account holds one grant per client: a new exchange replaces the
  earlier grant (`replaced`). `maxGrantsPerAccount` holds also under parallel exchanges.
- Client authentication. A confidential client sends its secret by Basic (form-encoded, RFC 6749
  2.3.1) or in the form (`client_secret_post`), whatever it registered; never both, and never
  none. A public client sends `client_id` in the form and no secret. A public client that sends a
  Basic header, also one with an empty password, is refused `invalid_client`. Every presented
  secret gets its digest before the client lookup, and the compare is constant time. Changing
  `registration.allowedAuthMethods` affects new registrations only.
- Refresh. A refresh rotates the refresh token and issues a new access token. The previous
  refresh token gets `invalid_grant` within `refreshRaceGraceSeconds` of the rotation and ends
  nothing (parallel refreshes of one client). Any other old token of the grant ends it
  (`refresh_reuse`, RFC 9700 4.14.2): it is a copy in other hands. A token of another client
  ends nothing. An expired grant or refresh token ends the grant. A disabled account or a refusal
  by `admit` refuses the refresh and keeps the grant. `scope` may narrow (a subset of the grant),
  never widen (`invalid_scope`); another `resource` is `invalid_target`.
- Revocation ends the grant of an access or refresh token of the calling client (all its tokens
  stop), and answers 200 whatever the token, once the client is authenticated. A token of
  another client ends nothing. A holder of a code or of any refresh token of a grant (also an
  old one) can end the grant: revocation by refresh token matches the ref, and a replayed code
  ends its grant.
- `validateAccessToken(token, { resource? })` is one indexed read with the grant and the account,
  no write and no event. It refuses `malformed`, `unknown` (also every token of an ended grant),
  `expired`, `grant_expired`, `account_disabled`, `wrong_resource` (another resource than asked
  for, or one no longer configured) and `no_allowed_scope`. It returns the token's scopes that
  the options still list: removing a scope from the options removes it from every grant at once.
  A store error goes up; it never counts as valid. A `resource` that is not configured throws
  `InvalidArgumentError`.
- `admit(request)` is called at `begin`, again at `approve`, at the code exchange and at a
  refresh, with `phase`, the account, the client and the scopes. It can only refuse; a result
  that is not a boolean throws `TypeError`. Apply a per-request policy after `validateAccessToken`
  in your own code: identkit calls no hook on that path.
- Scopes are opaque strings. Check them in your code on every request.

Accounts and sessions:

- `accounts.disable`, and the passkey and TOTP cleanups that disable an account, end every grant
  and code of the account (reason `account_disabled`), also when the option `oauth` is not set,
  if the store has `oauth`. `validateAccessToken` and a refresh refuse a disabled account
  anyway. If the end of the grants throws, `accounts.disable` still revokes the sessions, offers
  its events and runs the hook. The error that goes up follows the order under "Personal API
  tokens": the session revocation's, the hook's, the sink's, then the token store's, then the
  grant store's. The hook's `AllSessionsRevokedHookError` carries the grant store's error as
  `grantRevocationError` (next to `tokenRevocationError`), and its message names both. After any
  error, call `accounts.disable` again until it succeeds.
- Grants are separate from sessions: `sessions.revokeAll`, a passkey or TOTP change and
  `oidc.removeLink` end no grant, so a sign-out everywhere does not disconnect MCP clients. If it
  should, call `oauth.revokeAll(accountId)` in your sign-out-everywhere route, or in
  `onAllSessionsRevoked` if every trigger should end grants.
- Deleting an account row directly in the database deletes its grants, their access tokens and
  its codes by foreign key.

Administrative calls take bare ids and trust their caller: `listGrants(accountId)`,
`revokeGrant({ accountId, grantId })`, `revokeAll(accountId)`, `getClient(clientId)`,
`deleteClient(clientId)` (with its grants and codes), `importClient`, `importGrant` and `purge`.

`purge()` deletes expired grants, codes and access tokens, registration counts of earlier days,
and clients by `clientRetention`: never used (no approval, exchange or refresh) and older than
`unusedDays`, or last used more than `idleDays` ago. It never deletes a client that holds a live
grant or code. An approval writes the client's last use (at most twice a day) before the code,
so from the approval on a client in the middle of a flow is never unused or idle. Before it,
between `authorize.begin` and `approve`, `purge` can delete an old client; `approve` then
answers `invalid_ticket`, and the client starts again. Run `purge` on a schedule, for example
daily. A purged imported client gets a tombstone (see "Import and legacy tokens").

Audit and errors:

- Events carry `clientId`, `grantId`, `accountId`, `scopes`, `reason` and `method` where they
  apply, never a token, code, secret, ref, digest of those, client name, redirect URI, `state`,
  code challenge or raw `addressKey`: `oauth.client_registered`, `oauth.client_imported`,
  `oauth.client_deleted` (`administrative`, `unused`, `idle`), `oauth.registration_refused`
  (`daily_limit`, `address_limit`, with `addressDigest`), `oauth.consent_approved`,
  `oauth.consent_denied`, `oauth.grant_created`, `oauth.grant_imported`, `oauth.grant_ended`
  (`revoked_by_client`, `revoked`, `revoked_all`, `client_deleted`, `account_disabled`,
  `replaced`, `code_reuse`, `refresh_reuse`, `expired`), `oauth.token_failed` (`code_unknown`,
  `code_expired`, `client_mismatch`, `redirect_mismatch`, `pkce_failed`, `resource_mismatch`,
  `refresh_unknown`, `refresh_raced`, `refused_by_policy`, `account_disabled`, `grant_limit`)
  and `oauth.token_refreshed`. `validateAccessToken` records nothing.
- A refused `oauth.client_registered` or `oauth.client_imported` deletes the new client, and the
  call throws `OAuthClientRolledBackError` (with `clientId`; a client belongs to no account, so
  it is no `OperationRolledBackError`). If that delete fails, the store's error goes up and the
  client stands without its record; nobody holds its id or secret.
- A refused `oauth.grant_created` deletes the new grant, and `token` throws
  `OperationRolledBackError` (`hookFailed` false); answer 500, the client starts the flow again
  (its code is used up). One exception to "nothing took effect": if the exchange replaced the
  account's earlier grant of the same client, that grant stays ended and its client must connect
  again. Its `oauth.grant_ended` (reason `replaced`) goes to the sink before
  `oauth.grant_created`; if the sink refused that event, the grant ended without its record, and
  the call throws the same error. A refused `oauth.grant_imported` deletes the imported grant
  and throws `OperationRolledBackError` too.
- `oauth.consent_approved` goes to the sink before the code is stored: no code stands without its
  record. A refused `grant_ended`, `client_deleted` or `registration_refused` undoes nothing;
  `deleteClient`, `revokeAll`, `accounts.disable` and `purge` offer every event before the first
  error goes up.
- `oauth.token_refreshed` is best effort, the second exception to the sink contract beside
  `api_token.used`. The rotation is written before it; if a refused event failed the call, the
  client would keep its old refresh token, which is the previous one now, and its next refresh
  after the grace would end the grant. A sink outage would disconnect every client. identkit
  passes the error and the event to `onAuditError` and still returns the tokens.
- `onStoreError(error, { kind, clientId })` receives a failed best-effort store write:
  `client_last_used` (the last-use time after a refresh) and `client_secret_upgrade` (see
  "Import and legacy tokens"). The tokens are issued already, so the call still returns them.
  identkit awaits the handler and drops what it throws.
- A client deleted, or a code replayed, in the moment between the grant insert and
  `oauth.grant_created` ends the new grant before its creation is recorded: the trail shows
  `grant_ended` before `grant_created`, and the exchange answers with tokens that already fail
  `validateAccessToken`. No grant survives.

Import and legacy tokens. Move clients and grants of an earlier system to identkit, and keep
connected clients working:

- `importClient({ id, name?, redirectUris, grantTypes, authMethod, createdAt?, lastUsedAt?,
  secret? | secretSha256? })` keeps the id (visible ASCII, 1 to 128 characters). Redirect URIs
  and grant types follow the registration rules. A confidential client needs exactly one of
  `secret` (the plaintext; identkit stores its HMAC) and `secretSha256` (hex of the unkeyed
  SHA-256; needs `acceptLegacyClientSecrets: true`, else `NotConfiguredError`). Results:
  `imported`, `already_imported` (same id and data), `id_taken`, `revoked` (an imported client
  with this id was deleted by `deleteClient` or `purge`; it stays deleted). It is an
  administrative call: it applies the redirect URI rules of registration, not
  `registration.allowedAuthMethods`, so you can import a public client also where registration
  allows only confidential ones.
- With `acceptLegacyClientSecrets`, a SHA-256 secret authenticates, and on its first successful
  use identkit replaces it with the HMAC by compare-and-set (best effort: a failed write goes to
  `onStoreError`, and the next use tries again). This differs from API tokens on purpose: client
  secrets never expire, so without the upgrade a weak digest would stay for good. After the
  upgrade, a second import with `secretSha256` answers `id_taken` (identkit cannot prove the same
  secret without the plaintext); one with `secret` answers `already_imported`. Without the
  option, such a client cannot authenticate.
- `importGrant({ id, accountId, clientId, scopes, resource, createdAt, expiresAt, generation,
  refreshedAt?, refreshExpiresAt, refreshSha256 })` keeps the grant id, because the legacy tokens
  name it. Scopes must be default or opt-in scopes, the resource one of `resources`.
  `refreshSha256` is the unkeyed SHA-256 hex of the current refresh token, whose generation is
  `generation`. It never replaces a grant. Results: `imported`, `already_imported`, `id_taken`,
  `account_client_taken`, `limit_reached`, `expired`, `no_account`, `account_disabled`,
  `no_client`, `revoked` (an imported grant with this id ended; it stays ended). Imported rows
  show `legacyDigest: true` (clients) and `source: "import"`.
- Tombstones: when an imported grant or client ends through identkit (revocation, a replacing
  exchange, a reused refresh token, expiry, an account disable, `deleteClient`, `purge`), the
  store keeps its kind and id in `identkit_oauth_import_tombstones`, in the same
  transaction as the delete. A later import of that id answers `revoked`, so an ended grant
  never comes back with the earlier system's refresh token, which a thief may hold. A delete of
  rows directly in the database writes no tombstone. A rolled-back import (a refused audit event)
  writes none either, so the retry imports. A grant on a client whose own import rolls back ends
  with the client. This holds for an imported grant and for one created in the meantime. It gets
  `oauth.grant_ended` (reason `client_deleted`, best effort). An imported grant also gets a
  tombstone. If both imports roll back at the same time (for example the audit sink is down),
  the order decides. If the client rollback runs first, the grant gets a tombstone and its retry
  answers `revoked`. If the grant rollback runs first, the grant has no tombstone. Its retry then
  answers `no_client` until the client is imported again. Import the clients first, then the
  grants, one call at a time. identkit never deletes tombstones in this release; the rows are small.
- Run the import before the switch. A re-run is safe: it answers `already_imported` for what
  stands, `revoked` for what ended since, and imports only what is new.
- `legacy.verifyAccessToken(token)` and `legacy.verifyRefreshToken(token)` check the earlier
  system's own tokens: its signature and expiry. They return
  `{ grantId, audience, expiresAt, scopes? }` or `{ grantId, generation, expiresAt }`, or null to
  refuse. identkit calls them only for a token of at most 4096 characters that starts with none
  of its prefixes (the OAuth prefixes, `apiTokens.prefix`, `devices.prefix` and `agents.prefix`)
  and is not shaped like an interactive session token (exactly 43 base64url characters, the one
  identkit credential without a prefix), and only before `legacy.until`; set `until` to the
  latest legacy refresh expiry, so the path ends by itself. So a verifier never sees an API
  token, a device session token, an agent token or a session token. A legacy token of exactly
  that shape is refused too, and its client must authorize again. If your earlier system issued
  tokens of that shape, set `legacy.acceptSessionShapedTokens: true`; a live interactive session
  token then reaches your verifier code.
  Then identkit checks the rest as for its own tokens: the grant exists, was imported (a legacy
  token never reaches a grant that identkit created), is live, the account is active, the
  audience is the grant's `resource` (and the one asked for), and at refresh the client is the
  grant's. A legacy access token carries the grant's scopes; if the verifier returns `scopes`
  (the earlier system narrowed the token at a refresh), only the scopes in both lists, never
  more than the grant. A legacy refresh with the grant's generation and stored SHA-256 rotates
  into an identkit refresh token. One generation below within the grace is `invalid_grant` and
  keeps the grant, if it is the token just rotated (its SHA-256 is the previous digest); any
  other token of that grant and client ends it (`refresh_reuse`). A verifier result of null, a
  grant that was not imported and a token of another client end nothing. A verifier that throws
  fails the call; a result of another shape throws `TypeError`. Revocation accepts legacy tokens
  too: it tries the refresh verifier, then the access verifier, so each verifier must return
  null, not throw, for a token it does not recognise, also one of the other kind. Otherwise
  every revocation of a legacy access token fails.
- Codes and consent tickets in flight are not imported: a client in the middle of a flow at the
  switch gets `invalid_grant` or `invalid_ticket` and starts again. Switch at low traffic.
- The unkeyed SHA-256 of a client secret or refresh token lets a database reader test guesses
  offline without a key. With 256-bit random values that is no practical attack.

What stays with you:

- Routing, the sign-in before `authorize.begin`, and the consent page. Escape `client.name` for
  HTML (identkit removes unsafe characters, but escaping is the page's job), send
  `Content-Security-Policy: frame-ancestors 'none'` against clickjacking, and offer opt-in scopes
  unticked.
- CORS. The well-known documents may be open to every origin. For token, register and revoke,
  browser-based MCP clients need CORS; decide it per deployment. identkit sets no CORS header.
- A body size cap before you buffer a request, a rate limit on the token endpoint (identkit
  limits only registrations), and TLS.
- The meaning of each scope on every request of your resource.

## JWT issuance

`identkit.jwt` mints short-lived signed JWTs (RFC 7519) for a third-party verifier that needs a
self-contained token and a JWKS, such as a sync service or an edge cache. It mints from a
credential that identkit checked, and only for the audiences you list. It is not an OAuth or
OpenID provider feature: OAuth access tokens stay opaque (see "Not built").

```ts
import { createIdentkit, createWebCryptoJwtSigner } from "identkit";

const identkit = createIdentkit({
  ...options,
  jwt: {
    issuer: "https://example.com",
    signer: createWebCryptoJwtSigner({
      keys: { "2026-11": { alg: "EdDSA", privateKey: env.JWT_KEY_PEM } },
      activeKeyId: "2026-11",
    }),
    audiences: { sync: { ttlSeconds: 300, maxTtlSeconds: 3600 } },
  },
});

// POST /sync/token: the caller sends its session token.
const issued = await identkit.jwt.issue({
  audience: "sync",
  source: { kind: "session", token: sessionToken },
  claims: (source) => ({ scope: "jobs:read", session: source.sessionId }),
});
if (issued.status !== "issued") return new Response(null, { status: 401 });
// issued.token, issued.expiresAt

// GET /sync/jwks.json
const { body, headers } = await identkit.jwt.jwks();
return Response.json(body, { headers });
```

Without the option `jwt`, every `identkit.jwt` call throws `NotConfiguredError`. `createIdentkit`
throws `InvalidArgumentError` for an invalid option.

Calls:

- `issue({ audience, source, ttlSeconds?, claims? })` checks the source credential and signs.
  `source.kind: "session"` is a live interactive session of an active account; `"device"` is a
  device session token (see "Device sessions"), checked as `devices.validate` checks it, and
  needs the option `devices` (without it `issue` throws `NotConfiguredError`). It refuses
  `no_source` (unknown, revoked or expired source; a source of a disabled account counts as
  revoked) and `source_not_allowed` (the audience does not list the kind in `sources`). `"agent"`
  is an agent token (see "Delegated agents"), checked as `agents.validate` checks it (a refused
  agent is `no_source`), and needs the option `agents` (without it `issue` throws
  `NotConfiguredError` and mints nothing). An agent token mints `sub` (the principal),
  `act: { sub: <agent id> }` and `agent_token_binding`, without `sid`. Reading an interactive
  session does not count as activity: it does not extend the idle timeout; a device token counts
  as used, as at `devices.validate`, and an agent token as at `agents.validate`. `claims` may be
  a function; it runs after the source check and receives a copy of the source (`kind`,
  `accountId`, `sessionId`, `device` with `id` and `platform` for a device source, `agent` with
  `id`, the scopes still in `allowedScopes` and `ref` for an agent source, `expiresAt`), so a
  claim can name only the source's own session or device. A change to that copy does not change
  the token's `exp`. If the function awaits I/O, a revoke during that wait still gets a token;
  that is the same exposure as a revoke one second after `issue`.
- `sign({ audience, subject, expiresNotAfter?, ttlSeconds?, claims? })` is administrative: it signs
  for a bare subject (`accountId`, and optional `sessionId` and `agentId` of your own system) and
  trusts its caller, like `apiTokens.create`. Authenticate the subject yourself first. The audience
  must list `"subject"` in `sources`; otherwise `sign` throws `NotConfiguredError`. It refuses
  `no_source` for an unknown account and `account_disabled` for a disabled one.
- `verify(token, { audience, checkSource? })` checks a token of this issuer (see "Verification").
- `jwks()` returns `{ body: { keys }, headers }`: the public keys with only public members (`kty`,
  `crv`, `x`, `y`, `kid`, `alg`, `use`), `content-type: application/jwk-set+json` and
  `cache-control: public, max-age=<jwksMaxAgeSeconds>`.

The token:

- Header: `alg` (`EdDSA` or `ES256`), `typ` (the audience's, default `JWT`) and `kid`.
- Claims: `iss`, `sub` (the account id), `aud` (the audience), `iat`, `exp`, `jti` (16 random
  bytes), `sid` (the session or device session id) and, for an agent source or from `sign` with
  an `agentId`, `act: { sub }` (RFC 8693, section 4.1). A token from an agent source also has
  `agent_token_binding`: 32 hex characters of a keyed digest (purpose `agent-jwt-binding`) of
  the agent's current token digest. It reveals nothing about the token; `verify` with
  `checkSource` compares it, so a rotation ends the tokens of the old agent token. Your custom
  claims come first; a custom claim named `iss`, `sub`, `aud`, `exp`, `nbf`, `iat`, `jti`, `sid`,
  `act`, `cnf` or `agent_token_binding` throws `InvalidArgumentError`, and so does a member
  named `__proto__` at any depth.
- `jti` is the token's identity: key a deny list, a replay cache or a log on `jti`, not on the
  token string. `verify` refuses a non-canonical base64url form of a token, but other verifiers
  may not, and an ES256 signature has a second valid form (high and low `s`).
- `exp` is the earliest of now plus the lifetime, the source's end (for a session, the earlier of
  its idle and its absolute expiry; for a device session, the earlier of its fixed end and its idle
  end) and `expiresNotAfter`: a token never outlives its source. If that leaves less than a second,
  `issue` refuses `no_source`.
- Custom claims must be a plain JSON object: no `undefined`, function, symbol, `BigInt`,
  non-finite number, `Date` or other class instance, sparse array or cycle, at most 32 levels deep
  and at most `maxClaimsBytes` bytes of JSON. Anything else throws `InvalidArgumentError`, so
  `JSON.stringify` never drops or converts a value silently.
- identkit keeps no copy of the token: issuance writes nothing to the store.

Options (configurable). Which values come from a standard and which are design choices:

| Option                      | Default                 | Bounds                                                               | Source                                                        |
| --------------------------- | ----------------------- | -------------------------------------------------------------------- | ------------------------------------------------------------- |
| `issuer`                    | required                | 1 to 256 visible ASCII characters                                    | the `iss` claim (RFC 7519)                                    |
| `signer`                    | required                | a `JwtSigner`                                                        | design choice                                                 |
| `audiences`                 | required                | 1 to 16; each name 1 to 256 visible ASCII characters                 | the `aud` claim (RFC 7519)                                    |
| `audiences.*.ttlSeconds`    | 300                     | 30 to `maxTtlSeconds`; set it when `maxTtlSeconds` is below 300      | design choice                                                 |
| `audiences.*.maxTtlSeconds` | 3600                    | 30 to 86400; a call above it throws `InvalidArgumentError`           | design choice                                                 |
| `audiences.*.sources`       | `["session", "device"]` | non-empty subset of `session`, `device`, `agent`, `subject`          | design choice; `subject` is never in the default              |
| `audiences.*.typ`           | `"JWT"`                 | 1 to 64 visible ASCII characters, for example `at+jwt`               | header `typ` (RFC 7515 section 4.1.9; `at+jwt` from RFC 9068) |
| `clockSkewSeconds`          | 60                      | 0 to 300                                                             | design choice                                                 |
| `jwksMaxAgeSeconds`         | 300                     | 0 to 86400                                                           | design choice                                                 |
| `maxClaimsBytes`            | 4096                    | 256 to 16384                                                         | design choice                                                 |
| `auditIssued`               | `"strict"`              | `"strict"` or `"best_effort"`; there is no setting without the event | design choice                                                 |
| `onAuditError`              | none                    | a function; used with `best_effort`                                  | design choice                                                 |
| `onKeyError`                | none                    | a function; receives each key that `jwks()` leaves out               | design choice                                                 |

Algorithms: `EdDSA` (Ed25519, RFC 8037) and `ES256` (ECDSA P-256 with SHA-256, RFC 7518). There is
no `none`, no HMAC and no RSA. Both run on Node 22.12 and later and in workerd without
`nodejs_compat`: `pnpm check:workerd` signs and verifies with each (Miniflare 4.20260730.0,
compatibility date 2026-07-01, checked 2026-11-30). If a runtime of yours refuses Ed25519 in Web
Crypto, use `ES256`.

### Signer and keys

`createWebCryptoJwtSigner({ keys, activeKeyId, publishedOnly? })` holds the private keys in
process memory, over Web Crypto. Each key has an id (`[A-Za-z0-9_-]{1,64}`, the `kid`), an `alg`,
and a PKCS#8 PEM (`-----BEGIN PRIVATE KEY-----`) or a private JWK with its public part. It checks
the shape of the options at once and imports the keys at the first `sign` or `publicKeys` call,
because some runtimes allow no crypto work while a module loads. That call throws
`InvalidArgumentError` if a key does not import, does not match its `alg` (an Ed25519 key for
`EdDSA`, a P-256 key for `ES256`), or if a JWK's public part does not match its private part: a
self-test signs and verifies a fixed string with each key, so no key is published that verifies
nothing. The keys it keeps are non-extractable. A PEM key passes through one extractable import
first, only to read its public part; that copy is dropped, but JavaScript cannot wipe it.

Make a key with OpenSSL: `openssl genpkey -algorithm ed25519` (EdDSA) or
`openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256` (ES256). Keep it in your secret
store, never in the repository.

To keep keys in an external key service, implement `JwtSigner`: `activeKey()` returns the `kid` and
`alg` that sign, `sign(kid, data)` returns the 64-byte JWS signature (for ES256 `r || s`, not DER),
`publicKeys()` returns the public JWKs. identkit publishes only the public members of what
`publicKeys()` returns. identkit calls `publicKeys()` on every `issue`, `sign`, `verify` and
`jwks()`, so it must be cheap: cache the list in your implementation, do not call the key service
each time. `createWebCryptoJwtSigner` builds its list once. `issue` and `sign` throw, and sign
nothing, if `publicKeys()` does not list the active key exactly once as a valid public key of its
`alg`: such a token would fail every `verify`. This checks the listing, not the key material: a
signer that lists a wrong public key for the active `kid` still issues tokens that no `verify`
accepts. `jwks()` leaves out a key without a valid `kid` or `alg`, a key that is not a public key of
its `alg` (for example an `x` that is not 32 bytes or not canonical base64url), a key that does not
import (for example a P-256 point off the curve), and every entry of a `kid` that is listed more
than once. It passes an error for each to the option `onKeyError` and serves the other keys. Set
`onKeyError` in production: without it, a left-out key is silent. `verify` refuses these keys as
`unknown_key` too, so the JWKS never lists a key that identkit itself does not accept.

### Key rotation

identkit keeps no rotation state; the procedure is a sequence of configuration changes.

1. Add the new key to `keys` and leave `activeKeyId`. The new key is now published in the JWKS.
2. Wait at least `jwksMaxAgeSeconds` plus the cache time of your verifiers, then set
   `activeKeyId` to the new key. Verifiers that cached the JWKS before step 1 would refuse the new
   tokens with an unknown `kid`.
3. Move the old key to `publishedOnly` with its public JWK only. Its private key is gone; it no
   longer signs, and tokens it signed still verify.
4. After the longest `maxTtlSeconds` of all audiences, remove it. Its tokens are expired by then.

identkit cannot enforce the waits in steps 2 and 4; they are your duty.

### Verification

`verify(token, { audience, checkSource? })` checks a token of this issuer, for a verifier in the
same deployment. Third-party verifiers use the JWKS with their own JWT library and must apply the
same rules. `verify`:

- takes the key by `kid` from the signer's public keys and the algorithm from that key, never from
  the header. The header's `alg` must name the key's algorithm, so `none`, HMAC with the public key
  as secret, and an algorithm swap are refused (`bad_signature` or `malformed`). It reads and
  imports only the key named by `kid`; if that key is listed twice or is not a valid public key,
  it refuses `unknown_key`. A signer bug in the active key therefore shows as a throw in `issue`
  and `sign`, and as a key that `jwks()` leaves out. It keeps up to 64 imported
  keys per identkit instance;
- refuses a segment that is not canonical base64url (padding, `+` or `/`, or set unused bits) as
  `malformed`, so one token has one string;
- refuses a header with `crit` (`malformed`), an unknown `kid` (`unknown_key`), a wrong signature
  (`bad_signature`), another `iss` (`wrong_issuer`), an `aud` that is not the audience or an array
  without it (`wrong_audience`), `exp` at or before now minus `clockSkewSeconds` (`expired`), and
  `iat` or `nbf` more than `clockSkewSeconds` in the future (`not_yet_valid`);
- throws `InvalidArgumentError` for an audience that is not configured.

Exposure window: a token is self-contained. Without `checkSource`, a revoked session, a sign-out
everywhere or a disabled account reaches a holder of a token only when `verify` refuses it as
expired: at most the audience's `maxTtlSeconds` plus `clockSkewSeconds` later (3660 seconds with
the defaults; 360 seconds for a token of the default lifetime). "A token never outlives its
source" holds for `exp`; `verify` accepts it up to `clockSkewSeconds` after that. New tokens are
refused at once. With `checkSource: true`, `verify` reads the session or device session named by
`sid` (or, for a token without `sid`, the account named by `sub`) and refuses `source_ended` if it
is no longer live; that costs a store read per call. `checkSource` reads `sid` as an identkit
session or device session id: a token from `sign` with a `sessionId` of your own system always
refuses with it. A token with
`act` also needs the agent named by `act.sub` to pass the checks of `agents.validate` (not
revoked, not expired, account active, one stored scope still in `allowedScopes`, and no legacy
digest while `acceptLegacyDigests` is off), to act for `sub`, and an `agent_token_binding` that
matches the agent's current token, so a `rotateToken` ends the tokens minted from the old token.
`checkSource` does not check custom claims again: any scopes that your claims function copied at
issue stay in the token until it expires. If you need the current set, take the stored scopes from
`agents.get` and keep only those still in the `allowedScopes` of the `agents` option.
This needs the option `agents` (without it, `NotConfiguredError`). A token from `sign` with an
`agentId` has no binding and always refuses, also if the id names a live identkit agent of the
same account.

### Audit

`jwt.issued` is recorded for every token from `issue` and `sign`, with `accountId`, `sessionId`
(if any), `agentId` (if any), `audience`, `keyId`, `jwtId` and `method` (`session`, `device`,
`agent` or `subject`).
It never carries the token, its signature or the custom claims. By default it is strict: the
event goes to the sink before the token is returned, and if the sink refuses it, the call throws
the sink's error and no token leaves. With `auditIssued: "best_effort"`, a refused event goes to
`onAuditError` and the token is returned; use it for a high-volume audience. One token per
session every 300 seconds is 288 events per session and day. For `sign`, `sessionId` is the id
your caller passed, which may be an id of your own system; `method: "subject"` tells those events
apart from identkit sessions in an audit query by session id.

## Device sessions

`identkit.devices` gives an app on a phone or another device its own long-lived bearer
credential: a device session. It is created from a fresh interactive session (a browser or app
sign-in), lives for a fixed time, is checked against the store on every request, and can
optionally be refreshed without a new sign-in, with a proof of possession of a device key.

```ts
const identkit = createIdentkit({
  ...options,
  devices: { lifetimeSeconds: 259_200, refresh: { enabled: true } },
});

// POST /auth/device: the app sends the session token of a fresh sign-in.
const created = await identkit.devices.create({
  sessionToken,
  deviceId: "f3b1c2d4-device", // your id of the device
  name: "Field phone",
  platform: "ios",
  publicKey, // optional: a P-256 public JWK from the device's secure hardware
});
if (created.status !== "created") return new Response(null, { status: 403 });
// created.token: the device stores it; identkit keeps only its keyed hash.

// Every request from the device:
const device = await identkit.devices.validate(bearerToken);
if (!device) return new Response(null, { status: 401 });
```

Without the option `devices`, every `identkit.devices` call throws `NotConfiguredError`.
`createIdentkit` throws `InvalidArgumentError` for an invalid option or a `prefix` that overlaps
`apiTokens.prefix` or an OAuth prefix, and `NotConfiguredError` for a store without
`deviceSessions`.

Calls:

- `create({ sessionToken, deviceId, name?, platform?, publicKey?, id? })` needs a live interactive
  session that signed in or stepped up within `maxSourceAgeSeconds`, so a stolen old browser
  session cannot mint a long-lived device credential (`source_not_fresh`). A device id holds one
  live session per account: a new create replaces the earlier one (`replacedSessionIds`). The
  account holds at most `maxPerAccount` live device sessions of other devices
  (`limit_reached`). With `endSourceSession` (the default) the interactive session ends, so the
  device has one live credential. `id` is your own id for the session, for example to log a
  decision before the effect (`id_taken` if it exists). Other answers: `no_session`,
  `account_disabled`, `device_taken` (with `exclusiveDeviceIds`), `key_required` (with
  `requireKey`), `key_invalid` and `refused_by_policy` (`admit`). If the source session ends
  while `create` runs, the answer is `no_session` and nothing changes: the device's earlier
  session stays. `deviceId` and `id` are 1 to
  128 visible ASCII characters; `name` follows the API token name rule (at most 64 characters, no
  control, format or separator characters); `platform` is 1 to 32 of `[a-z0-9_-]`. Other values
  throw `InvalidArgumentError`.
- `validate(token)` per request: one read of the session and one of the account. It returns null
  for an unknown, previous, revoked or expired token and for a disabled account (the session is
  then revoked), so a revoke takes effect at the device's next server contact. It writes the
  token's first use (needed by the refresh rules) and `lastSeenAt` at most once per
  `lastSeenIntervalSeconds`. So the idle end (`idleTimeoutSeconds` after `lastSeenAt`) can come
  up to `lastSeenIntervalSeconds` early.
- `challenge(token)` and `refresh({ token, proof? })`: see "Refresh and proof of possession".
- `signOut(token)`: sign-out on the device itself.
- Administrative, bare ids: `list(accountId, { limit? })` (live device sessions, oldest first, 1
  to 1000, default 100; a session past its fixed or idle end is not live),
  `revoke({ accountId, sessionId, by })` (`by` is `principal` or `administrator`; an account can end
  only its own) and `revokeAll(accountId,
  { exceptSessionId? })` (device sessions only; interactive sessions stay; it does not run
  `onAllSessionsRevoked`).

A device token is `<prefix>` plus 43 base64url characters. Every interactive path
(`sessions.validate`, `requireStepUp`, `rotate`, `revoke`, `stepUp.*`, `approvals.*`, passkey and
TOTP calls) refuses it by its shape before any read, and refuses a stored device session by its
kind. A device session cannot step up or approve in this release; run approvals from an
interactive session. identkit cannot see which call a consumer route makes: routes that grant
consent (OAuth `authorize`), create API tokens or register agents must check the caller with
`sessions.validate`, never with `devices.validate`, as step-up and approvals do.

Offline work: identkit has no part in accepting what a device recorded offline. Accept it at
reconnect while `validate` answers non-null. A revoke during the offline period refuses those
records at reconnect; that is the intended effect of a revoke.

### Refresh and proof of possession

Refresh is off by default: a device session ends at its fixed end, and only a new sign-in creates
another. With `refresh.enabled`, `refresh({ token })` returns a new token and a new fixed end:
now plus `lifetimeSeconds`, but never past the chain's first creation plus
`refresh.maxChainSeconds` (`chain_ended` once the session reaches that end; only a new sign-in
helps). The session id stays. The chain end comes from the current settings, not from the stored
session: a higher `refresh.maxChainSeconds` extends running chains, and a lower one does not
shorten a session that already got a later end.

Proof of possession: a device that passed `publicKey` at `create` must prove it holds the private
key at every refresh. It asks `challenge(token)` for a single-use challenge (valid
`challengeSeconds`, bound to the session), signs the UTF-8 bytes of
`identkit/device-proof/v1\0<sessionId>\0<challenge>` with its key, and sends
`refresh({ token, proof: { challenge, signature } })` with the signature in base64url (ECDSA
`r || s` for `ES256`, raw Ed25519 for `EdDSA`). `deviceProofInput(sessionId, challenge)` returns
these bytes. Without a proof the answer is `proof_required`; an unknown, used, expired or foreign
challenge or a wrong signature is `proof_failed`. A challenge is used by every attempt, also a
failed one. `createSoftwareDeviceKey()` from `identkit/testing` makes a key pair for tests. A
proof per request (DPoP, RFC 9449) is not built.

With `requireKey`, `refresh` of a session without a key answers `key_required`, also for a
session that `create` made before `requireKey` was turned on. The refusal ends nothing: the
session works until its fixed or idle end. Then the device signs in again and calls `create` with
a key. A device that lost the answer of its last refresh holds only the previous token, which
`validate` refuses, so it signs in again at once. Reuse detection still runs first: a retired
token answers `reused` and ends the session. To end keyless sessions at once, call
`devices.list` for every account (there is no listing across accounts, so enumerate the
accounts yourself) and `devices.revoke` each session whose `device.keyAlgorithm` is `null`.

Lost response and reuse. The session keeps the digest of the token before the current one
(the previous token), the time the current token was first used, and the digest of every token it
gave up at a refresh (retired tokens), for its whole life:

- Lost response: a device on a bad network can lose the answer of a refresh. While the new token
  was never used, the previous token refreshes again (and gets a challenge). The unused new token
  stops working and is retired. No time window is needed, and a device may lose any number of
  answers, with or without a bound key.
- Retired tokens: a refresh with the current token retires the token before it (the previous
  token moves back one step), and a lost-response refresh retires the unused token it replaces.
- Reuse: each of these means that two parties hold tokens of the session, so identkit revokes it
  (`reused` at `refresh`, null at `validate` and `challenge`, false at `signOut`, reason
  `refresh_reuse`) and no token of the session works (the logic of RFC 9700 section 4.14.2):
  - a retired token at `refresh`, `validate`, `challenge` or `signOut`, however many refreshes
    came after it. A party with a copy of a token cannot refresh it out of sight: the device's
    own token is retired, and its next request ends the session. With `refresh.enabled` off,
    `refresh` answers `not_enabled` and ends nothing (see the item on `refresh.enabled` off);
  - the previous token at `refresh` after the current token was used.
- The previous token at `validate` answers null and ends nothing, and at `signOut` it ends
  nothing either, so the lost-response path stays open.
- A client switches to a new token for every request as soon as it has it, and never sends an
  older token again: a request with a retired token (a queued request from two refreshes ago, for
  example) ends the session.
- Residual window: a party with a copy of the current or the previous token can refresh and use
  the new token until the device comes back. The device's next request with its own (now
  retired or previous-and-used) token ends the session. A device that refreshes ahead and then
  stays offline keeps that window open until it reconnects; a device that gives up and never
  sends its token again does not end it at all. A bound key closes the window: the other party
  has no private key and cannot refresh. With `refresh.enabled`, set `requireKey: true`.
- Of parallel refreshes with one token, exactly one wins. A loser reads the session again: if
  the winner retired the loser's token (a lost-response refresh by another holder of the previous
  token), the session ends and the loser gets `reused`; else the loser gets `no_session` and ends
  nothing. A client runs one refresh at a time: an answer it receives and drops is a retired
  token. The same holds when `validate` (or a JWT with a device source) loses its write of the
  first use or of `lastSeenAt`: if a concurrent refresh changed the token first, `validate` reads
  again, ends the session if that refresh retired the token, and answers null.
- With `refresh.enabled` turned off later, the retired tokens of earlier refreshes stay known: one
  at `validate`, `challenge` or `signOut` still ends the session.

Options (configurable). Which values come from a standard and which are design choices:

| Option                    | Default        | Bounds                                                                                                                   | Source                                                          |
| ------------------------- | -------------- | ------------------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------- |
| `prefix`                  | `ikds_`        | a letter, then `[A-Za-z0-9_]`, at most 32; no overlap with other prefixes                                                | design choice                                                   |
| `lifetimeSeconds`         | 259200 (72 h)  | 3600 to 2592000 (30 days)                                                                                                | design choice                                                   |
| `idleTimeoutSeconds`      | `null` (none)  | null, or 3600 to `lifetimeSeconds`                                                                                       | design choice: offline devices need none                        |
| `maxSourceAgeSeconds`     | 600            | 60 to 86400; age of the source's sign-in or last step-up                                                                 | design choice                                                   |
| `endSourceSession`        | `true`         | boolean                                                                                                                  | design choice: one live credential per device                   |
| `maxPerAccount`           | 10             | 1 to 1000 live device sessions                                                                                           | design choice                                                   |
| `exclusiveDeviceIds`      | `false`        | `true`: `create` refuses a device id that another account holds live                                                     | design choice                                                   |
| `keyAlgorithms`           | `["ES256"]`    | non-empty subset of `ES256`, `EdDSA`                                                                                     | design choice: P-256 is the curve of phone secure hardware      |
| `requireKey`              | `false`        | boolean                                                                                                                  | design choice                                                   |
| `endOnCredentialChange`   | `true`         | boolean; see below                                                                                                       | design choice: other sessions end after an authenticator change |
| `refresh.enabled`         | `false`        | boolean                                                                                                                  | design choice                                                   |
| `refresh.maxChainSeconds` | 2592000 (30 d) | `lifetimeSeconds` to 7776000 (90 days)                                                                                   | design choice                                                   |
| `challengeSeconds`        | 120            | 30 to 600                                                                                                                | design choice                                                   |
| `lastSeenIntervalSeconds` | 300            | 0 to 3600                                                                                                                | design choice                                                   |
| `admit`                   | none           | `({ operation, account, sourceSessionId, device }) => boolean`, at `create` and `refresh`; anything but a boolean throws | design choice                                                   |
| `onStoreError`            | none           | receives a failed `lastSeenAt` write                                                                                     | design choice                                                   |

Credential changes and other revocations:

- `sessions.revokeAll` (sign-out everywhere) ends device sessions too; `exceptSessionId` may name
  a device session (sign out everywhere else, from the phone). `onAllSessionsRevoked` receives
  the device sessions in `revokedSessionIds` and, as a subset, in `revokedDeviceSessionIds`.
- `accounts.disable`, `passkeys.revoke`, `totp.revoke` and the cleanup disables end them always.
- A passkey or TOTP factor added or removed, or an OIDC link removed, ends the other sessions of
  the account. With `endOnCredentialChange: true` (the default) that includes device sessions;
  with `false` they stay, so field devices stay signed in when the person adds a passkey in the
  office. That choice is your policy.
- `devices.revokeAll` ends device sessions only and does not run the hook.

Failure behaviour:

- Store errors propagate (fail closed). The first-use write of a token is not best effort: if it
  fails, `validate` throws, because a missed write would let the previous token refresh once more.
  A later `lastSeenAt` write that fails goes to `onStoreError`, and `validate` answers.
- `device_session.created` is strict with rollback: if the sink refuses it, the new session is
  revoked (`rolled_back`) and `create` throws `OperationRolledBackError`. The rollback covers the
  new session only. The device's earlier session, which the insert revoked (`replaced`), stays
  ended, and with `endSourceSession` so does the interactive session. A refused event therefore
  fails closed: the device has no live session and the person signs in again.
- The store checks the source session in the same atomic step as the insert (and, with
  `endSourceSession`, ends it there). If the source ended between its read and the insert (a
  sign-out everywhere at that moment), `create` answers `no_session` and writes nothing; the
  device's earlier session stays.
- After the writes, `session.revoked` for the replaced and the source session is strict: if the
  sink refuses it, the new device session is revoked too (`rolled_back`) and `create` throws the
  sink's error. The replaced and the source session stay ended, as above.
- The rollback revoke of the new session gets a second attempt if the store fails. If that fails
  too, the store's error goes up instead, and the new session stands until its fixed end or the
  next `create` for the device. Nobody can use it: its token was never returned. It counts toward
  `maxPerAccount` and, with `exclusiveDeviceIds`, holds the device id. `session.revoked` for the
  replaced and the source session is still recorded (best effort). After the writes, a first
  attempt that committed but lost its reply counts as the rollback (`session.revoked` with reason
  `rolled_back`). If the read of the session's reason fails too, `create` throws as it would
  without the read, not the read's store error, and records no `rolled_back` event.
- `device_session.refreshed` is strict after the write: a refused event throws, the device keeps
  its previous token, and the lost-response rule lets it refresh again.

Deploy: apply PostgreSQL migration 0007 or D1 migration 0005 before this release. The previous
release runs on the new schema. A code rollback to it leaves device sessions unusable (their
prefixed tokens fail its shape check), never usable as interactive sessions; they come back when
you deploy this release again. On PostgreSQL, 0007 builds three partial indexes on
`identkit_sessions`; each build reads the table and blocks writes to it while it runs. Both
migrations add the table `identkit_device_retired_digests` for retired tokens; its rows go with
their session row (foreign key with `ON DELETE CASCADE`).

Audit: `device_session.created` (`deviceId`, `method`: the key algorithm or `none`),
`device_session.refreshed` (`reason`: `current` or `lost_response`) and
`device_session.proof_failed` (`reason`: `missing`, `malformed`, `unknown_challenge`,
`wrong_session`, `expired_challenge` or `bad_signature`), each with `accountId`, `sessionId` and
`deviceId`. Once `passkeys.purge` deleted an expired challenge, a proof with it records
`unknown_challenge`. Ends are `session.revoked` with the reasons `replaced`,
`device_session_created`,
`rolled_back`, `revoked_by_principal`, `revoked_by_administrator`,
`revoked_all_devices`, `signed_out` and `refresh_reuse`, plus the existing ones; an expired device
session records `session.expired` with `deviceId`. Device events never carry a token, a challenge,
a signature, the public key, the name or the platform.

## Delegated agents

`identkit.agents` gives an automated agent (a script, a service or an AI assistant) its own
identity that acts for an account, the principal. An agent has a stable id, a name, opaque
scopes, an optional reference to your own grant (`ref`) and its own bearer token. The principal
creates it from a signed-in session with a fresh step-up; identkit checks the token on every
request and returns the principal and the agent apart, so no code path can take an agent for
its person.

```ts
const identkit = createIdentkit({
  ...options, // a store with agents: the memory, PostgreSQL and D1 stores have it
  agents: { prefix: "agt_", allowedScopes: ["jobs:read", "jobs:write"] },
});

// Route "register agent": the person is signed in and stepped up within stepUp.validitySeconds.
const created = await identkit.agents.create({
  sessionToken,
  name: "Nightly sync",
  scopes: ["jobs:read"],
  expiresInDays: 30,
  ref: grantId, // optional: your own grant behind the agent
});
if (created.status === "created") showOnce(created.token);

// Every request with an agent token:
const result = await identkit.agents.validate(bearerToken);
if (result.status !== "valid") return new Response(null, { status: 401 });
// result.principal.accountId, result.agent.id, result.scopes, result.ref
```

Without the option `agents`, every `identkit.agents` call throws `NotConfiguredError`.
`createIdentkit` throws `NotConfiguredError` if the store has no `agents`, and
`InvalidArgumentError` for an invalid option or a `prefix` that overlaps `apiTokens.prefix`, an
OAuth prefix or `devices.prefix` (equal, or one starts the other).

Options (configurable; the defaults are design choices, not values from a standard):

| Option                    | Default  | Bounds                                                       |
| ------------------------- | -------- | ------------------------------------------------------------ |
| `prefix`                  | required | a letter, then letters, digits or `_`; at most 32 characters |
| `allowedScopes`           | required | 1 or more, no repeats; each 1 to 128 visible ASCII, no space |
| `maxExpiryDays`           | 30       | 1 to 365; `expiresInDays` is an integer from 1 to this       |
| `maxActivePerAccount`     | 20       | 1 to 1000                                                    |
| `stepUpMethods`           | policy's | narrows the policy's `stepUpMethods`, never widens them      |
| `requireStepUp`           | `true`   | `false` only if you check a fresh step-up before the call    |
| `admit`                   | none     | `(request) => boolean`, at `create` and `rotateToken` only   |
| `lastUsedIntervalSeconds` | 3600     | 0 to 86400                                                   |
| `acceptLegacyDigests`     | `false`  | see "Import"                                                 |
| `retentionDays`           | 90       | 1 to 3650; see `purge`                                       |
| `onAuditError`            | none     | a function; receives a refused `agent.used`                  |
| `onStoreError`            | none     | a function; receives a failed `lastUsedAt` write             |

The prefix has no default: a consumer that imports the tokens of an earlier system sets that
system's prefix, so its tokens keep working.

Why a module of its own and not an API token with a flag: `apiTokens.verify` keeps its answers,
so a consumer that does not know agents cannot accept an agent token as its person by
omission; the agent id stays when the token rotates, so your audit trail and your grant can
refer to it; and the step-up at create, the cap and the revoke reasons differ.

Calls:

- `create({ sessionToken, name, scopes, expiresInDays, ref?, id? })` needs a live interactive
  session of the principal with a step-up within `stepUp.validitySeconds` by a method of
  `stepUpMethods` (`no_session`, `step_up_required`). identkit checks both itself, through the
  same rules as `sessions.requireStepUp`. A device session or an agent token is no interactive
  session. Then `admit`, then one guarded insert: the account must be active and hold fewer than
  `maxActivePerAccount` live agents (`limit_reached`; every store checks it atomically, so
  parallel creates never pass it), and the creating session must still be unrevoked and before
  its absolute expiry (else `no_session`; checked in the same atomic step, see "Accounts and
  sessions"). `id` is your own id (1 to 128 visible ASCII characters), for example to log a
  decision before the effect (`id_taken` if it exists); default random. An id is unique over all
  accounts, so generate it or put your own namespace in it; never take it from the client.
  `ref` is 1 to 128 visible ASCII characters. `name` follows the API token name rule. Invalid input
  throws `InvalidArgumentError`. The token comes back once; the store keeps only its HMAC
  (purpose `agent-token`).
- `validate(token)`: refuses a value of another format (`malformed`) before any digest or read.
  Then one indexed read with the account status, and a compare in constant time against the
  digest of the row's own algorithm. Refusals: `unknown`, `ambiguous` (one token stored twice by
  imports), `revoked`, `expired`, `account_disabled` and `no_allowed_scope`. It returns the
  stored scopes that `allowedScopes` still lists (fewer rights, never more), the `ref` and
  `expiresAt`. It writes `lastUsedAt` and records `agent.used` at most once per
  `lastUsedIntervalSeconds`, both best effort (see "Audit").
- `rotateToken({ sessionToken, agentId })`: a new token for the same agent id, with the same
  session and step-up rules as `create`, and `admit`. It is a compare-and-set on the current
  token: of parallel rotations one answers `rotated`, the others `conflict`, and only the
  winner's token works. Other answers: `not_found` (no such agent of this account), `ended`
  (revoked or expired), `account_disabled` and `refused_by_policy`. A rotation of an imported
  legacy digest stores the HMAC of the new token. A rotation also ends the JWTs minted from the
  old token for `jwt.verify` with `checkSource`; without `checkSource` they stay valid until
  their `exp` (see "JWT issuance"). After a leak, revoke the agent, or rotate and verify its
  JWTs with `checkSource`.
- Administrative, bare ids: `list(accountId, { includeEnded?, limit? })` (live agents, or all
  with `includeEnded`, oldest first; `limit` 1 to 1000, default `maxActivePerAccount`),
  `get(agentId)`, `revoke({ accountId, agentId, by })` (`by` is `principal` or `administrator`;
  an account can end only its own agents) and `revokeAll(accountId, { by? })`.
- `purge({ limit? })` deletes agents that ended (revoked or expired) at least `retentionDays`
  ago, at most `limit` per call (1 to 10000, default 1000). Call it on a schedule, and again
  while it deletes `limit` rows.

Scopes and rights: identkit cannot know the principal's rights. It guarantees only that an
agent's scopes are a subset of `allowedScopes`. Check in `admit` that the principal holds what
it delegates, and intersect the agent's scopes (or your grant behind `ref`) with the
principal's current rights on every decision, so an agent loses a right when its person does.
`import` does not call `admit`: it is an administrative call for agents that your earlier system
admitted. Check the imported scopes against the principal's rights yourself before the import.

Accounts and sessions:

- `accounts.disable`, and a passkey or TOTP cleanup that disables the account, revoke every
  agent of the account (reason `account_disabled`), also when the option `agents` is not set, if
  the store has `agents`. `validate` refuses agents of an account that is not active, also one
  that a parallel `create` stored after the revocation. The order in `disable`: API tokens,
  OAuth grants, agents, passkey enrollment tokens, then sessions. If the agent revocation
  throws, the sessions still end; the error goes up by the rules under "Personal API tokens"
  (after the token and grant store errors), and `AllSessionsRevokedHookError` carries it as
  `agentRevocationError`. Call `accounts.disable` again until it succeeds.
- `sessions.revokeAll` (sign-out everywhere) does not end agents, as it does not end API tokens
  and OAuth grants, and `onAllSessionsRevoked` is not called for them. Call
  `agents.revokeAll(accountId)` where a sign-out everywhere must also end agents, after
  `sessions.revokeAll` or from `onAllSessionsRevoked`, never before it. In that order no
  `create` in flight leaves a live agent: its insert checks the creating session in the same
  atomic step, so it either finds the session revoked (`no_session`) or is stored before the
  session revoke and then ended by `agents.revokeAll`. In the other order, a `create` can store
  its agent between the two calls. A `rotateToken` in flight leaves no live agent in either
  order: its compare-and-set matches only an unrevoked agent, so it lands before
  `agents.revokeAll` (which then ends the agent) or answers `conflict`.
- Ending the session that created an agent does not end the agent: an agent outlives the
  session by design.

Audit:

- `agent.created` (`agentId`, `sessionId` of the creating session, `scopes`, `method`: the
  step-up method, or `none` with `requireStepUp: false`), `agent.imported` (`agentId`, `scopes`,
  `method`: the digest algorithm), `agent.token_rotated` (`agentId`, `sessionId`),
  `agent.revoked` (`agentId`, `reason`: `revoked_by_principal`, `revoked_by_administrator`,
  `revoked_all` or `account_disabled`; `method`: `by` of `revoke` and `revokeAll`) and
  `agent.used` (`agentId`). Agent events never carry the token, its digest, the name or the
  `ref`.
- If the sink refuses `agent.created` or `agent.imported`, identkit deletes the new agent and
  throws `OperationRolledBackError` (`hookFailed` false). If it refuses `agent.token_rotated`,
  identkit writes the old token back (compare-and-set on the new one, which nobody holds) and
  throws `OperationRolledBackError`; if that write fails, the store's error goes up and the
  agent has a token nobody holds until the next rotation. If a concurrent rotation or revoke
  changed the agent first, nothing is written back and the sink's error goes up: the old token
  stays ended, and only the other rotation's token works. If it refuses `agent.revoked`, the
  revocation stands and the sink's error goes up.
- `agent.used` is best effort, as `api_token.used`: a refusal goes to `onAuditError` and
  `validate` still answers `valid`. The `lastUsedAt` write is best effort too: a store error goes
  to `onStoreError(error, { kind: "agent_last_used", agentId })`. Every other step of `validate`
  fails closed on a store error.

Import:

- `import({ id, accountId, name, scopes, ref?, createdAt?, lastUsedAt?, expiresAt, token |
  sha256Digest })` records an agent of an earlier system and keeps its `id` (1 to 128 visible
  ASCII characters), so ids that your logs name stay valid. `token` is the plaintext in the
  configured format (prefix plus 43 base64url characters); identkit stores its HMAC.
  `sha256Digest` is the unkeyed SHA-256 hex of the whole token and needs
  `acceptLegacyDigests: true` (else `NotConfiguredError`). Dates follow the rules of
  `apiTokens.import`; `expiresAt` is at most `maxExpiryDays` from now.
- Results: `imported`, `already_imported` (the same id, account and token, live), `revoked` (it
  stays revoked), `id_taken` (the id exists with another account or another token, for example
  after a rotation), `digest_taken` (the token exists under another id or account), `expired`,
  `limit_reached`, `no_account` and `account_disabled`. Imports count against
  `maxActivePerAccount`; raise it for the migration if accounts hold more agents.
- A legacy digest is weaker than the HMAC, as for API tokens. Rotate those tokens with
  `rotateToken` (`list` marks them `legacyDigest: true`), then set `acceptLegacyDigests: false`.
- `purge` deletes revoked rows after `retentionDays`. An import of the same agent after that
  finds no row and imports it again. Finish the imports of an earlier system before its revoked
  agents reach `retentionDays`, or keep `retentionDays` above the time you import.

Deploy: apply PostgreSQL migration 0008 or D1 migration 0006 before this release, also if you do
not use agents: `accounts.disable` revokes agents in every store that has `agents`, and the
built-in stores all have it. The migration only adds a table, so the previous release runs on
the new schema. But the previous release does not know agents: if you roll the code back,
`accounts.disable` in that window revokes no agent. `validate` refuses those agents only while
the account stays disabled: if an operator enables the account again in the store after the roll
forward, they become valid again.
After a rollback window, call `agents.revokeAll(accountId)` for every account disabled in it.

## Identity verification port

Implement `IdentityVerificationAdapter` for a vendor: `start`, `parseCallback` (authenticate the
callback, throw if it is not authentic) and `fetchResult`. A result reports `verified` with an
assurance level (`low`, `substantial`, `high`), an evidence reference and a person key, or
`failed`, or `pending`. identkit applies the timeout. `createFakeIdentityVerificationAdapter`
succeeds, fails or never answers, for tests and demos. It is unsafe for production: it verifies
nobody. Without `callbackSecret` it signs callbacks with a random secret per instance.

## Audit events

identkit awaits `audit.emit` for every security-relevant event. If the sink throws, the call
throws, but what identkit wrote before the event stands (three exceptions: `api_token.used`,
`oauth.token_refreshed` and `agent.used` are best effort, see "Personal API tokens", "OAuth
authorization server" and "Delegated agents"; `jwt.issued` is best effort only if you choose
it, see "JWT issuance"): a refused event undoes no revocation and no factor change (see
Sessions; only `OperationRolledBackError` means that nothing took effect).
`accounts.disable` records `account.disabled` only if the account was still active, so a retry
does not record it twice; a refused `account.disabled` is then missing. Events carry ids and
reasons, never a code, token, challenge, key, person key, TOTP secret, sealed secret,
provisioning URI or e-mail address. `addressDigest` is the HMAC of the address, for correlation.
Approval events carry `level`; TOTP events carry `factorId`.

OIDC events carry `provider` and, where one exists, `linkId`, never an ID token, code, client
secret, subject or address: `oidc.signed_in`, `oidc.sign_in_failed` (reason), `oidc.binding_refused`
(reason and `addressDigest`), `oidc.link_created`, `oidc.link_imported` and `oidc.link_removed`.

API token events carry `tokenId`, never the token or its digest: `api_token.created`,
`api_token.imported`, `api_token.revoked` and `api_token.used` (see "Personal API tokens").

OAuth events carry `clientId` and, where one exists, `grantId`, never a token, code, secret,
client name, redirect URI or `state`: the `oauth.*` events listed under "OAuth authorization
server (MCP clients)". The types `AuditEventType` and `AuditEvent` (new fields `clientId` and
`grantId`) grow with them: an exhaustive `switch` over `AuditEventType` stops compiling.

`jwt.issued` carries `audience`, `keyId`, `jwtId`, `method` and, where they exist, `sessionId`
and `agentId`; never the token, its signature or its custom claims. It is strict unless the
option `jwt.auditIssued` is `best_effort` (see "JWT issuance"). The types `AuditEventType` and
`AuditEvent` (new fields `audience`, `keyId`, `jwtId` and `agentId`) grow with it.

Device session events carry `deviceId`, never a token, a challenge, a signature, the device's
public key, its name or its platform: `device_session.created`, `device_session.refreshed` and
`device_session.proof_failed` (see "Device sessions"). `AuditEvent` gains the field `deviceId`.

Agent events carry `agentId`, never the token, its digest, the agent's name or its `ref`:
`agent.created`, `agent.imported`, `agent.token_rotated`, `agent.revoked` and `agent.used` (see
"Delegated agents"). `agent.used` is the third best-effort event: a refusal goes to
`agents.onAuditError`, and `agents.validate` still answers `valid`. `AuditEvent.agentId`, added
for `jwt.issued`, names the agent.

E-mail code events carry `flowId` where a flow exists, `addressDigest` and `purpose`, never the
code or the address: `otp.sent`, `otp.send_refused` (reason `locked`, `address_budget`,
`mail_limit`, `cooldown`, `client_limit` or `not_eligible`) and `otp.send_failed`. Sign-in code
and link events (`otp.sent`, `otp.send_refused`, `otp.verify_failed`, `otp.verified`,
`otp.locked`) also carry `clientDigest`, the keyed hash of the `clientKey`, never the key; a flow
written before 0.6.0 reports `none`. Step-up events have no client. `otp.verify_failed` reasons
for codes: `unknown_flow`, `flow_mismatch`, `expired`, `not_open`, `attempts_exhausted`,
`wrong_code`, `client_locked` (sign-in), `address_locked` (step-up), `address_budget`,
`no_account` and `account_disabled`. The caller sees `invalid`, `expired` or `locked` only. A
client key that locks records `otp.client_locked` (with `clientDigest`); a step-up address that
locks records `address.locked`. The first refusal of the address count in a window records
`address.attempts_exhausted` (with `addressDigest` and `purpose`); it marks a many-network
attack. With `signInMailRecipients: "known"`, a sender error
records `otp.send_failed` instead of `otp.sent`; with `mail.defer`, `otp.sent` means "accepted for
delivery", and a sender error in the deferred task adds `otp.send_failed` later for the same
flow. That event runs after the response: a sink error there is dropped. The reasons
`client_limit` and `not_eligible` and the type `otp.send_failed` are new: an exhaustive `switch`
stops compiling.

Sign-in link events are the same `otp.*` events with `purpose: "sign_in_link"`; `flowId` is the
link id. They never carry the token. `otp.verify_failed` reasons for links: `malformed_token`,
`unknown_flow`, `flow_mismatch`, `wrong_token`, `expired`, `not_open`, `no_account` and
`account_disabled`. `account.created` gains the reason `invitation`.

Invitation events carry `invitationId` (a new `AuditEvent` field), never the token, its digest,
the address, the display name or `ref`: `invitation.created` (with `addressDigest`),
`invitation.sent` (reason `created` or `resent`), `invitation.send_refused` (reason `cooldown`,
`limit_key_limit`, `ref_limit` or `invitations_limit`), `invitation.accepted` (with `accountId`
and `method`: `invitation_link` or `session`), `invitation.accept_failed` (reason
`malformed_token`, `unknown`, `wrong_token`, `not_open`, `expired`, `account_disabled`,
`address_mismatch` or `race`) and `invitation.ended` (reason `revoked`, `account_disabled` or
`replaced`). `accept` for an existing active account writes nothing and records no event. The
types `AuditEventType` and `HashPurpose` and the reasons grow: an exhaustive `switch` stops
compiling.

Recovery code events carry `setId`, `count`, `recoveryCodeId` or `remaining`, never a code or its
digest: `recovery_codes.generated` (with `setId` and `count`), `recovery_codes.revoked` (reason
`regenerated`, `last_factor_removed`, `stale_before_first_factor`, `administrative` or
`notify_failed`, with `count`),
`recovery_code.redeemed` (with `setId`, `recoveryCodeId` and `remaining`),
`recovery_code.redeem_failed` (reason `no_session`, `not_allowed`, `no_second_factor`, `locked`,
`malformed`, `wrong_code`, `no_codes` or `factor_removed`) and `recovery_code.locked`. A redemption
also records `enrollment.issued` with reason `recovery_code`, and revokes a pending sign-in with
`session.revoked` reason `recovery_code`. A failed `notify` after a redemption records
`enrollment.revoked` with reason `notify_failed`. A lockdown that ends enrollment tokens records
`enrollment.revoked` with reason `recovery_codes_revoked` (`recoveryCodes.revoke`), `totp_revoked`
(`totp.revoke`) or `last_factor_removed`. The types `AuditEventType`, `AuditEvent` (new
fields `setId`, `recoveryCodeId`, `count` and `remaining`) and the reasons grow: an exhaustive
`switch` stops compiling.

## Cookies

identkit returns tokens; your HTTP layer stores them. Recommendations:

- Name the session cookie with the `__Host-` prefix, for example `__Host-session`, and set
  `Secure`, `Path=/` and no `Domain`. Browsers store a `__Host-` cookie only with these
  attributes and only from the host itself, so a sibling subdomain cannot set or overwrite it
  (RFC 6265bis, section "Cookie Name Prefixes").
- Set `HttpOnly` and `SameSite=Lax` (or `Strict` if your flows allow it).
- Do not set `Max-Age` beyond the absolute timeout. A session cookie without `Max-Age` is fine.
- Read the cookie with `readSessionToken(request.headers, { cookieName: "__Host-session" })`.
  It returns the token or null, and `sessions.validate` decides. It splits the `Cookie` header on
  `;` only: a comma can be part of another cookie's value, so splitting on it would let that
  value add a cookie with your name. It strips only spaces and tabs around names and values, so
  a look-alike name with a Unicode space is another cookie. If the name occurs more than once,
  it returns null: a sibling subdomain can plant a second cookie of the same name, and refusing
  both lets it block a sign-in but never replace the token. A `__Host-` name stops the planting.
  A cookie name outside the RFC 9110 token characters throws `InvalidArgumentError`. If your
  server joins several `Cookie` header lines with `, ` instead of `; `, the helper misreads the
  header: at each join, the last cookie of the earlier line and the first cookie of the next line
  merge into one pair, so both are lost (`a=1; s=T` and `c=3; d=4` give `a=1; s=T, c=3; d=4`,
  read as name `s` with value `T, c=3`, so `s` fails the token check and `c` is not found).
  HTTP/2 servers join the lines with `; ` (RFC 9113, section 8.2.3).
- Store the pending token of a second-factor sign-in and the `flowId` of a code request in
  separate short-lived cookies with the same attributes.
- After a rotation, replace the cookie with the new token in the same response.
- Check the `Origin` header on state-changing requests in addition to `SameSite`.

## Storage

`createMemoryStore()` keeps everything in process memory. Use it for tests and demos.

`createPostgresStore(db)` takes a Kysely instance with a PostgreSQL dialect. Apply the plain SQL
migrations in `migrations/` first, with `migrateIdentkit(db)` or with your own migration tool.
Use a database role for migrations that differs from the runtime role. `migrateIdentkit` takes an
advisory lock and runs each file in READ COMMITTED, so concurrent runs, for example from two
instances at start, apply each file once under any default isolation level.

Schema: no migration and no store query names a schema. Every table, index and query uses the
first schema of the connection's `search_path`, so you can keep identkit in its own schema, for
example with `options: "-c search_path=identkit"` on the pool. Set the same `search_path` for the
migration role and the runtime role. The migration role needs `USAGE` and `CREATE` on that
schema (`CREATE` to add tables, `USAGE` to find them again); the migrations create no schema,
role or extension and grant nothing. The runtime role needs `USAGE` on the schema and `SELECT`,
`INSERT`, `UPDATE` and `DELETE` on the tables. PostgreSQL creates objects in the first schema of
`search_path` that exists. If the schema does not exist and `public` follows, the migrations
land in `public` without an error: create the schema first and leave `public` out of the role's
`search_path`, or check `SELECT current_schema()` before you migrate. Tests check this: a scan of
the migrations and the PostgreSQL store for schema names and such statements, and a PostgreSQL test
that migrates a
schema with `public` second on the path and finds every table in that schema and none in
`public`.

identkit does not delete expired rows, except through its purge calls (see "Operator duties").
`passkeys.purge` deletes expired challenges, and `totp.purge` deletes pending TOTP factors
(`activated_at` null) that expired more than five minutes ago. Remove expired sessions, and
pending credentials older than the challenge lifetime, with a scheduled job if you need to.

Migration `0002_totp.sql` adds the TOTP factor table and widens two check constraints (step-up
method `totp`, challenge purpose `approval_code`). It does not change `0001_initial.sql`.

Migration `0003_lockout_and_enrollment_revocation.sql` adds the consecutive failure count to
`identkit_throttles` (existing rows start at 0) and `revoked_at` to
`identkit_enrollment_tokens`. It does not change the earlier files.

Migration `0004_oidc_links.sql` (D1: `0002_oidc_links.sql`) adds the table `identkit_oidc_links`.
It changes nothing else, so the previous release runs on the new schema. It cannot read the
session rows that an OIDC sign-in writes, though: their method `oidc` is unknown to it, and it
fails every request of such a session. So deploy this release to every instance, and finish a
gradual deployment, before you turn on the option `oidc`. A rollback to an earlier release after
the first OIDC sign-in fails those sessions until they end or you revoke them. From this release
on, every store drops a session method it does not know when it reads a session (fewer methods,
never more rights), so a later release can add a method without this problem.

A release that drops a method on read also writes the session back without it when it changes
the session (`rotate`, a step-up, a second factor). So during a mixed deployment, a session can
lose a newer method for good: it stays lost after every instance runs the newer release. No
decision of identkit reads the session's methods, but if your code does (for example "only
sessions with `oidc`"), it gets the wrong answer for such a session. This is one more reason to
deploy a release to every instance before you turn on a method that it adds, as for `oidc`.

Migration `0005_api_tokens.sql` (D1: `0003_api_tokens.sql`) adds the table `identkit_api_tokens`.
It changes nothing else, so the previous release runs on the new schema. The previous release
does not know the table: it does not revoke tokens on `accounts.disable`. Tokens of an account
disabled by such an instance still fail `verify`, because `verify` checks the account status.

Upgrade note: apply `0005_api_tokens.sql` (D1: `0003_api_tokens.sql`) before you deploy this
release, also if you do not use API tokens. `accounts.disable` revokes the tokens of the account
in every store that has `apiTokens`, and the built-in stores all have it. Without the table,
every `accounts.disable` disables the account, revokes its sessions and runs
`onAllSessionsRevoked`, and then throws the database error, until the migration runs.

Migration `0006_oauth.sql` (D1: `0004_oauth.sql`) adds the tables `identkit_oauth_clients`,
`identkit_oauth_grants`, `identkit_oauth_access_tokens`, `identkit_oauth_codes`,
`identkit_oauth_registration_counts` and `identkit_oauth_import_tombstones`. It changes nothing
else, so the previous release runs on the new schema, and a rollback of the code needs no schema
rollback. Grants are deleted when they end, not marked; the foreign keys remove their access
tokens, and an account or client delete removes its grants and codes. An ended imported grant or
client leaves a row in `identkit_oauth_import_tombstones` (see "Import and legacy tokens");
identkit never deletes those rows. The unique index `identkit_oauth_grants_account_client_idx` holds
one grant per account and client; a later release may replace it.

Upgrade note: apply `0006_oauth.sql` (D1: `0004_oauth.sql`) before you deploy this release, also
if you do not use OAuth: migrate first, then deploy. `accounts.disable` ends the OAuth grants of
the account in every store that has `oauth`, and the built-in stores all have it. Without the
tables, every `accounts.disable` disables the account, revokes its sessions and runs
`onAllSessionsRevoked`, and then throws the database error, until the migration runs.

A custom store needs the member `oauth` to use the OAuth server (the full list is the type
`IdentkitStore["oauth"]`). It is optional in the type; `createIdentkit` throws
`NotConfiguredError("store.oauth")` if the option `oauth` is set without it. Each guarded method
states its atomicity in its comment: `consumeCode` returns a code to exactly one of concurrent
calls, `insertGrant` checks the account and the grant limit and replaces the grant of the same
client in one atomic step, and `rotateGrant` is a compare-and-set on the generation.
`reserveRegistration` is deprecated: identkit counts registrations in `windowCounts`, never calls
it, and removes it in 1.0. A new store may implement it as
`() => Promise.reject(new Error("not used"))`. Every method that deletes a grant or a
client whose `source` is `import` must write its tombstone atomically with the delete (only
`rollBackImport` leaves out the rolled-back row itself), and `insertClient` and `importGrant` must
refuse an id that a tombstone names, also against a concurrent delete. TypeScript cannot check
this: a store that ignores the time `at` still compiles.

Migration `0007_device_sessions.sql` (D1: `0005_device_sessions.sql`) adds the columns `kind`
(default `interactive`), `device_id`, `device_name`, `device_platform`, `device_public_key`,
`device_key_algorithm`, `chain_started_at`, `previous_token_digest`, `token_used_at` and
`refreshed_at` to `identkit_sessions`, three partial indexes, the table
`identkit_device_retired_digests` (`digest` as primary key, `session_id` with a foreign key to the
session and `ON DELETE CASCADE`, `retired_at`, and an index on `session_id`), and (PostgreSQL only)
the challenge purpose `device_proof`. It changes nothing else, so the previous release runs on
the new schema;
see "Device sessions" for what a code rollback does. On PostgreSQL the indexes on
`(account_id, device_id)` of live device sessions and on `previous_token_digest` are unique; on
D1 they are plain, because the D1 store inserts a device session only in a batch that first
revokes the earlier session of the same device. Upgrade note: migrate first, then deploy.

A custom store needs the member `deviceSessions` (`insert`, `findByAnyDigest`, `listLive`,
`markSeen`, `refresh`) to use device sessions, and its `sessions` methods must read and keep
`kind` and `device` and honour the `kinds` filter of `revokeAllForAccount`. It is optional in the
type; `createIdentkit` throws `NotConfiguredError("store.deviceSessions")` if the option `devices`
is set without it. `insert` checks the account, the cap and the optional exclusive device id and
replaces the device's earlier session in one atomic step; `markSeen` is compare-and-set on the
current token. `refresh` is compare-and-set on the current and previous digests as read and, in
the same atomic step, retires one digest, which `findByAnyDigest` must find (`retired`) for the
life of the session. A store without the member gets one revoke-all without a kind filter, so it
ends every kind.

Migration `0008_agents.sql` (D1: `0006_agents.sql`) adds the table `identkit_agents` and two
indexes on `account_id` (one partial, for live agents). It changes nothing else, so the previous
release runs on the new schema. Revoked agents stay until `agents.purge` deletes them; an account
delete removes its agents. Upgrade note: apply it before you deploy this release, also if you do
not use agents: `accounts.disable` revokes the agents of the account in every store that has
`agents`, and the built-in stores all have it. Without the table, every `accounts.disable`
disables the account, revokes its sessions and runs `onAllSessionsRevoked`, and then throws the
database error, until the migration runs.

Migration `0009_window_counts.sql` (D1: `0007_window_counts.sql`) adds the table
`identkit_window_counts`: one row per counter key with its window start and count. Keys hold a
keyed hash, never a client key in plain text. It changes nothing else, so the previous release
runs on the new schema. Upgrade note: apply it before you deploy this release. The per-client
limit is on by default, so without the table every `requestCode` with a `clientKey` throws the
database error until the migration runs.

A custom store needs the member `windowCounts` (since 0.6.0 with `get` and `reset`, see below).
`reserve` takes keys in order and
stops at the first key at its `max`: earlier keys keep their count. A key whose stored window is
older starts again at 1. Each key is one atomic step.

Migration `0010_invitations_and_sign_in_links.sql` (D1: `0008_invitations.sql`) adds the table
`identkit_invitations` and, in PostgreSQL only, replaces the purpose CHECK of
`identkit_otp_flows` with one that allows `sign_in_link`, as `NOT VALID`. Migration
`0011_validate_otp_purpose.sql` (PostgreSQL only) validates that CHECK. They are two files
because `migrateIdentkit` runs each file in one transaction: in one file, the lock of the
`ALTER` would last through the full table scan of the validation. If you apply the SQL files
with your own migration tool, run `0010` and `0011` in separate transactions. D1 has no CHECK
on the purpose. The previous release runs on the new schema. Upgrade note: migrate first, then
deploy, and set `signInLinks` only after every instance runs this release.

A custom store must read and store the `OtpPurpose` value `sign_in_link`. It needs the member
`invitations` (`insert`, `findById`, `listOpenByAddress`, `list`, `replaceToken`, `accept`,
`insertInvitedAccount`, `end`, `purge`) to use invitations. It is optional in the type;
`createIdentkit` throws `NotConfiguredError("store.invitations")` if the option `invitations` is
set without it. `insert` refuses a second open invitation for the same address and `ref`;
`replaceToken` and `accept` are compare-and-set steps on the token digest, and `accept` also
requires an active account in the same step. `insertInvitedAccount` inserts the account and,
when it gets an invitation, marks that invitation accepted, in one atomic step; without one, it
inserts only if an open invitation of the address exists.

A custom store needs the member `agents` (`insert`, `findByDigests`, `findById`,
`listByAccount`, `markUsed`, `replaceDigest`, `revoke`, `revokeAllForAccount`, `delete`,
`purge`) to use delegated agents. It is optional in the type; `createIdentkit` throws
`NotConfiguredError("store.agents")` if the option `agents` is set without it. `insert` checks
the account status and the live-agent cap atomically, `findByDigests` returns the account
status from the same read, and `replaceDigest` is a compare-and-set on the current digest.

A custom store needs the member `apiTokens` (`insert`, `findByDigests`, `listByAccount`,
`markUsed`, `revoke`, `revokeAllForAccount`, `delete`) to use personal API tokens. It is
optional in the type, like `oidcLinks`. `insert` must apply the active-token limit atomically,
and `findByDigests` must return the account status from the same read.

Migration `0012_otp_client.sql` (D1: `0009_otp_client.sql`) adds the nullable column
`client_digest` to `identkit_otp_flows`, and indexes for the purge on `last_sent_at` of
`identkit_otp_send_gates` and, in PostgreSQL, on `window_start` of `identkit_throttles`. It
changes no existing column, so the previous release runs on the new schema, and rows it writes
read as a flow without a client (bucket `none`). Upgrade note: migrate first, then deploy; the
locks it takes are in note 9 of "Upgrade to 0.6.0". During a rolling deploy an old instance still
supersedes across clients and uses the old cooldown and lockout keys; rely on the new rules once
every instance runs this release. The sign-in lockout keys of earlier releases
(`otp:sign_in:<address>`) are no longer read: a lock that runs at the upgrade ends early, and
`emailSignIn.purge` deletes those rows.

Migration `0014_totp_pending_purge.sql` (D1: `0011_totp_pending_purge.sql`) adds a partial index
on `created_at` of the pending rows of `identkit_totp_factors`, for `totp.purge`. It changes
nothing else, so the previous release runs on the new schema; `totp.purge` also works before it,
with a scan of the table.

A custom store needs the method `totp.purgePending({ createdBefore, limit })` for `totp.purge`.
It is optional in the type; `totp.purge` throws `NotConfiguredError("store.totp.purgePending")`
without it, and every other call runs. It deletes only pending factors and keeps one that a
concurrent `activate` activated.

Migration `0013_recovery_codes.sql` (D1: `0010_recovery_codes.sql`) adds the table
`identkit_recovery_codes`, with a foreign key to the account that deletes the codes with it. It
changes nothing else, so the previous release runs on the new schema. Apply it before you turn on
the option `recoveryCodes`.

A custom store needs the member `recoveryCodes` (`replaceSet`, `consume`, `summary`,
`deleteSet`, `deleteAllForAccount`) to use recovery codes. It is optional in the type, so a
custom store from an earlier release still compiles. `replaceSet` deletes the account's codes
and inserts the new set atomically, serialized per account. `consume` marks one unused code as
used in one conditional write, so of concurrent calls with the same code exactly one gets it. The
store contract tests check both with concurrent calls. `deleteSet(accountId, setId)` deletes one
set and returns the count; it leaves a newer set of the account alone.

The e-mail code rules of 0.6.0 change the store contract:

- `OtpFlowRecord.clientDigest` (`string | null`): `otp.insert` stores it and `otp.findById`
  returns it.
- `otp.supersedeOpen({ addressDigest, purpose, clientDigest }, at)` supersedes only the open
  flows of that client; a null `clientDigest` matches only flows without one.
- `windowCounts` is required, with `get(key)` (reads only) and `reset(key)` besides `reserve` and
  `purge`. `createIdentkit` throws `NotConfiguredError("store.windowCounts")` for a store without
  it, also with every send limit off: the address count always uses it.
- `throttle.resetPrefix(prefix)` resets every key that starts with the prefix, compared
  character by character (no collation, no pattern characters).
- `throttle.purge({ prefix, before, limit })` and `otp.purge({ before, limit })`: see the
  comments of the type `IdentkitStore`. A throttle purge never deletes a running lock.

A custom store needs `challenges.purge({ before, limit })` to use `passkeys.purge`. It deletes
at most `limit` challenges of any purpose whose `expiresAt` is before `before` and returns how
many. It is optional in the type, so a custom store from an earlier release still compiles and
runs; `passkeys.purge` throws `NotConfiguredError("store.challenges.purge")` for a store without
it. A purge that races with `consumeByDigest` must leave the challenge gone, removed by exactly
one of them.

A custom store needs the member `oidcLinks` (`insert(link, { exclusive })`, `findByKey`,
`listByAccount`, `delete`) to use OIDC sign-in. It is optional in the type, so a custom store
from an earlier release still compiles; `createIdentkit` throws `NotConfiguredError` if the
option `oidc` is set and the store has no `oidcLinks`. An exclusive insert must be atomic per
account: two concurrent exclusive inserts for one account leave at most one link.

### D1 store

`createD1Store(db, options?)` from `identkit/d1` takes a Cloudflare D1 binding (`env.DB`). The
parameter type `D1DatabaseLike` is the part of `D1Database` that the store uses, so identkit
needs no Cloudflare types at runtime.

```ts
import { createIdentkit } from "identkit";
import { createD1Store } from "identkit/d1";

// Inside the fetch handler: the binding comes with each request's `env`.
const identkit = createIdentkit({ ...options, store: createD1Store(env.DB) });
```

Read replication: pass the plain binding `env.DB`, which reads from the primary database. A D1
session from `env.DB.withSession()` can read from a read replica that lags behind the primary.
With the default constraint `"first-unconstrained"`, or with a bookmark from an earlier request,
a revoked session can still validate, a disabled account can still read as active, and a new
lockout can read as not yet set. So `createD1Store` refuses a D1 session (an object with
`getBookmark`) and throws a `TypeError`. If you want a session, start it with
`env.DB.withSession("first-primary")` and state that with the option:

```ts
// Inside the fetch handler: a new session and a new store for each request.
const db = env.DB.withSession("first-primary");
const store = createD1Store(db, { sessionConstraint: "first-primary" });
```

Only the first query of a `"first-primary"` session goes to the primary. Later queries of the
session can go to a read replica that is as recent as that first query (Cloudflare,
[D1 read replication](https://developers.cloudflare.com/d1/best-practices/read-replication/),
read 2026-11-27). Inside one request this reads as a request that came a moment earlier. A
session that lives longer does not: if you keep the session or the store at module scope, or
pass it on to a later request, a revoked session can validate after the revocation. So start a
new session and a new store in each request (each Worker invocation), as in the example.

The store cannot read the constraint of a session, so the option is your statement. Never set it
for a session with another constraint, from a bookmark, or from an earlier request. The store
detects a session by its `getBookmark` method. Never wrap a session in a hand-written object
(for logging or metrics) that drops `getBookmark` to pass this check: the store then takes the
session as the plain binding. A wrapper must forward `getBookmark`, or wrap only the plain
binding.

Its schema lives in `migrations-d1/`, separate from the PostgreSQL files. Every table and index
starts with `identkit_`, so the schema can share one D1 database with the tables of your
application. Apply it in one of two ways, and do not mix them for one database, because each
keeps its own record of applied files:

- `await migrateIdentkitD1(env.DB)` from a deployment script or an admin route. It works without
  a file system (the SQL ships as strings in `D1_MIGRATIONS`), runs each file as one `batch()`
  (one transaction), records it in `identkit_migrations` with a SHA-256 checksum of its SQL and
  skips applied files. If the SQL of an applied file changed, it throws. Concurrent runs apply
  each file once. It refuses a file with two statements on one line, because D1 would run both
  unchecked. A record table from an earlier runner without checksums gets the column; a file
  recorded there without a checksum is refused.
- `wrangler d1 migrations apply`. Declare a second binding to the same database with its own
  migrations folder and table:

  ```toml
  [[d1_databases]]
  binding = "IDENTKIT_DB"
  database_name = "app"
  database_id = "<the id of your database>"
  migrations_dir = "node_modules/identkit/migrations-d1"
  migrations_table = "identkit_wrangler_migrations"
  ```

  Then run `wrangler d1 migrations apply IDENTKIT_DB --remote`. You can also copy the files into
  your own migrations folder, in order.

Storage format: every time is an INTEGER of milliseconds since the Unix epoch, so SQLite
compares times as numbers. A boolean is INTEGER 0 or 1. A list (session auth methods, passkey
transports) is a JSON array in TEXT. A public key is a BLOB. Allowed values of enumerations are
checked when a row is read, not by CHECK constraints, because SQLite cannot change a CHECK
without rebuilding the table.

Migration rule: every D1 migration after `0001_initial.sql` is additive. It adds tables,
indexes or columns, and never drops or renames. A new column is nullable or has a default
(`NOT NULL` only with `DEFAULT`). So the previous Worker version runs on the new schema while a
deployment rolls out. A test enforces the rule on the files.

Atomicity: D1 has no interactive transactions. D1 runs the statements of a database one after
another, and each statement and each `batch()` is atomic. Each guarded store call is one
conditional statement (`UPDATE ... WHERE <expected state> RETURNING`, an upsert, or
`DELETE ... RETURNING`), or one `batch()` (`enrollment.issue`). `throttle.reserve` reads the
state, applies `applyThrottle`, and writes with a compare-and-set on every stored field; if a
concurrent call changed the state first, it reads again. After `throttleRetries` lost rounds
(default 16, `D1_DEFAULT_THROTTLE_RETRIES`) it throws `D1ThrottleContentionError`, and the
attempt does not pass. The store contract tests, with their concurrency cases, run against a
local D1 (miniflare).

Query limit: D1 allows 50 queries per Worker invocation on the Workers Free plan and 1000 on
Workers Paid; a `batch()` counts as one query (Cloudflare,
[D1 limits](https://developers.cloudflare.com/d1/platform/limits/), read 2026-11-27). Each round
of `throttle.reserve` is at most two queries (a read and a conditional write), so one `reserve`
makes at most `2 * throttleRetries` queries: 32 with the default. A test counts the queries of
the identkit calls that reserve a throttle (e-mail code sign-in, TOTP enrolment, TOTP second
factor, TOTP step-up, e-mail code step-up, approval by code confirmation) and checks that each
stays within 50 even when `reserve` loses every round but the last. The limit counts every query
of the invocation, also the queries of your application and of other identkit calls in the same
request (for example a `sessions.validate` in middleware). On Workers Free, the heaviest call
under the worst contention leaves only a few queries for them. If the limit is hit anyway, the
query throws and the attempt does not pass. On Workers Paid you can raise `throttleRetries`; on
Workers Free keep the default or lower it.

The purge rule under "Operator duties" applies to D1 too, with times in milliseconds, for
example `window_start < ?1 AND (locked_until IS NULL OR locked_until < ?1)` with `?1` set to
`Date.now() - 30 * 86_400_000`.

## Operator duties

identkit leaves these to the consumer:

- Purge old rows. identkit does not delete them (see "Storage"), revoked and expired API tokens
  included. The OAuth tables are the exception: call `oauth.purge()` on a schedule, for example
  daily; it deletes expired grants, codes and access tokens, old registration counts and unused
  or idle clients, and records the ends. Call `agents.purge()` on a schedule
  too, if you use agents; it deletes agents that ended `retentionDays` ago. Call
  `sendLimits.purge()` on a schedule; it deletes old send counters, address counts and OAuth
  registration counts. Call `emailSignIn.purge()` on a schedule; it deletes code and link flows
  that expired more than a day ago, cooldown gates last used more than a day ago, and sign-in
  lockout keys by the rule below with `N` of one day plus `emailOtp.lockout.windowSeconds` (the
  address count bounds their guesses). Call
  `invitations.purge()` on a schedule, if you use invitations; it deletes invitations accepted,
  ended or expired `retentionDays` ago. Call `passkeys.purge({ limit? })` on a schedule; it
  deletes challenges of every purpose that expired more than five minutes ago, at most `limit`
  (default 1000, at most 10000), and returns how many. Call it again while it returns `limit`.
  It never deletes a live challenge while the clocks of your instances differ by less than five
  minutes. Run it from one instance: two runs over the same rows wait on each other and can
  deadlock on PostgreSQL.
  Call `totp.purge()` on a schedule, if you use TOTP; it deletes pending enrolments that
  expired more than five minutes ago.
  Each `passkeys.startSignIn` and each `emailSignIn.requestCode` or `requestLink` writes rows
  without authentication (a challenge; a flow, a send gate per address and client, and a mail, in
  both recipient modes), so without these scheduled purges the tables grow with every call. Limit
  these routes too (the `rateLimit` hook of `identkit/web`, or an edge rule): a purge removes
  rows only after they expire.
- Purge `identkit_throttles` only by this rule, or not at all. A deleted row resets the failure
  counts and the lock length of its address or account, and gives an attacker a fresh set of
  guesses. The rule deletes rows that are idle: their last window started and their last lock
  ended more than `N` days ago. It never deletes a running lock. It does delete rows with a
  failure count or a lock count above zero, by design: a success deletes the row, so every
  stored row has one. After a purge the key starts from zero: `maxConsecutiveFailures`
  attempts, then one per lock end while the lock length grows back to `maxLockSeconds`. With
  `maxConsecutiveFailures` 100, a window of 10 per 900 s and locks from 900 s to 86,400 s (the
  TOTP example values) that is 106 attempts in the first day (100, then 6 lock ends; a test
  checks this count), then about one per day. An attacker who keeps guessing keeps the row
  fresh and is never purged; one who waits `N` days between bursts gains at most about 106
  attempts per key per `N` days. Choose `N` of at least one day, so no running window is
  purged, and from your risk analysis (30 days is an example, not a recommendation from a
  standard):

  ```sql
  DELETE FROM identkit_throttles
  WHERE window_start < now() - interval '30 days'
    AND (locked_until IS NULL OR locked_until < now() - interval '30 days');
  ```

- TOTP lock: the failure count is per account and shared by sign-in, step-up and code
  approvals, so anyone with the first factor (for example access to the owner's mailbox) can
  lock TOTP for the account. Alert on `totp.locked`. Give owners a support path that checks who
  they are and then calls `accounts.unlock(accountId)`, and offer a passkey or recovery codes as
  a second way in. Recovery codes have their own lock, which the same person can trigger; a
  passkey has none. Choose `totp.lockout.maxLockSeconds` from how fast that path answers: it
  bounds how long one lock keeps the owner out, and identkit refuses more than one day. A shorter
  value also lets a persistent guesser try more often after `maxConsecutiveFailures`, one attempt
  per lock end.
- Restrict `accounts.unlock` and `accounts.unlockAddress` to an operator role, like every other
  administrative call.
- Recovery codes: alert on `recovery_code.redeemed` and `recovery_code.locked`. After an
  unexpected `recovery_code.redeemed`, call `passkeys.revokeEnrollmentTokens(accountId)` (the token
  that the redemption issued stays live until it expires or is used), and revoke the lost factor.
  `recoveryCodes.revoke`, `passkeys.revoke`, `totp.revoke` and the removal of the last factor
  already end the account's enrollment tokens. After a redemption, ask the owner to generate a new
  set once the new passkey works. Before you remove the
  option `recoveryCodes`, delete the codes (`recoveryCodes.revoke(accountId)` per account, or
  `DELETE FROM identkit_recovery_codes`): without the option, identkit does not delete them when
  the last factor goes, so old codes can work again after you turn the option on later.
- A custom store (your own `IdentkitStore`) must apply the throttle rules in
  `throttle.reserve`: call `applyThrottle(state, at, rule)` from `identkit` on the stored state
  (`null` for a key without a row) inside one atomic section, store every field of `next`, and
  return `result`. A store that skips a field compiles, but skips a limit. The other two
  throttle calls:
  - `throttle.peek(key, at)` returns the stored `lockedUntil` while `at` is before it, else
    null. It writes nothing.
  - `throttle.reset(key)` removes every field of the key; the PostgreSQL and D1 stores delete
    the row.
    A reset that clears only the attempts keeps the consecutive count and the lock length, so a
    success or an unlock stays incomplete.

  A store does not need `lockDuration`: `applyThrottle` computes the lock. The PostgreSQL store
  expects the isolation level READ COMMITTED, the PostgreSQL default. Under REPEATABLE READ or
  SERIALIZABLE, the `lastUsedAt` write of `apiTokens.verify` treats a serialization failure or a
  deadlock (SQLSTATE 40001 or 40P01) as a lost race: no write, no event, and `verify` still
  returns `valid`. `challenges.consumeByDigest` runs once more after such a failure and answers
  null after a second one, so the ceremony fails and the challenge stays until it expires.

- Pass the client IP or its IPv6 /64 as `clientKey` to `emailSignIn.requestCode` and
  `requestLink` (see "Send limits"). identkit then limits sign-in mails per client and per
  address and scopes the code lockout to the client; there is no total limit, so alert on your
  mail provider's quota. Alert on the audit event `address.attempts_exhausted`. Limit the other
  unauthenticated calls in your HTTP layer, per client and in total: `startSignIn`, every verify
  route, every route that calls `apiTokens.verify` or `agents.validate`, and the OAuth token,
  revocation and authorization routes. identkit limits guesses per address and per account,
  sign-in mails per client and per address, and for OAuth only registrations. Pass `addressKey`
  to `oauth.register` (for example the IPv4 address or the IPv6 /64) so the per-address limit
  applies.
- With `signInMailRecipients: "known"`, give the mail sender a `defer(task)`. identkit records
  the audit event first, then calls `defer` once for every address and returns. Your `defer`
  must keep the task and start it one macrotask after the handler returns: collect the tasks of
  a request, then pass them to `ctx.waitUntil` behind `scheduler.wait(0)` in a Worker, or to
  `setImmediate` in Node. A task that starts inside `defer` makes the response time show whether
  a mail went out. The task never throws (a sender error becomes `otp.send_failed`) and sends at
  most once. Tasks run in no fixed order, so a superseded code can arrive after the newer one
  (only the newest works). A task that never runs, because the process ends first, loses the mail
  without a trace; use a durable queue if that matters. In a Worker, collect the tasks of the
  request, create identkit per request (it holds no state of its own), and pass the tasks to
  `waitUntil` after the handler, also when it throws:

  ```ts
  export default {
    async fetch(request, env, ctx) {
      const tasks: (() => Promise<void>)[] = [];
      const identkit = createIdentkit({
        ...options(env),
        mail: { ...mailSender(env), defer: (task) => void tasks.push(task) },
      });
      try {
        return await handle(request, identkit);
      } finally {
        // Start the sends one macrotask later, so no synchronous sender work runs before the
        // handler settles.
        ctx.waitUntil(scheduler.wait(0).then(() => Promise.all(tasks.map((task) => task()))));
      }
    },
  } satisfies ExportedHandler<Env>;
  ```

  identkit uses `defer` only in this mode. With `any`, the sender is awaited and its error goes
  up, as before.

- OAuth: set a static `issuer` (your public URL) in production, never one from the request.
  Cap request bodies before you read them. To move from an earlier system, import clients and
  grants before the switch, at low traffic (a re-run is safe), set `legacy.until` to the latest
  legacy refresh expiry, and remove the verifiers after it.
- Treat audit events as personal data where the payload is. Approval events carry
  `payloadHash`, a plain SHA-256 of the approved payload. If the payload has low entropy (for
  example an account number and an amount), a reader of the audit log can find it by trying
  values. Put a random id into every payload that you hash.
- Keep `identkit/testing` out of production code. Its fake adapters verify nobody, and its fake
  OIDC provider signs in anyone.
- OIDC: register the exact `redirectUri` at each provider, keep the client secret in a secret
  store and rotate it before the provider's expiry (Entra secrets expire), and add the optional
  claims `email` and `xms_edov` to a Microsoft app registration if addresses should bind (and
  `acct` if members of federated domains sign in). Pass one
  `createJwksCache()` from module scope. Limit `oidc.begin` and the callback route in your HTTP
  layer like every unauthenticated route. Before a switch-over, import the existing links.
- Invitations: expose `create`, `resend`, `revoke`, `get`, `list` and `purge` only to the people
  you allow to invite, and pass their id as `limitKey`. Keep the token across the sign-in and
  accept only on an explicit click (see "Invitations"); never accept from an id in a URL.
- Sign-in links and invitations: serve the link pages with `Referrer-Policy: no-referrer`,
  redeem and accept only from a POST, and limit those routes like every verify route.
- Agents: check in `agents.admit` that the principal holds the scopes it delegates, and check
  the principal's current rights on every agent request; identkit knows only `allowedScopes`.
  Decide whether a sign-out everywhere ends agents, and call `agents.revokeAll` there if it
  should. Apply the migration (PostgreSQL 0008, D1 0006) before you deploy.
- D1 with device sessions: run these two queries on a schedule, for example daily. Each must
  return no rows. The first finds more than one live device session for one account and device,
  the second finds two sessions with the same previous token. On PostgreSQL unique indexes hold
  both rules. On D1 the indexes are plain, because a unique index on an existing table is not
  additive, and additive D1 migrations let the previous Worker version run during a rolling
  deploy. The D1 store keeps both rules in its batches; the queries check them. A row of the
  first query names an account and a device: call `devices.list(accountId)` and revoke the
  live sessions of that device with `devices.revoke`. A row of the second query holds only a
  digest: select the sessions with that `previous_token_digest` (`id` and `account_id`) and
  revoke each with `devices.revoke`.

  ```sql
  SELECT account_id, device_id, COUNT(*) AS sessions
  FROM identkit_sessions
  WHERE revoked_at IS NULL AND kind = 'device'
  GROUP BY account_id, device_id
  HAVING COUNT(*) > 1;

  SELECT previous_token_digest, COUNT(*) AS sessions
  FROM identkit_sessions
  WHERE previous_token_digest IS NOT NULL
  GROUP BY previous_token_digest
  HAVING COUNT(*) > 1;
  ```

## Upgrade to 0.10.0

0.10.0 tightens several checks, seals secrets in a new form and adds purge calls. Read "Breaking
changes" before you deploy. Read the other groups for the features you use. The items are numbered
through, so that you can refer to one.

### Breaking changes

1. TOTP lock: `totp.lockout.maxLockSeconds` accepts at most 86400 (1 day, exported as
   `MAX_TOTP_LOCK_SECONDS`), down from 30 days. Anyone with the first factor can trigger the TOTP
   lock, so it must not keep the owner out longer. A config above 86400 now fails at
   `createIdentkit` with a `ZodError` on `totp.lockout.maxLockSeconds`; lower it before the
   upgrade. The e-mail code and recovery code locks keep their bound of 30 days.
2. Sealed values: `createAesGcmSealer` seals new values in the form `v2.` instead of `v1.`. No
   configuration change: the same `keys` and `activeKeyId` work. Each context encrypts under its
   own key, derived from the configured key with HKDF-SHA-256. The length of a context, and so of
   `oauth.issuer`, now has a limit, see item 5. Values in the `v1.` form still open, so stored
   TOTP secrets and OIDC transactions in flight during the deploy keep working. OAuth consent
   tickets in flight do not, see item 6.
3. Rolling deploy: while 0.9.x and 0.10.0 instances serve traffic side by side, 0.9.x instances
   cannot open `v2.` values. An OIDC sign-in started on 0.10.0 fails if its callback reaches
   0.9.x, an OAuth consent ticket from 0.10.0 does not open for a decision on 0.9.x, and a TOTP
   factor enrolled on 0.10.0 throws `SealedSecretError` on 0.9.x. Switch all instances at once,
   or accept these failures for the length of the rollout.
4. Rollback: 0.9.x cannot open any value that 0.10.0 sealed: TOTP factors enrolled or resealed
   after the upgrade, transactions and tickets issued by 0.10.0, and values your own code sealed
   with `createAesGcmSealer().seal`. Reseal nothing before you are sure you stay on 0.10.0, and
   expect TOTP factors enrolled after the upgrade to need a new enrolment after a rollback.
5. Own code on sealed strings: code that parses the sealed string or checks the `v1.` prefix must
   accept `v2.`. The sealed form is the same length. Code that decrypts a sealed string itself,
   outside identkit, must derive the AES key per context first: HKDF-SHA-256 over the configured
   key, empty salt, info `identkit/sealed/v2\0<context>`, 32 bytes of output. The additional data
   is `identkit/sealed/v2\0<keyId>\0<context>`. A context may have at most 1005 bytes in UTF-8:
   Node.js accepts at most 1024 bytes of HKDF info, and the prefix takes 19. `seal` throws a
   `RangeError` for a longer context on every runtime, workerd included, so that a value sealed
   there also opens on Node.js; before, it had no limit. The context of the OAuth consent ticket
   contains `oauth.issuer`, so the issuer may have at most 979 bytes in UTF-8. With a longer one,
   `createIdentkit` still passes and `authorize.begin` throws. If you implement `SecretSealer`
   yourself, nothing changes for you.
6. OAuth consent: the consent ticket is bound to the issuer. Tickets that 0.9.0 sealed do not open
   after the upgrade: a consent page open during the deployment answers `invalid_ticket`, and the
   client starts again. Deploy at low traffic, as for a sealer key change.
7. OAuth `authorize.begin` answers `invalid_request` for a `state` with a control character
   (U+0000 to U+001F, U+007F to U+009F), and for a request whose consent ticket would be over
   8192 characters. Before, `begin` returned such a ticket and `approve` refused it as
   `invalid_ticket`.
8. OAuth `legacy` verifiers (see "Import and legacy tokens"; no change if you set no
   `oauth.legacy`): a verifier no longer gets a token that starts with `devices.prefix` or
   `agents.prefix`, or one of exactly 43 base64url characters (the shape of an interactive session
   token). Before, it got them, and also live device, agent and session tokens. If your earlier
   system issued tokens of exactly that shape, they now fail and their clients must authorize
   again. To keep them working, set `oauth.legacy.acceptSessionShapedTokens` to `true`.
9. Google sign-in binds only an address that Google hosts. A first Google sign-in with a verified
   address that does not end in `@gmail.com` and has no `hd` claim of its domain is refused with
   `unhosted_address` (before: it bound to the account of that address, or created one with
   `createAccountOnFirstSignIn`). A subject that already has a link signs in as before. To keep the
   old behaviour, set `trustUnhostedVerifiedEmail: true` on `googleProvider`, and read the risk
   under binding rule 4 first. Review the links from before the upgrade, see item 27.
10. `oidc.importLink` returns `account_disabled` for an account that is not active, also for a link
    that exists already. It throws `InvalidArgumentError` if no configured provider signs in the
    link (none of its kind, or for `oidc` none with its issuer): configure the provider before the
    import. A migration that skips disabled accounts must run `importLink` for them again after
    they are enabled; before 0.10.0 their links were imported.
11. `devices.refresh` answers the new refusal `key_required` when `requireKey` is on and the
    session has no key. Before, only `create` checked `requireKey`, and a keyless session from
    before the switch kept its refresh chain (up to `refresh.maxChainSeconds`). Such a device now
    keeps its session until the fixed or idle end, then signs in again and calls `create` with a
    key. A device that lost the answer of a refresh made before the switch holds only the previous
    token, which `validate` refuses: it signs in again at once. To end keyless sessions at once,
    call `devices.list` for every account (there is no listing across accounts, so enumerate the
    accounts yourself) and `devices.revoke` each session whose `device.keyAlgorithm` is `null`.
12. `jwt.issue` and `jwt.sign` throw if `signer.publicKeys()` does not list the active key exactly
    once as a valid public key of its `alg`. Before, they returned a token that every `verify`
    refused. An external `JwtSigner` must publish its active key. The check covers the listing
    only: a wrong public key under the active `kid` still gives tokens that no `verify` accepts.
13. `identkit/web`: the handler now calls your `rateLimit` also for `GET /oidc/callback`, with the
    route `oidcCallback`, before the code exchange with the provider. A refusal there redirects
    (303) to `errorUrl?error=oidc_failed` and clears the transaction cookie; a `rateLimit` that
    throws there goes to `onError` and redirects the same way. A `rateLimit` that limits every
    route it sees now also limits this callback; add `oidcCallback` to a list of limited routes.
14. Types: an exhaustive `switch` needs new cases. `OidcRefusal` and `ProviderIdentity["address"]`
    gain `unhosted_address`, `OidcImportResult` gains `{ status: "account_disabled" }`, and
    `RefreshDeviceSessionRefusal` gains `key_required`. A type that implements `Passkeys` or `Totp`
    by hand needs the new method `purge`.

### Runtime and migrations

15. identkit supports Node.js 22.12 and later. 0.9.0 asked for Node.js 24 or later. A deployment
    on Node.js 24 or later needs no change.
16. Migrations: PostgreSQL `0014_totp_pending_purge.sql`, D1 `0011_totp_pending_purge.sql`. One
    partial index, additive; apply it before or after the deploy. No other change of 0.10.0 needs
    a migration.

### OAuth registration counts

17. Dynamic client registrations count in the store member `windowCounts`, like the send limits.
    The counts move from `identkit_oauth_registration_counts` to `identkit_window_counts`, with
    the keys `oauth:registrations` and `oauth:registrations:address:<digest>`. Both tables exist
    since 0.6.0, so this needs no change in the API and no migration.
18. Transition budget: on each UTC day on which instances of 0.9.0 and of 0.10.0 both serve (a
    rolling deploy, a rollback and a new deploy), each address and the deployment can register up
    to twice its daily maximum, because the two releases count in different tables. identkit does
    not carry the old counts over.

### Purge calls

19. New `passkeys.purge({ limit? })` deletes expired challenges. Before, an operator removed them
    with their own job. Call it on a schedule, as the other purge calls (see "Operator duties"). A
    job of your own on `identkit_challenges` can stay or go; identkit does not depend on it. The
    index on `expires_at` exists since `0001_initial.sql`.
20. New `totp.purge({ limit? })` deletes pending enrolments that expired more than five minutes ago
    (default 1000 per call, at most 10000). Call it on a schedule; a job of your own on
    `identkit_totp_factors` can stay or go.
21. `oauth.purge` deletes the old rows in `identkit_oauth_registration_counts` and the ended
    counters in `identkit_window_counts`, send counters included (at most 10000 ended window
    counters per call), and adds both to `registrationWindows`. `sendLimits.purge` deletes the same
    `windowCounts` rows, so a schedule of either call keeps the table small.
22. Audit: a device proof whose challenge `passkeys.purge` already deleted (sent more than five
    minutes after it expired) records `device_session.proof_failed` with reason
    `unknown_challenge`. Before, it recorded `expired_challenge`, or `wrong_session` for a challenge
    of another session. An alert on `unknown_challenge` can fire more often.

### Secrets and key rotation

23. To move stored TOTP secrets to the `v2.` form, call `totp.reseal(accountId)` for every account
    with a TOTP factor (stored values that start with `v1.`), once a rollback is no longer an
    option (item 4). A key rotation does this anyway. A pending enrolment keeps its `v1.` value
    until it is confirmed and resealed, or until `totp.purge` deletes it.
24. `totp.reseal` tries up to three times: after a lost compare-and-set it reads the factor again.
    It returns false only if the account has no active factor. Before, it returned false also for a
    lost compare-and-set. If every attempt loses, it throws the new `TotpResealConflictError` (code
    `totp_reseal_conflict`, exported from `identkit`).
25. Key rotation has a new order of steps, with `totp.purge` before you drop the old key: see
    "Secret storage and rotation".
26. `jwt.jwks()` no longer throws for a malformed or twice listed key. It leaves the key out and
    serves the others; the new option `onKeyError` receives an error for each. Before, one bad key
    made every `jwks()` call throw. Set `onKeyError` in production, so that a left-out key is
    logged.

### Accounts, sessions and links

27. Google links that a first sign-in bound before 0.10.0 under the old rule (item 9) stay, and
    keep signing in by `sub`. Review them. identkit has no call that lists all links:
    `oidc.listLinks(accountId)` lists the links of one account, and identkit does not store the
    address or `hd` of the token that bound a link. So list the Google links from a first sign-in
    whose account address is not on `gmail.com` in the database (PostgreSQL and D1):

    ```sql
    SELECT l.id, l.account_id, a.email, l.subject, l.created_at
    FROM identkit_oidc_links l
    JOIN identkit_accounts a ON a.id = l.account_id
    WHERE l.provider = 'google' AND l.source = 'sign_in'
      AND lower(a.email) NOT LIKE '%@gmail.com';
    ```

    `created_at` is a timestamp on PostgreSQL and epoch milliseconds on D1. A row on a domain that
    you know is a Google Workspace domain is likely sound. For any other row, confirm with the
    person (for example by an e-mail code sign-in) or remove the link with
    `oidc.removeLink(accountId, linkId)`, which also revokes the account's sessions.

28. `accounts.disable` revokes the account's passkey enrollment tokens and records
    `enrollment.revoked` with reason `account_disabled`. A token issued before the disable does not
    work after a re-enable: issue a new one. `AllSessionsRevokedHookError` gains the field
    `enrollmentRevocationError`. The disable after a failed passkey or TOTP enrolment cleanup
    revokes them too, and a store error on one step no longer skips the steps after it.
29. `apiTokens.create` and `apiTokens.import` read the account status again after the insert. If a
    parallel `accounts.disable` ran, they delete the new token and return `account_disabled`, or
    `no_account` if the account was deleted in between.
30. `approvals.verify` with a passkey signature checks the session again after the assertion, as the
    code confirmation does. A session that ended during the ceremony yields `failed` (`invalid`),
    and `approval.failed` records the reason `session_gone`.
31. Identity verification: a vendor success for an account that is no longer active, or with a
    blank `personKey`, ends as `failed` (reason `account_disabled`, `no_account` or
    `invalid_person_key`) and links no person. Exception: an account that already holds this
    person ends as `verified`, also if it was disabled after `start`.
32. `totp.remove` revokes the other sessions of the account also when it answers `not_found`, as
    `passkeys.remove` does. A retry after `SessionsNotRevokedError` now completes the revocation. A
    call on an account without a TOTP factor (after a fresh step-up) now also ends its other
    sessions.

### Custom stores

33. The new store methods are optional in the type, so a custom store of 0.9.0 still compiles and
    runs. The built-in stores implement them.
    - `challenges.purge({ before, limit })`: until the store has it, only `passkeys.purge` throws
      `NotConfiguredError("store.challenges.purge")`.
    - `totp.purgePending({ createdBefore, limit })`: until the store has it, only `totp.purge`
      throws `NotConfiguredError("store.totp.purgePending")`.
34. `oauth.reserveRegistration` is deprecated; identkit no longer calls it. A custom store keeps it
    until 1.0; a new store may implement it as `() => Promise.reject(new Error("not used"))`. 1.0
    removes it and drops `identkit_oauth_registration_counts`.
35. PostgreSQL store: under a `REPEATABLE READ` or `SERIALIZABLE` default,
    `challenges.consumeByDigest` runs once more after a serialization failure or deadlock (SQLSTATE
    40001 or 40P01) instead of throwing. It answers null if a concurrent call deleted the row, else
    it returns the row. After a second such failure it answers null; the challenge stays, and a
    later call can consume it until it expires. `enrollment.issue`,
    `enrollment.revokeAllForAccount` and `recoveryCodes.replaceSet` now run in READ COMMITTED.
    Under a `REPEATABLE READ` default, two concurrent calls for one account on an earlier release
    could leave a second open enrollment token, an open token after a revocation, or a second set
    of recovery codes. `migrateIdentkit` now runs each file in READ COMMITTED: under a
    `REPEATABLE READ` default, a run that waited for a concurrent run failed with an error such as
    "relation already exists". On an empty database, a run also no longer fails when a concurrent
    run creates the table `identkit_migrations` at the same moment.

### React hooks

36. `usePasskeySignIn` (`identkit/react`) shows no error when the browser refuses the autofill
    request with `NotSupportedError`: `autofill` turns `ended` and the button still works. Before,
    `error` held `webauthn_failed`. Every other browser failure of the autofill request still
    shows as `error` (see "usePasskeySignIn" in docs/react.md).

## Upgrade to 0.9.0

0.9.0 adds the entries `identkit/web` (Fetch handler), `identkit/web/contract` and
`identkit/react` (headless React hooks and a typed browser client) to the package. No change in
the core API. The packages `@identkit/web` and `@identkit/react` were never published, so there
is nothing to migrate from npm. If you built them from the repository, change the imports:

1. `@identkit/web` becomes `identkit/web`.
2. `@identkit/web/contract` becomes `identkit/web/contract`.
3. `@identkit/react` becomes `identkit/react`.
4. Remove `@identkit/web` and `@identkit/react` from your dependencies. `identkit/react` needs
   `react` 19, an optional peer dependency of `identkit`.

## Upgrade to 0.8.0

0.8.0 adds recovery codes (see "Recovery codes" under "How the rules work"). Without the option
`recoveryCodes`, only `totp.revoke` and `totp.remove` change at runtime (items 7 and 8). Type
additions can stop a build:

1. `AuditEventType` gains `recovery_codes.generated`, `recovery_codes.revoked`,
   `recovery_code.redeemed`, `recovery_code.redeem_failed` and `recovery_code.locked`. An
   exhaustive `switch` over it stops compiling.
2. `AuditEvent` gains the optional fields `setId`, `recoveryCodeId`, `count` and `remaining`.
3. `HashPurpose` gains `recovery-code`. An exhaustive `switch` or a `Record<HashPurpose, ...>`
   over it stops compiling; a custom `SecretHasher` needs no change.
4. `Identkit` gains the service `recoveryCodes`. A type that implements `Identkit` by hand needs it.
5. Optional additions: the configuration section `recoveryCodes`, the policy field `recoveryCodes`
   (default `all`), the store member `recoveryCodes`, the option `recoveryCodes`, the error
   `RecoveryCodeNotifyError` and the schema `recoveryCodeOptionsSchema`.
6. Migrations: PostgreSQL `0013_recovery_codes.sql`, D1 `0010_recovery_codes.sql`. Apply them before
   you turn on the option. A release without the option does not read the table.
7. Runtime, also without the option: `totp.revoke` now revokes the account's open enrollment
   tokens, as `passkeys.revoke` does, and records `enrollment.revoked` with reason `totp_revoked`
   if it ended any. Issue a token for a recovery after the revoke, not before it.
8. Runtime, also without the option: `totp.remove` on an account without a TOTP factor answers
   `step_up_required` to a session without a fresh step-up. 0.7.0 answered `not_found` first.
9. Error shape, only with the option `recoveryCodes`: `passkeys.remove`, `passkeys.revoke`,
   `totp.remove`, `totp.revoke` and `recoveryCodes.revoke` throw an `AggregateError` only when a
   store step of the cleanup fails and another step fails too, and `auditError` can then hold
   one. A value that is no object, thrown by a cleanup step, goes up as
   `Error(String(value), { cause: value })`. Without the option, no error changes shape: the
   first error goes up as in 0.7.0.
10. Store contract: a custom store adds `recoveryCodes.deleteSet` to use the option.

## Upgrade to 0.7.0

0.7.0 has no breaking change: configuration, policies, results, the store contract, the audit
types and the migrations stay as in 0.6.0. It adds options for operator consoles with long
sessions:

1. Configuration: `sessions.idleTimeoutSeconds` accepts 60 to 604800 (7 days), up from 86400
   in 0.6.0. The absolute timeout keeps its bounds and must still be at least the idle timeout.
2. Policy: `privilegedSecondFactor` (`required`, the default, or `as_policy`). With `as_policy`,
   a privileged account follows `secondFactor` and `secondFactorMethods` like any other account,
   and identkit does not call `isPrivilegedAccount` at sign-in. Ask for a fresh step-up for
   sensitive actions (see "Step-up per request").
3. `sessions.requireStepUp(token, { methods?, maxAgeSeconds? })`: `maxAgeSeconds` (1 to 3600)
   shortens the step-up window for one call; it never lengthens `stepUp.validitySeconds`.
4. Mail: `emailSignIn.requestCode`, `emailSignIn.requestLink`, `stepUp.requestEmailCode`,
   `invitations.create` and `invitations.resend` take an optional `context`, which the mail
   sender receives unchanged (see "Mail context"). A sender that ignores the field needs no
   change.
5. `readSessionToken(headers, { cookieName })` reads the session token from the `Cookie` header
   (see "Cookies").
6. Documentation: the PostgreSQL store and migrations follow the connection's `search_path`, and
   the migration role needs `USAGE` and `CREATE` on that schema (see "Storage").

## Upgrade to 0.6.0

0.6.0 hardens e-mail code sign-in against an attacker who locks an address or guesses from many
networks. It breaks configuration, results, the store contract and the audit types:

1. Configuration: `emailOtp.code` is required (example `{ alphabet: "digits", length: 8 }`).
   Mail templates and code inputs with six boxes must take the configured length. The export
   `OTP_DIGITS` is removed; read the length from your `emailOtp.code` setting.
2. Configuration: `emailOtp.addressLockout` is renamed `emailOtp.lockout`. For sign-in it now
   counts per address and client, for step-up per address as before.
3. Configuration: `emailOtp.addressAttempts` is required, and its `max` must lie above the most
   checks that `emailOtp.lockout` lets one client make in the window (see "How the rules work").
   The example `{ max: 20, windowSeconds: 86400 }` is an assumption; see "Guess odds".
4. `clientKey` is required on `emailSignIn.requestCode` and `requestLink` (1 to 256 characters,
   else `InvalidArgumentError`). A host without a client identity passes a constant and so puts
   every caller in one bucket.
5. The resend cooldown and the supersede of an earlier code apply per address, purpose and
   client. Several codes can be open for one address.
6. `sendLimits.perAddress` and `sendLimits.perAddressClient` are on by default.
   `perAddressClient` is required while `perAddress` is on, and must stay below it (see "Send
   limits").
7. Results: `locked` has no `retryAfterSeconds` (`requestCode`, `stepUp.requestEmailCode`).
   `RequestSignInCodeResult` and the result of `requestLink` add `{ status: "mail_limited" }`.
   An exhaustive `switch` over `status` stops compiling.
8. Store contract: `OtpFlowRecord.clientDigest`, the `supersedeOpen` scope, `windowCounts`
   required with `get` and `reset`, `throttle.resetPrefix`, `throttle.purge` and `otp.purge` (see
   "Storage"). A custom store must implement them.
9. Migrations: PostgreSQL `0012_otp_client.sql`, D1 `0009_otp_client.sql`. Migrate first, then
   deploy. The PostgreSQL file runs in one transaction, and each lock holds until its commit:
   - It first builds an index on `identkit_otp_send_gates` and one on `identkit_throttles`. Each
     build takes a SHARE lock: reads go on, but writes to both tables wait until the commit. That
     stops code and link requests (send gates) and every failure count: sign-in, step-up and TOTP
     (throttles). The wait grows with the rows of both tables, since each build sorts all rows of
     its table, and neither table had a purge before this release. Count their rows first and
     migrate at a quiet time.
   - Then it adds the column to `identkit_otp_flows`. That takes an ACCESS EXCLUSIVE lock, which
     blocks reads too, from the `ALTER` to the commit right after it. It changes only the catalog,
     so it does not grow with the rows. To get the lock, it waits for running transactions on the
     flows, and new requests queue behind it. A `lock_timeout` on the session that runs the
     migration (for example 5 s) turns a long wait into a failed, rolled-back migration that you
     run again; a second instance that migrates at the same time then fails too.
   - D1 builds the send-gate index. D1 runs the queries of a database one at a time, so every
     query waits for the build.
10. Audit: a sign-in client lock records `otp.client_locked`, not `address.locked`; new event
    `address.attempts_exhausted`; new reasons; the field `clientDigest` on sign-in events. The
    types `AuditEventType` and `HashPurpose` (`otp-client-key`) grow: an exhaustive `switch`
    stops compiling.
11. Sign-in lockout keys of earlier releases are no longer read, so a lock that runs at the
    upgrade ends early.
12. New: `emailSignIn.purge`. Call it on a schedule.

## Development

```sh
pnpm install
pnpm check          # typecheck, lint, format check, tests, build
pnpm check:packages # build, typecheck, lint, tests of the registry items and the example app
```

The PostgreSQL tests run only with a throwaway database. Each run creates and drops its own
schema:

```sh
DATABASE_URL=postgres://user:password@localhost:5432/scratch pnpm test:postgres
```

Without `DATABASE_URL` the PostgreSQL suite is reported as skipped.

The D1 tests run against a local D1 database in memory (miniflare, a dev dependency), with no
account and no network:

```sh
pnpm test:d1
```

After a change in `migrations-d1/`, run `pnpm generate:d1-migrations`. A test fails if
`src/d1/migrations-sql.ts` and the files differ.

## Not built

- OpenID Connect provider features: identkit's OAuth server issues no ID tokens and has no
  userinfo endpoint or OpenID discovery. Also not built for it: JWT access tokens, token
  introspection (RFC 7662), `private_key_jwt`, pushed authorization requests (RFC 9126), DPoP,
  the client credentials and device grants, token exchange (RFC 8693) and client ID metadata
  documents. Sign-in through an external provider is built (see "External sign-in (OpenID
  Connect)").
- Delegated access to provider APIs (refresh tokens for Microsoft Graph or Google APIs) and SMS
  codes.
- For delegated agents: an agent as the actor of an OAuth grant (an MCP client that acts as a
  registered agent), a check of the principal's rights (identkit knows only `allowedScopes`;
  use `admit` and your own check per request), and an end of agents on `sessions.revokeAll`.
- For device sessions: a proof of possession per request (DPoP, RFC 9449), step-up and approvals
  from a device session, and a rule that binds a device id to its first account for good (only the
  opt-in `exclusiveDeviceIds` check of live sessions is built).
- Replacing a legacy API token digest with the HMAC on use.
- For sign-in through an external provider: OpenID Connect discovery, `private_key_jwt` client
  authentication, `form_post` response mode and the `iss` callback parameter (RFC 9207).
- QR code rendering: identkit returns the provisioning URI as a string.
- TOTP enrolment through an enrollment token (privileged accounts without a factor onboard
  through a passkey enrollment token, and a recovery code yields a passkey enrollment token).
- More than one TOTP factor per account.
- A built-in job that reseals every TOTP secret after a key change; call `totp.reseal` per
  account.
- A rule that requires a second factor at step-up for privileged accounts: the hook applies to
  sign-in only (e-mail code, sign-in link, invitation accept and external provider), never at
  step-up.
- A deployment-wide limit on sign-in mails. A limit that refuses locks out every user once it is
  full; a limit that drops mails silently tells an attacker who counts the mails to their own
  account which addresses can receive one. Your mail provider's quota is the cost ceiling.
- A send limit for step-up codes.
- A reference that tells the owner which mail belongs to which code request, when several codes
  are open for one address (see "How the rules work").
- An option that mails a sign-in link instead of a code when the address count is full. The host
  can call `requestLink` itself when `requestCode` answers `locked`.
- An operator call that mails a sign-in link past the per-address mail cap.
- A sign-in link that signs in the device that requested it (the waiting device). It invites
  cross-device phishing: an attacker starts the request with the victim's address and the
  victim's click signs in the attacker's device.
- An invitation link returned to the caller instead of mailed.
- Accepting a pending invitation by its id from inside the app (a list of "your invitations").
  If it is added later, it must show the inviter and `ref`, require an explicit click by the
  signed-in person, and never take the id from a URL.
- Invitations at the first OIDC sign-in.
- Tests with real authenticator apps and real devices. The TOTP code is checked against the RFC
  test vectors and a software generator only.

## Security

To report a vulnerability, use GitHub private vulnerability reporting: open the "Security" tab of
the repository and choose "Report a vulnerability". Do not open a public issue for a
vulnerability. See [SECURITY.md](SECURITY.md).

## Licence

MIT, see [LICENSE](LICENSE). identkit is maintained by dectria GmbH.
