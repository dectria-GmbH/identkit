# identkit/react

Headless React hooks and a typed browser client for the routes of
[`identkit/web`](web.md). The hooks hold the state of each sign-in flow; you render
the screens. There are no styled components.

## Install

```sh
pnpm add identkit react
```

`react` 19 is an optional peer dependency of `identkit`: install it only if you import
`identkit/react`. At run time `identkit/react` imports only `identkit/web/contract`, which holds
the route table and no server code, so a browser bundle does not load the server library.

## The client

```ts
import { createAuthClient } from "identkit/react";

const auth = createAuthClient({ baseUrl: "/api/auth" });

const sent = await auth.emailRequest({ email: "person@example.com" });
if (sent.ok) {
  console.log(sent.data.resendAfter);
} else if (sent.error.code === "rate_limited") {
  console.log(`try again in ${sent.error.retryAfter ?? "a few"} seconds`);
}
```

The client has one method per route that a browser calls. Each body and each answer has the type
of the handler's contract. A method never throws for an outcome that the flow expects. It
answers `{ ok: true, data }` or `{ ok: false, error }`, and `error.code` is one of these values:

- An error code of the handler (`invalid_code`, `expired`, `no_session`, `step_up_required` and
  the others in `identkit/web/contract`), with the HTTP status.
- `rate_limited`, with `retryAfter` in seconds from the body or the `Retry-After` header, else
  `null`. `flowEnded: true` if a lock on a code check ended the flow and cleared its cookie.
- `network_error`: the request did not reach the handler.
- `unexpected_response`: the answer is not part of the contract, for example an HTML error page.
- `aborted`: the `signal` of the call aborted.

`createAuthClient` throws a `TypeError` for a `baseUrl` on another origin than the page, for a
relative path without a leading `/`, for a scheme other than `http:` or `https:`, and for a
`baseUrl` with a backslash, a control character, `?` or `#`. That is a mistake in the code, not
an outcome.

Use a path as `baseUrl` (the default is `/api/auth`). A path needs no page, so a client at module
scope also works during server rendering. An absolute `baseUrl` needs the origin of the page:
outside a browser, `createAuthClient` throws for it. Create such a client in the browser only,
for example in an effect:

```tsx
const [auth, setAuth] = useState<AuthClient | null>(null);
useEffect(() => setAuth(createAuthClient({ baseUrl: "https://app.example.com/api/auth" })), []);
if (auth === null) return null;
return <AuthClientProvider client={auth}>{children}</AuthClientProvider>;
```

The client takes the offset between the page clock and the handler clock from the `Date` header
of each answer. `client.clientTime(iso)` puts a time of the handler on the page clock, so a page
clock that is off does not shorten or lengthen a cooldown.

Every method takes `{ signal }` as its last argument.

## The hooks

The hooks keep no global store: each call keeps its own state. They abort their requests on
unmount and when React hides them with `<Activity mode="hidden">`, and the action works again
when the hook shows. The aborted request can still have reached the handler, so a hidden hook
goes back to a state that holds whatever the handler did:

- A mail request (`requestCode()`, `resend()`, `requestLink()`, `requestEmailCode()`) goes back
  to `idle`. A mail can be on its way, and its cooldown runs on the handler.
- A code check goes back to `code_sent`. It may still have signed the person in: `useSession`
  shows it.
- Every other action goes back to the state before it.

Put the client into a provider once:

```tsx
import { AuthClientProvider, createAuthClient } from "identkit/react";

const auth = createAuthClient();

export function App({ children }: { children: React.ReactNode }) {
  return <AuthClientProvider client={auth}>{children}</AuthClientProvider>;
}
```

Each hook returns its state as a union on `state.status`, plus these fields:

- `error`: the last error, or `null`. It does not change `state` unless the flow must start
  again.
- `retryAfter`: seconds until the limit of the `rate_limited` error in `error` ends, counting
  down, 0 without such an error.
- `cooldown` (hooks that mail a code): seconds until the next mail to the address of the last
  code can go, the larger of a limit on that address and the time until the handler's
  `resendAfter`.

A hook runs one action at a time: a second call while one runs does nothing, and shows nothing.
The handler limits each route, and each address on a mail route. After a `rate_limited` error,
the hook sends nothing to that route (for a mail, to that address) until the limit ends. A call
in that time sends nothing and sets `error` to `rate_limited` with the time left, also after
`reset()`. The hook compares addresses as the handler does: trimmed, Unicode NFC, lowercase. Its
other actions still send: a limit on the mail route does not hold back a code check or a
passkey. This also holds for `inspect()` of `useLinkSignIn` and for the passkey autofill. A lock
that ended the flow of a code check (`flowEnded`) sends the hook back to `idle`, and the next
code starts a new flow that the lock does not hold. Any other limit on a code check keeps
`code_sent`: the same code works once the limit ends, and the limit holds the check of a new
code too. Unmount aborts the running request and every browser passkey request of the hook.

### useSession

```tsx
const { state, refresh } = useSession();
if (state.status === "loading") return <Spinner />;
if (state.status === "signed_in") return <p>{state.session.authMethods.join(", ")}</p>;
```

States: `loading`, `signed_in` (with `session`), `signed_out`, and `unknown` if the read failed.

### useEmailSignIn

```tsx
const { state, error, cooldown, requestCode, resend, verifyCode } = useEmailSignIn();

if (state.status === "idle" || state.status === "requesting") {
  return <EmailForm onSubmit={(email) => requestCode(email)} />;
}
if (state.status === "code_sent" || state.status === "verifying") {
  return (
    <CodeForm
      email={state.email}
      onSubmit={(code) => verifyCode(code)}
      onResend={resend}
      resendIn={cooldown}
      wrongCode={error?.code === "invalid_code"}
    />
  );
}
// state.status is "signed_in" or "second_factor_required".
```

States: `idle`, `requesting`, `code_sent`, `verifying`, then the sign-in answer: `signed_in` or
`second_factor_required` (with `methods`). A wrong code keeps `code_sent`. An expired code goes
back to `idle`. `requestCode()` for the address of the last code waits for `cooldown`, as
`resend()` does. Another address can get a code at once, unless the handler limits that
address. The handler answers the same for a known and an unknown address, and so does the hook:
render `code_sent` the same way for both.

### useLinkRequest and useLinkSignIn

`useLinkRequest().requestLink(email)` mails a sign-in link. Its states are `idle`, `requesting`
and `link_sent`, with `cooldown` as above.

The page that the link opens reads the token from the URL once, removes it from the address bar
and passes it on every render. Read it in an effect: `location` and `history` do not exist
during server rendering.

```tsx
const [token, setToken] = useState<string | null>(null);
useEffect(() => {
  const value = new URLSearchParams(location.search).get("token");
  if (value === null) return;
  history.replaceState(null, "", location.pathname);
  setToken(value);
}, []);
const { state, confirm } = useLinkSignIn(token);

if (state.status === "valid") {
  return <button onClick={confirm}>Sign in as {state.email}</button>;
}
```

The hook checks the token on mount (`inspecting`, then `valid` or `invalid`) and signs in only
on `confirm()`, a POST that the person starts. A mail scanner that opens the link does not sign
anyone in. The token stays out of the state. From `confirm()` on, the hook is bound to that
token: it keeps the result of `confirm()` and checks no other token. After a limit, a network
error or a server error, the state is `valid` with the error, and `confirm()` tries the same
token again. Every other error is final: `invalid` with the error. `isRetryableLinkError(code)`
says whether an error can pass on a second try, so a screen can offer `inspect()` after a failed
check. Serve the link page with `Referrer-Policy: no-referrer`, and start no analytics before the
token is out of the address bar.

### usePasskeySignIn

```tsx
const { state, autofill, signIn } = usePasskeySignIn({ autofill: true });

return (
  <form>
    <input name="email" autoComplete="username webauthn" />
    <button type="button" onClick={signIn}>
      Sign in with a passkey
    </button>
  </form>
);
```

With `autofill: true` the hook starts a conditional mediation request on mount: the browser
offers passkeys in the field with `autocomplete="username webauthn"`. `autofill` is `off`,
`unavailable`, `listening` or `ended`. `signIn()` aborts the autofill request first, as the
browser allows one request at a time. While a passkey is checked (`waiting`, `verifying`),
`signIn()` does nothing, and after a sign-in result the hook is done. A dismissed autofill is
not an error, nor is a browser that refuses the autofill request with `NotSupportedError`
(headless Chromium does): autofill turns `ended` and the button still works. Every other
browser failure of the autofill request (`SecurityError`, `InvalidStateError`, `UnknownError`,
an unreadable credential) is shown as `error`. If the handler rejects the picked passkey
(`invalid_credential`, `expired`), the hook offers autofill again. After any other error (a
limit, a network error, a policy without passkey sign-in), autofill stays `ended` until the next
mount; the button still works.

States: `idle`, `waiting` (the browser dialog is open), `verifying`, then the sign-in answer.
A closed dialog gives the error `webauthn_cancelled`; a browser without WebAuthn gives
`webauthn_unsupported`.

### useSecondFactor

On the page for `second_factor_required`:

```tsx
const { state, verifyPasskey, verifyTotp } = useSecondFactor();
```

States: `idle`, `verifying` (with `method`), `signed_in`, and `expired` when the pending sign-in
timed out. Start the sign-in again then.

### usePasskeyEnrollment

```tsx
const { state, error, register, reset } = usePasskeyEnrollment();
// Or, on the page of an invitation or recovery link:
const enrollment = usePasskeyEnrollment({ enrollmentToken: tokenFromUrl });
```

States: `idle`, `waiting`, `verifying`, `registered` (with `credentialId`). Without a token the
session is the grant. If the account already has a second factor, the handler asks for a fresh
step-up first: the error is then `step_up_required`. `reset()` goes back to `idle`, for example
to add one more passkey.

### useStepUp

```tsx
const { state, cooldown, requestEmailCode, verifyEmailCode, verifyPasskey, verifyTotp } =
  useStepUp();
```

States: `idle`, `requesting`, `code_sent`, `verifying` (with `method`), `granted` (with
`session`). A wrong e-mail code and a failed request (a network or server error) keep
`code_sent`: the same code can work again. An expired or locked code and a lost session go back
to `idle`.

### useSignOut and useOidcSignIn

`useSignOut().signOut()` ends the session: `idle`, `signing_out`, `signed_out`.

`useOidcSignIn().begin("google", loginHint)` asks the handler for the provider's URL and sends
the browser there: `idle`, `starting`, `redirecting`. Only an `https` URL leaves the page.
Pass `navigate` to replace `window.location.assign`. The handler keeps the transaction in a
cookie and redirects back to the paths of its `oidc` option. If the browser restores the page
from the back-forward cache, the state goes back to `idle`.

## Security notes

- Cookies: the handler sets `__Host-` cookies with `HttpOnly`. The client sends them with
  `credentials: "same-origin"` and never reads them. Session tokens, flow ids, the OpenID
  Connect transaction and enrollment tokens are never in a client result or a hook state.
- The client copies only the fields of the contract from each answer. A field that a proxy or a
  changed handler adds does not reach your components.
- Origin: the handler checks the `Origin` header of every request that is not a GET. The browser
  sets it; the client cannot change it. Serve the page and the handler from the same origin. The
  client refuses a `baseUrl` on another origin and sends every request to an absolute URL on the
  page origin, so an injected `<base href>` cannot redirect it. On a page with an opaque origin
  (a sandboxed frame, `file:`) `createAuthClient` throws. Still set `base-uri 'self'` in
  your Content Security Policy.
- Requests use `cache: "no-store"` and `redirect: "error"`.
- Codes and link tokens pass through the client once, in the request body. Do not log them.

## Browser support

The passkey hooks use the browser's WebAuthn JSON helpers where they exist:
`PublicKeyCredential.parseRequestOptionsFromJSON`, `parseCreationOptionsFromJSON` and
`PublicKeyCredential.prototype.toJSON`. Without them, the package converts the options and the
credential itself. That conversion keeps only the `credProps` extension.

| Feature                          | Chrome | Firefox | Safari |
| -------------------------------- | ------ | ------- | ------ |
| JSON helpers                     | 129    | 119     | 18.4   |
| Conditional mediation (autofill) | 108    | 119     | 16     |

Source: [MDN browser-compat-data, `PublicKeyCredential`][bcd].
`webAuthnAvailable()` and `conditionalMediationAvailable()` tell you what the browser offers.

[bcd]: https://github.com/mdn/browser-compat-data/blob/main/api/PublicKeyCredential.json

## Development

From the repository root:

```sh
pnpm install
pnpm check   # typecheck, lint, test and build
```

The tests run each hook in jsdom against the real `identkit/web` handler, in process, with
identkit's test helpers and a fake WebAuthn in front of its software authenticator.

## License

MIT, dectria GmbH.
