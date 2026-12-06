# identkit registry

Sign-in screens for [`@identkit/react`](../packages/react/README.md) as
[shadcn registry](https://ui.shadcn.com/docs/registry) items. The shadcn CLI copies the source
into your app, so you own the markup and can change it. The hooks of `@identkit/react` hold the
logic; the screens only render their states.

Status: early development. `@identkit/react` is not on npm yet, so the items install only
after it is published.

## Items

| Item                 | What it shows                                                       |
| -------------------- | ------------------------------------------------------------------- |
| `email-code-sign-in` | Request a mailed code, enter it, send a new one after the cooldown. |
| `link-sign-in`       | The page of a sign-in link: checks the link, signs in on a click.   |
| `passkey-sign-in`    | A passkey button, plus passkey autofill in the e-mail field.        |
| `second-factor`      | A passkey or an authenticator code after the first sign-in step.    |
| `passkey-enrollment` | Adds a passkey to the signed-in account or to an enrollment token.  |
| `step-up-dialog`     | Asks for a fresh confirmation before a sensitive action.            |
| `identkit-core`      | Messages (de, en), error notices, live regions, focus helpers.      |

Every screen pulls in `identkit-core` and the shadcn primitives it uses (`button`, `card`,
`input`, `label`, `dialog`).

## Install

The source of the registry is [`registry.json`](../registry.json) at the repo root. The built
items are committed in [`registry/r`](./r). Once a tag holds `registry/r`, GitHub serves them at
that tag (not verified against GitHub before the first tag). Add the namespace
to `components.json` and replace `<tag>` with a release tag:

```json
{
  "registries": {
    "@identkit": "https://raw.githubusercontent.com/dectria-GmbH/identkit/<tag>/registry/r/{name}.json"
  }
}
```

Then add the screens you need:

```sh
pnpm dlx shadcn@latest add @identkit/email-code-sign-in @identkit/passkey-sign-in
```

The CLI installs `@identkit/react` and `cn` from npm, and writes the files to
`components/identkit/` and `lib/identkit/` (your `components` and `lib` aliases).

Mount the handler of `@identkit/web` and put an `AuthClientProvider` around the screens. See
the READMEs of [`@identkit/web`](../packages/web/README.md) and
[`@identkit/react`](../packages/react/README.md).

## What each screen needs

All screens take `messages`: the `de` or `en` object from `lib/identkit/messages/`, or your own
object of the type `IdentkitMessages`. The items have no i18n dependency. Pick the object by the
locale of your i18n library, for example `useLocale()` of next-intl.

- `EmailCodeSignIn`: `onSignedIn(session)`, `onSecondFactor(methods)`. Set `codeAlphabet="text"`
  if your identkit config mails letter codes.
- The three sign-in screens also take `onSecondFactorUnavailable(reason)`: the first step
  worked, but the policy needs a second method that the account cannot use. The screen shows
  `common.secondFactorUnavailable`.
- `LinkSignIn`: `token` from `useLinkToken()`, which reads `?token=` once and removes it from the
  address bar. `requestNewLink` is the link or button for an expired link. If the check fails
  on the network or a limit, the screen offers to check the link again. Serve the link page
  with the header `Referrer-Policy: no-referrer`, and link to it with its final path, so that no
  redirect carries the token. Start no analytics or other third-party script on that page
  before `useLinkToken()` removed the token from the address bar.
- `PasskeySignIn`: put it on the same page as `EmailCodeSignIn`. Its autofill listens on the
  e-mail field (`autocomplete="username webauthn"`).
- `SecondFactor`: `methods` from the `second_factor_required` answer. After an OpenID Connect
  redirect the page does not know them: pass every method that your policy allows.
  `onRestart` goes back to the sign-in page.
- `PasskeyEnrollment`: a session, or `enrollmentToken` from an invitation or recovery link.
  `onStepUpRequired` opens a `StepUpDialog`; remount the enrollment after the step-up.
- `StepUpDialog`: `open`, `onOpenChange`, and `methods` in the order to show them.
  `onGranted(session)` runs before the dialog closes.

## Rules the screens keep

- No text says whether an account exists. A mailed code or link reads the same for every
  address. Keep this if you change the messages.
- Every failed passkey sign-in shows one text.
- A rate limit shows one text and a countdown (`role="timer"`), never which limit fired. The
  length of the countdown still follows the limit.
- A sign-in link signs in only after a click. Mail scanners open links; a load must not redeem.
- Live regions stay in the page while empty: `role="status"` for progress, `role="alert"` for
  errors. Focus moves to the next field after each step, never on the first render.
- Light mode only. The items use shadcn tokens and carry no `dark:` classes. The shadcn
  primitives they pull in (`button`, `card`, `input`, `label`, `dialog`) come from the shadcn
  registry with their `dark:` classes, unless your app already has its own copies.

The tests in `test/guards.test.tsx` check the texts, the dark classes and the link rule on every
file of the registry.

## Develop

```sh
pnpm --filter @identkit/registry build   # shadcn build of ../registry.json to registry/r
pnpm --filter @identkit/registry test    # Testing Library and axe-core, hooks mocked
pnpm --filter @identkit/example registry:add   # install the build into apps/example
```

Run the build and commit `registry/r` after each change to `registry/src` or `registry.json`.
`test/registry-files.test.ts` fails if a built item differs from its source file.

The primitives in `src/components/ui/` are the shadcn `radix-nova` versions without their dark
classes. They exist for the tests and the type check; the CLI installs the consumer's own.
