# identkit example

A Next.js app that shows every screen of the [identkit registry](../../registry/README.md) on
top of `@identkit/react` and `@identkit/web`. Private: it is never published.

## Run

```sh
pnpm install
pnpm turbo run build --filter=@identkit/example^...   # identkit, the packages, the registry
pnpm --filter @identkit/example dev
```

Open <http://localhost:3000>. The app redirects to `/de`; the language link switches to `/en`.

The server keeps every account in memory and loses it on a restart. It sends no mail: codes and
sign-in links appear in the server log. There is no database, no Docker and no external service.

## What is where

- `app/api/auth/[...identkit]/route.ts`: the auth handler of `@identkit/web` as a route handler.
- `lib/server/identkit.ts`: identkit with the memory store, a log mail sender and random keys.
  Set `EXAMPLE_ORIGIN` if the app does not run on `http://localhost:3000`. Passkeys need that
  origin to match the address bar.
- `proxy.ts`, `i18n/`, `messages/`: next-intl, default locale `de`, also `en`.
- `components/identkit/`, `lib/identkit/`: the registry items, installed by the shadcn CLI.
- `components/demo/`: one page component per screen. It picks the identkit messages by locale
  (`lib/identkit-messages.ts`) and wires the callbacks to the router.

## Pages

| Path             | Screen                                                               |
| ---------------- | -------------------------------------------------------------------- |
| `/`              | Overview and the current session, with sign-out                      |
| `/sign-in`       | `EmailCodeSignIn` and `PasskeySignIn`                                |
| `/link`          | A link request form, or `LinkSignIn` if the URL holds `?token=`      |
| `/second-factor` | `SecondFactor`, methods from `?methods=passkey,totp`                 |
| `/passkeys`      | `PasskeyEnrollment`, with `StepUpDialog` if the handler asks for one |
| `/step-up`       | `StepUpDialog` before an example action                              |

## Update the screens

The files in `components/identkit/` and `lib/identkit/` come from the registry build. Do not
edit them here. Change `registry/src`, then:

```sh
pnpm --filter @identkit/registry build
pnpm --filter @identkit/example registry:add
```

`scripts/add-registry-items.mjs` serves `registry/dist/r` on a local port and runs
`shadcn add @identkit/...` with that URL. The CLI also runs `pnpm add` for the npm dependencies;
the script links the workspace packages and restores `package.json` and the lockfile after it.
`test/registry-sync.test.ts` fails if an installed file differs from the build.

## Tests

- `pnpm --filter @identkit/example test`: the installed screens against the real route handler
  in jsdom (code sign-in, wrong code, link sign-in after the click), plus the sync check.
- `pnpm --filter @identkit/example test:e2e`: Playwright against `next start`, Chromium at
  1280x800 and 390x844, in `de` and `en`, with an axe check and a screenshot per screen. CI runs
  it in the `e2e` job and keeps the screenshots as an artifact. Locally it needs the Chromium of
  the pinned Playwright version.
