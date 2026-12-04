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

### Cookies on http://localhost

The handler sets `__Host-` cookies, and a `__Host-` cookie must be `Secure`. Browsers differ on
`Secure` cookies over plain `http://localhost`:

- Chromium keeps them. It was tested locally with Chrome for Testing 156 on 2026-12-04. The e2e
  job checks on every run, with the Chromium 159 of Playwright 1.65.2, that the code request
  leaves the `__Host-` flow cookie over http. `pnpm dev` works there. Older Chrome versions
  rejected `__Host-` cookies on `http://localhost`
  ([httpwg/http-extensions#2605](https://github.com/httpwg/http-extensions/issues/2605), closed
  in March 2024).
- Firefox keeps them, according to the same issue. This repo does not test it.
- Safari drops them, so every sign-in ends signed out
  ([WebKit bug 232088](https://bugs.webkit.org/show_bug.cgi?id=232088), still open on
  2026-12-04).

For Safari, run the app over https:

```sh
pnpm --filter @identkit/example dev:https
```

It runs `next dev --experimental-https` with `EXAMPLE_ORIGIN=https://localhost:3000`. That is
why `pnpm dev` stays on http and https is opt-in:

- On the first start, Next.js downloads [mkcert](https://github.com/FiloSottile/mkcert). It
  creates a local certificate authority, adds it to the system trust store, and may ask for your
  password. The certificate goes to `certificates/`, which git ignores.
- To use your own certificate without that install, pass it to `next dev` instead:
  `--experimental-https-key <key.pem> --experimental-https-cert <cert.pem>`.
- If mkcert fails, Next.js logs "Falling back to http" and serves http, while `EXAMPLE_ORIGIN`
  still says https. Sign-in then fails on the origin check. Stop the server and fix the
  certificate first.
- On Windows `cmd`, the env prefix of the script does not work. Set `EXAMPLE_ORIGIN` by hand and
  run `next dev --experimental-https`.

The server keeps every account in memory and loses it on a restart. It sends no mail: codes and
sign-in links appear in the server log. There is no database, no Docker and no external service.

## What is where

- `app/api/auth/[...identkit]/route.ts`: the auth handler of `@identkit/web` as a route handler.
- `lib/server/identkit.ts`: identkit with the memory store, a log mail sender and random keys.
  Set `EXAMPLE_ORIGIN` if the app does not run on `http://localhost:3000`. Passkeys need that
  origin to match the address bar.
- `proxy.ts`, `i18n/`, `messages/`: next-intl, default locale `de`, also `en`. `global.d.ts`
  types the app texts from `messages/de.json`.
- `next.config.ts`: every page sends `Referrer-Policy: no-referrer`, because the link page
  holds the token in its address until the page removes it. The mailed link points at
  `/de/link`, so no locale redirect repeats the token.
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
