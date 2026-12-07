---
title: Ship the login UI as subpath exports of identkit
status: Accepted
owner: Michael Jauk
date: 2026-12-07
---

# 0002. Ship the login UI as subpath exports of identkit

## Context

identkit has a Fetch handler for the browser routes of the sign-in flows, and headless React
hooks with a typed browser client for those routes. They lived in two workspace packages,
`@identkit/web` and `@identkit/react`, next to the core package `identkit`. Neither was ever
published to npm.

Three packages mean three versions that must move together, a publish order (react peers on web,
web peers on identkit), a trusted publisher per package on npm, and a release check that the
peer ranges admit each other. Every change to the contract between handler and client is a
change in two packages that a consumer must install in matching versions.

## Decision

The handler and the hooks are entries of the one package `identkit`:

- `identkit/web`: the Fetch handler (server code).
- `identkit/web/contract`: the route table and the request and response types. It has no runtime
  import, so a browser bundle can load it.
- `identkit/react`: the hooks and the browser client. At run time it imports only
  `identkit/web/contract`.

The core entry `identkit` and the entries `identkit/postgres`, `identkit/d1` and
`identkit/testing` stay as they are. `react` is an optional peer dependency (`^19.0.0`): only a
consumer of `identkit/react` installs it. `zod` stays a dependency. The source is in `src/web`
and `src/react`; the tests are in `test/web` and `test/react`.

Four checks hold the module boundaries. `pnpm lint` blocks the imports that leave an entry
(`src/web` imports no `src/react`; `src/react` imports `src/web` only through `src/web/contract.ts`;
the registry items import `identkit/react` only). `pnpm check:package` packs the package,
installs it in a project without React, imports every entry except `identkit/react`, and walks the
import graph of the built files: the core entries reach neither `dist/web` nor `dist/react`, the
web entries reach no `dist/react` and no `react`, and `identkit/react` reaches only `dist/react`,
`dist/web/contract.js` and `react`. `pnpm check:runtime` also covers `identkit/web` and
`identkit/react`. `pnpm check:boundaries` still reports in warn mode: it adds the core rules
(core imports neither `src/web` nor `src/react`) and the import cycles. The core rule is also
caught by `pnpm check:package`, which blocks. The example app imports `identkit/react`
and `identkit/web`.

The workspace packages `@identkit/web` and `@identkit/react` are removed. The release publishes
one tarball. This was decided by Michael Jauk on 2026-12-07 ("okay dann variante 1 ja").

## Rejected options

- Separate packages `@identkit/web` and `@identkit/react`, published with the root package. It
  needs three publish steps, a publish order and a trusted publisher per package, and it keeps
  three versions in step by a peer range check.
- Packages under a `@dectria/*` scope. It has the same cost as the option above, and it moves the
  toolkit's name from its own brand to the company scope.

## Consequences

- One package, one version, one tarball, one trusted publisher. `identkit/react` and
  `identkit/web` always match the core they ship with.
- The first release with these entries is 0.9.0. The two scoped packages were never published, so
  there is nothing to migrate on npm. Code built from the repository changes its imports from
  `@identkit/web` and `@identkit/react` to `identkit/web` and `identkit/react`.
- A consumer without React installs no React. `identkit/react` fails to resolve `react` only when
  it is imported without it. The release check asserts that `react` is an optional peer and not a
  dependency.
- The package sets no `"sideEffects": false`. The two packages had it. For the whole package it
  breaks the workerd check of the core entry (`tsyringe requires a reflect polyfill`, seen on
  2026-12-07): a bundler then drops an import with an effect. A bundler still tree-shakes the
  unused exports of an entry. Dropping an unused module as a whole needs a flag per entry, which
  is a later step.
- The tarball grows by the built files of both entries. A consumer pays nothing at run time for an
  entry it does not import.
