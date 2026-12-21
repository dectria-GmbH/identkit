# Security policy

## Report a vulnerability

Use GitHub private vulnerability reporting. Open the "Security" tab of
https://github.com/dectria-GmbH/identkit and choose "Report a vulnerability".

Do not open a public issue or pull request for a vulnerability.

## Supported versions

Only the latest released version receives security fixes.

## Scope

identkit is a library for sign-in, sessions and approval evidence. A report is in scope if it
shows a way to bypass authentication, step-up or approval checks, to read or forge a session or
token, or to leak secrets through the library.

## Supply chain

The release path relies on these controls:

- The `release` workflow publishes only for plain `v*` tags that point to a commit on `main`.
- The publish job runs in the `npm` environment. The environment requires approval by a
  reviewer and accepts only `v*` tags. It has one reviewer, who can also approve their own
  release, and repository admins can bypass the environment.
- Only repository admins can create, move or delete `v*` tags.
- npm publishes through trusted publishing, and the package carries a provenance statement.
- Every GitHub Action in the workflows is pinned to a full commit SHA.
- CI installs Semgrep from hashed requirements in `.semgrep/requirements.txt`. It downloads the
  Semgrep rule packs and checks each against a pinned sha256 in `.semgrep/rules.sha256`. Refresh
  both with `scripts/update-semgrep.sh`.
