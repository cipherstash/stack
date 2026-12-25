---
"stash": minor
"@cipherstash/stack": minor
"@cipherstash/wizard": minor
"@cipherstash/manage": minor
---

**Breaking for a mock or self-hosted CTS:** the access tokens these packages get from `@cipherstash/auth` are now verified against the CTS for the workspace's region, and one from any other CTS is refused with `INVALID_TOKEN`.

- `stash` and `@cipherstash/wizard` no longer work with `CS_CTS_HOST` set to another CTS. `stash auth login` does not save a session from one. `stash env` reports a refused token as `invalid_token`, and its hint says to unset `CS_CTS_HOST` before logging in again.
- `@cipherstash/stack` verifies for every strategy it re-exports, and for a `wasm-inline` client built with `accessKey`. The native client given no `config.authStrategy` is unchanged: it gets its token inside `@cipherstash/protect-ffi`, which does not verify it yet.
- `@cipherstash/manage` verifies with its default strategy, `AutoStrategy.detect()`.

To use a CTS you control with `@cipherstash/stack` or `@cipherstash/manage`, pass a strategy built with `skipTokenVerification: true`.
