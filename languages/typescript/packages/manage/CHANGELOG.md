# @cipherstash/manage

## 0.2.0

### Minor Changes

- 61ff5a5: **Breaking for a mock or self-hosted CTS:** the access tokens these packages get from `@cipherstash/auth` are now verified against the CTS for the workspace's region, and one from any other CTS is refused with `INVALID_TOKEN`.

  - `stash` and `@cipherstash/wizard` no longer work with `CS_CTS_HOST` set to another CTS. `stash auth login` does not save a session from one. `stash env` reports a refused token as `invalid_token`, and its hint says to unset `CS_CTS_HOST` before logging in again.
  - `@cipherstash/stack` verifies for every strategy it re-exports, and for a `wasm-inline` client built with `accessKey`. The native client given no `config.authStrategy` is unchanged: it gets its token inside `@cipherstash/protect-ffi`, which does not verify it yet.
  - `@cipherstash/manage` verifies with its default strategy, `AutoStrategy.detect()`.

  To use a CTS you control with `@cipherstash/stack` or `@cipherstash/manage`, pass a strategy built with `skipTokenVerification: true`.

### Patch Changes

- Updated dependencies [bd652ed]
- Updated dependencies [80529ab]
- Updated dependencies [0df832b]
  - @cipherstash/auth@0.46.0

## 0.1.0

### Minor Changes

- 62b848d: Add `@cipherstash/manage`, a TypeScript SDK for managing a CipherStash account: access keys, actors, members, devices, OIDC providers, workspaces, keysets and clients.

  The client is generated from the CTS and ZeroKMS OpenAPI documents and built on Effect. `createManageClient` from `@cipherstash/manage` returns methods that resolve to `{ data }` or `{ failure }`; `makeManageClient` from `@cipherstash/manage/effect` returns the same methods as Effects. Authentication is `@cipherstash/auth`: with no options the client uses `AutoStrategy.detect()`, and `authStrategy` takes any strategy, as `Encryption()` in `@cipherstash/stack` does. The token supplies the workspace and the service hosts.

  Failures are typed (`ConflictError`, `ForbiddenError`, `ValidationError`, and so on) and carry the body the service sent together with what the API reference says the status means for that operation. Payloads are checked against the API schema before they are sent, and failures that are safe to retry are retried.

### Patch Changes

- Updated dependencies [61878e3]
- Updated dependencies [d482498]
- Updated dependencies [aae0f91]
- Updated dependencies [db76cf4]
- Updated dependencies [a1765f1]
- Updated dependencies [fb75f40]
- Updated dependencies [a076649]
- Updated dependencies [457b28e]
- Updated dependencies [f8c5c22]
- Updated dependencies [b480735]
- Updated dependencies [fd0ee91]
- Updated dependencies [4217eb3]
  - @cipherstash/auth@0.45.0
