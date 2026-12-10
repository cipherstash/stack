---
'@cipherstash/manage': minor
---

Add `@cipherstash/manage`, a TypeScript SDK for managing a CipherStash account: access keys, actors, members, devices, OIDC providers, workspaces, keysets and clients.

The client is generated from the CTS and ZeroKMS OpenAPI documents and built on Effect. `createManageClient` from `@cipherstash/manage` returns methods that resolve to `{ data }` or `{ failure }`; `makeManageClient` from `@cipherstash/manage/effect` returns the same methods as Effects. Authentication is `@cipherstash/auth`: with no options the client uses `AutoStrategy.detect()`, and `authStrategy` takes any strategy, as `Encryption()` in `@cipherstash/stack` does. The token supplies the workspace and the service hosts.

Failures are typed (`ConflictError`, `ForbiddenError`, `ValidationError`, and so on) and carry the body the service sent together with what the API reference says the status means for that operation. Payloads are checked against the API schema before they are sent, and failures that are safe to retry are retried.
