# @cipherstash/manage

Manage a CipherStash account from TypeScript: access keys, actors, members,
devices, OIDC providers, workspaces, keysets and clients.

The client is generated from the OpenAPI documents of the two services behind
a CipherStash account, CTS (identity and access) and ZeroKMS (keys), and built
on [Effect](https://effect.website). You can use it with Promises or with
Effects.

```bash
npm install @cipherstash/manage
```

Requires Node.js 24 or later.

## Use it with Promises

Every method resolves to `{ data }` or `{ failure }`, the same `Result` the
rest of the CipherStash packages return. A failed call never rejects. Check
`failure` first; `data` is typed once it is ruled out.

```ts
import { createManageClient } from '@cipherstash/manage'

const manage = createManageClient()

const created = await manage.keysets.create({
  name: 'orders',
  description: 'Order data',
})

if (created.failure) {
  switch (created.failure.type) {
    case 'CONFLICT':
      console.log('The keyset already exists.')
      break
    case 'FORBIDDEN':
      console.log(created.failure.message)
      break
    default:
      throw created.failure
  }
} else {
  console.log(created.data.id)
}
```

## Use it with Effect

`@cipherstash/manage/effect` has the same methods. Each returns an `Effect`
that fails with a tagged error and needs nothing from the environment.

```ts
import { Effect } from 'effect'
import { makeManageClient } from '@cipherstash/manage/effect'

const manage = makeManageClient()

const ensureKeyset = manage.keysets
  .create({ name: 'orders', description: 'Order data' })
  .pipe(Effect.catchTag('ConflictError', () => Effect.void))
```

To take the client from the environment, use the `Manage` service:

```ts
import { Manage } from '@cipherstash/manage/effect'

const program = Effect.gen(function* () {
  const manage = yield* Manage
  return yield* manage.keysets.list()
})

Effect.runPromise(program.pipe(Effect.provide(Manage.layer())))
```

## Authentication

Authentication is [`@cipherstash/auth`](https://www.npmjs.com/package/@cipherstash/auth),
which this package depends on. With no options, the client uses
`AutoStrategy.detect()`: an access key from `CS_CLIENT_ACCESS_KEY` and
`CS_WORKSPACE_CRN`, or else the login saved by `stash auth login`. Detection
runs on the first call, not when the client is created.

To choose the credential, pass a strategy:

```ts
import { AccessKeyStrategy } from '@cipherstash/auth'
import { createManageClient } from '@cipherstash/manage'

const strategy = AccessKeyStrategy.create(workspaceCrn, accessKey)
if (strategy.failure) throw strategy.failure.error

const manage = createManageClient({ authStrategy: strategy.data })
```

`authStrategy` is the same option `Encryption()` in `@cipherstash/stack`
takes, and takes the same strategies: `AutoStrategy`, `AccessKeyStrategy`,
`DeviceSessionStrategy`, `OidcFederationStrategy`, and those of
`@cipherstash/auth/wasm-inline` (and `/wasm`) for runtimes without native
modules.

The token names its workspace, the CTS host that issued it and the ZeroKMS
host for its region. The client reads all three from it, so there is no region
or URL to configure and no workspace id to pass. Most CTS operations take the
workspace as a header, and the client sends the token's. `accessKeys.create`
and `accessKeys.delete` take it as a `workspaceId` field of the body: the
client sets that field to the token's, replacing one you pass. The exception
is `workspaces.update(id, …)`, which names the workspace it changes. No other
payload has a workspace field, and one you add is sent as it is and ignored
by the service. `accessKeys.update` is the exception to sending fields the
API does not name: the service refuses them, so the client refuses them
first, with a `ValidationError` naming the field.

With no `authStrategy`, credentials are looked for on Node.js only. On a
runtime that loads the wasm build of `@cipherstash/auth` (Deno, Cloudflare
Workers), pass a strategy from `@cipherstash/auth/wasm-inline`. `ctsUrl` and `zerokmsUrl` override the hosts.

What a call may do depends on the role of the credential. Most write
operations need the admin role.

## The API

| Group | Methods |
|---|---|
| `accessKeys` | `list`, `create`, `update`, `delete` |
| `actors` | `list`, `create`, `delete` |
| `devices` | `list`, `listMine` |
| `memberships` | `list`, `create`, `delete` |
| `oidcProviders` | `list`, `create`, `delete` |
| `regions` | `list` |
| `workspaces` | `create`, `update` |
| `keysets` | `list`, `create`, `modify`, `enable`, `disable`, `grant`, `revoke`, `grantDevice`, `revokeDevice` |
| `clients` | `list`, `create`, `delete`, `createDevice`, `listDevices` |

A method takes its path parameters first and then its payload or its query
parameters: `actors.delete(id)`, `workspaces.update(id, { name })`,
`actors.list({ limit: 50 })`. Request and response types are exported as the
`Cts` and `ZeroKms` namespaces.

`accessKeys.create`, `actors.create`, `clients.create`,
`clients.createDevice` and `keysets.create` with a `client` return a secret
once. Store it when you get it. If such a
call fails with a `ResponseDecodeError`, the credential was created and the
service's answer did not match this SDK's schema: `failure.body()` returns
the response text, secret included. It is a method and not a property, so
logging the error does not log the secret.

## Errors

The OpenAPI documents give most error responses a status and one line of text
and no body. The client reads the body the service sends anyway, adds what the
API reference says that status means for that operation, and gives you one of
these:

| `_tag` | `type` | When |
|---|---|---|
| `ValidationError` | `VALIDATION` | The input does not match the API schema. Nothing was sent. `issues` names each field. |
| `AuthenticationError` | `AUTHENTICATION` | No credentials were found, or no token could be obtained. Nothing was sent. `reason` is the `@cipherstash/auth` error code, `help` its guidance. |
| `InvalidRequestError` | `INVALID_REQUEST` | 400 or 422 |
| `UnauthorizedError` | `UNAUTHORIZED` | 401 |
| `UsageLimitError` | `USAGE_LIMIT` | 402 |
| `ForbiddenError` | `FORBIDDEN` | 403 |
| `NotFoundError` | `NOT_FOUND` | 404 |
| `ConflictError` | `CONFLICT` | 409 or 412 |
| `RateLimitedError` | `RATE_LIMITED` | 429. `retryAfterSeconds` when the service says. |
| `ServerError` | `SERVER_ERROR` | 5xx. `retryAfterSeconds` when the service says. |
| `UnexpectedStatusError` | `UNEXPECTED_STATUS` | Any other status, including a redirect: the client never follows one |
| `NetworkError` | `NETWORK` | No response arrived |
| `TimeoutError` | `TIMEOUT` | An attempt took longer than `timeoutMs`. `sent` says whether the request had gone out |
| `CancelledError` | `CANCELLED` | The call's `signal` fired. `sent` says whether the request had gone out |
| `ResponseDecodeError` | `RESPONSE_DECODE` | A success whose body is not JSON or does not match the schema. The call may have taken effect. `body()` returns what arrived. |
| `UnexpectedError` | `UNEXPECTED` | A bug in this package or in the `fetch` it was given. Whether the request was sent is not known. |

A method never throws and its Promise never rejects: every failure is one of
these.

Every error has `service`, `operation` (for example `keysets.create`),
`method`, `path`, `retryable` and a `message` you can show as it is.
`retryable` says whether sending the same call again is safe, and it is the
rule the client's own retries follow: a lost connection or a timeout is
retryable on `keysets.list` and not on `keysets.create`.

A `message` puts what the service said first, then what the API reference
says about that status on that operation:

```text
clients.createDevice failed with 409 Conflict from ZeroKMS. A device client already exists for this device. Conflict - the device already has a client in this workspace.
```

When the response has no body, only the reference's line follows the status.

An error from a response also has `status`, `code` (the `cs_code` or `error`
field of the body, when there is one), `detail` (what the service said),
`description` (what the API reference says) and `documented` (whether the
reference lists that status for that operation).

## Options

| Option | Default | |
|---|---|---|
| `authStrategy` | `AutoStrategy.detect()` | The `@cipherstash/auth` strategy that supplies the token |
| `timeoutMs` | `30000` | How long one attempt may take |
| `retries` | `2` | Extra attempts after a failure that is safe to retry. `0` turns retries off |
| `validate` | `true` | Check a payload against the API schema before sending it |
| `ctsUrl`, `zerokmsUrl` | from the token | Send requests to these hosts |
| `fetch` | `globalThis.fetch` | The `fetch` to use |

A 429 or a 503 is retried for any operation. A lost connection, a timeout, a
502 or a 504 is retried only for an operation that reads, because a write may
already have happened. A timeout that ran out while the token was still being
fetched sent nothing, so it is retried for a write too.

The wait before a retry starts at about 200 ms and doubles, up to 10 seconds.
After a 429 or a 503 it is at least the `Retry-After` the service sent. When
that is longer than `timeoutMs`, the call fails with the error and you decide
whether to wait its `retryAfterSeconds`.

`timeoutMs` must be a finite number above zero and `retries` a whole number,
zero or more. Creating a client with anything else throws a `RangeError`.

### Cancelling a call

Every method takes an optional last argument, `{ signal }`. When the signal
fires, the call stops: a request in flight is aborted, no retry follows, and
the call resolves to a `CancelledError` rather than rejecting.

```ts
const keysets = await manage.keysets.list(undefined, {
  signal: AbortSignal.timeout(5_000),
})
```

The Effect entry takes the same argument, and an Effect is also cancelled by
interrupting its fiber.

Path parameters, the payload and query parameters are checked before a token
is fetched, so a `ValidationError` costs no request. The payload is copied
when the method is called, and every attempt sends that copy. That holds for
the Effect entry too: changing the object before the Effect runs changes
nothing. A query parameter set to `undefined` is left out. Its `issues` and `message` name the field and what was expected,
never the value that was given.

## Effect as a dependency

`effect` is a dependency of this package, at `^4.1.7`. If your application
uses Effect too, keep its version inside that range so the two share one copy.
Effect 4 is ESM-only; the CommonJS build of this package loads it with
`require`, which Node.js 24 supports.

## How the client is generated

```text
openapi/cts.json, openapi/zerokms.json   snapshots of the upstream documents
openapi/surface.mjs                      which operations the SDK exposes, and their names
scripts/codegen.mjs                      snapshots + surface -> src/generated/*
```

`pnpm run spec:fetch` refreshes the snapshots from the live services.
`pnpm run codegen` regenerates `src/generated/`. Both outputs are committed.

`openapi/surface.mjs` must list every operation of both documents, either as
an SDK method or as excluded with a reason. Codegen fails on an operation it
does not list, so a new upstream endpoint cannot be missed or exposed by
accident. `pnpm test` reruns the generator and fails when `src/generated/` is
not what the committed snapshots produce.

To pick up an upstream API change:

```bash
pnpm --filter @cipherstash/manage run spec:fetch
```

```bash
pnpm --filter @cipherstash/manage run codegen
```

Then classify anything codegen reports in `openapi/surface.mjs`, run the
tests, and add a changeset.
