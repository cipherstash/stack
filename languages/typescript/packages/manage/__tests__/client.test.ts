import type * as Auth from '@cipherstash/auth'
import type * as AuthWasm from '@cipherstash/auth/wasm-inline'
import { Effect } from 'effect'
import { describe, expect, expectTypeOf, it } from 'vitest'
import { Manage, makeManageClient } from '../src/effect.js'
import {
  type AuthFailure,
  type AuthStrategy,
  type CallOptions,
  type Cts,
  createManageClient,
  type ManageError,
  operations,
  type Result,
  type ZeroKms,
} from '../src/index.js'
import { fakeFetch, json, options, text, token } from './helpers.js'

// Assignable both ways. An identity check would be stricter than wanted: the
// generated client spells a payload as a schema's `Encoded` type, which is the
// same type as the exported alias but not the same expression.
type Mutual<A, B> = [A] extends [B] ? ([B] extends [A] ? true : false) : false

const keyset = {
  id: '550e8400-e29b-41d4-a716-446655440000',
  name: 'orders',
  description: 'Order data',
  is_disabled: false,
}

describe('successful calls', () => {
  it('decodes a list', async () => {
    const { fetch, requests } = fakeFetch(json(200, [keyset]))
    const manage = createManageClient(options(fetch))
    const result = await manage.keysets.list({})
    expect(result).toEqual({ data: [keyset] })
    expect(requests[0]?.body).toEqual({})
  })

  it('fills in the workspace id of a body that wants one', async () => {
    const { fetch, requests } = fakeFetch(
      json(201, { accessKey: 'CSAK.secret', role: 'member' }),
    )
    const manage = createManageClient(options(fetch))
    const result = await manage.accessKeys.create({ keyName: 'ci' })
    expect(result).toEqual({
      data: { accessKey: 'CSAK.secret', role: 'member' },
    })
    expect(requests[0]?.body).toEqual({
      keyName: 'ci',
      workspaceId: token.workspaceId,
    })
  })

  it('sends the workspace of the token, whatever the caller passes', async () => {
    const { fetch, requests } = fakeFetch(
      json(201, { accessKey: 'CSAK.secret', role: 'member' }),
    )
    const manage = createManageClient(options(fetch))
    // `workspaceId` is not part of the payload type. It is an extra field
    // here, as an untyped caller could pass it.
    await manage.accessKeys.create({
      keyName: 'ci',
      workspaceId: 'E4UMRN47WJNSMAKR',
    })
    expect(requests[0]?.body).toEqual({
      keyName: 'ci',
      workspaceId: token.workspaceId,
    })
  })

  it('takes the strategies and failures of @cipherstash/auth as they are', () => {
    expectTypeOf<Auth.AuthFailure>().toExtend<AuthFailure>()
    expectTypeOf<Auth.AccessKeyStrategy>().toExtend<AuthStrategy>()
    expectTypeOf<Auth.AutoStrategy>().toExtend<AuthStrategy>()
    expectTypeOf<AuthWasm.AccessKeyStrategy>().toExtend<AuthStrategy>()
    expectTypeOf<AuthWasm.OidcFederationStrategy>().toExtend<AuthStrategy>()
  })

  it('sends the payload as it was when the Effect was made', async () => {
    const { fetch, requests } = fakeFetch(json(200, {}))
    const payload = { name: 'orders', description: 'Order data' }
    const effect = makeManageClient(
      options(fetch, { validate: false }),
    ).keysets.create(payload)
    payload.name = 'changed before the Effect ran'
    await Effect.runPromise(Effect.result(effect))
    expect(requests[0]?.body).toEqual({
      name: 'orders',
      description: 'Order data',
    })
  })

  it('exports a manifest that cannot be changed', () => {
    expect(Object.isFrozen(operations)).toBe(true)
    expect(Object.isFrozen(operations.cts.accessKeys.create)).toBe(true)
    expect(Object.isFrozen(operations.cts.accessKeys.create.errors)).toBe(true)
    expect(() => {
      ;(operations.zerokms.keysets.list as unknown as { path: string }).path =
        '/elsewhere'
    }).toThrow(TypeError)
  })

  it('sends query parameters and takes none as well', async () => {
    const page = { items: [], nextCursor: null }
    const { fetch, requests } = fakeFetch(json(200, page))
    const manage = createManageClient(options(fetch))
    expect(await manage.actors.list()).toEqual({ data: page })
    expect(await manage.actors.list({ cursor: 'abc' })).toEqual({ data: page })
    expect(requests[0]?.url.search).toBe('')
    expect(requests[1]?.url.searchParams.get('cursor')).toBe('abc')
  })

  it('sends an empty payload when an optional one is left out', async () => {
    const { fetch, requests } = fakeFetch(json(200, []))
    const manage = createManageClient(options(fetch))
    await manage.keysets.list()
    await manage.clients.list()
    await manage.clients.list({ keyset_id: { Name: 'orders' } })
    expect(requests.map((r) => r.body)).toEqual([
      {},
      null,
      { keyset_id: { Name: 'orders' } },
    ])
    // The header says JSON even when the body is the JSON value null.
    expect(requests[1]?.headers.get('content-type')).toContain('json')
  })

  it('resolves an operation with no response body', async () => {
    const { fetch } = fakeFetch(new Response(null, { status: 201 }))
    const manage = createManageClient(options(fetch))
    const result = await manage.workspaces.create({
      name: 'staging',
      region: 'us-west-1.aws',
    })
    expect(result.failure).toBeUndefined()
    expect('data' in result).toBe(true)
  })

  it('sends to the hosts in the options when they are set', async () => {
    const { fetch, requests } = fakeFetch(json(200, []))
    const manage = createManageClient(
      options(fetch, {
        ctsUrl: 'http://localhost:3001/',
        zerokmsUrl: 'http://localhost:3002',
      }),
    )
    await manage.regions.list()
    await manage.keysets.list({})
    expect(requests.map((r) => r.url.href)).toEqual([
      'http://localhost:3001/api/regions',
      'http://localhost:3002/list-keysets',
    ])
  })
})

describe('the Effect entry point', () => {
  it('returns Effects that fail with tagged errors', async () => {
    const { fetch } = fakeFetch(text(409, ''))
    const manage = makeManageClient(options(fetch))
    const program = manage.keysets
      .create({ name: 'orders', description: 'Order data' })
      .pipe(Effect.catchTag('ConflictError', (e) => Effect.succeed(e.status)))
    expect(await Effect.runPromise(program)).toBe(409)
  })

  it('provides the client as a service', async () => {
    const { fetch } = fakeFetch(json(200, [keyset]))
    const program = Effect.gen(function* () {
      const manage = yield* Manage
      return yield* manage.keysets.list({})
    })
    const keysets = await Effect.runPromise(
      program.pipe(Effect.provide(Manage.layer(options(fetch)))),
    )
    expect(keysets).toEqual([keyset])
  })
})

describe('types', () => {
  it('derives arguments and results from the generated client', () => {
    const manage = createManageClient(options(fakeFetch().fetch))
    const effects = makeManageClient(options(fakeFetch().fetch))

    const same: [
      Mutual<
        Parameters<typeof manage.keysets.create>,
        [payload: ZeroKms.CreateKeysetRequest, options?: CallOptions]
      >,
      Mutual<
        Awaited<ReturnType<typeof manage.keysets.list>>,
        Result<ReadonlyArray<ZeroKms.Keyset>, ManageError>
      >,
      Mutual<
        Parameters<typeof manage.actors.delete>,
        [actorIdentifier: string, options?: CallOptions]
      >,
      Mutual<Parameters<typeof manage.regions.list>, [options?: CallOptions]>,
      Mutual<
        Parameters<typeof manage.actors.list>,
        [
          params?: { readonly limit?: number; readonly cursor?: string },
          options?: CallOptions,
        ]
      >,
      Mutual<
        Parameters<typeof manage.workspaces.update>,
        [
          workspaceId: string,
          payload: Cts.UpdateWorkspaceRequest,
          options?: CallOptions,
        ]
      >,
      Mutual<
        ReturnType<typeof effects.keysets.list>,
        Effect.Effect<ReadonlyArray<ZeroKms.Keyset>, ManageError>
      >,
      Mutual<
        ReturnType<typeof effects.workspaces.create>,
        Effect.Effect<void, ManageError>
      >,
    ] = [true, true, true, true, true, true, true, true]
    expect(same).not.toContain(false)
    // The workspace id comes from the token, so it is optional here.
    expectTypeOf(manage.accessKeys.create).toBeCallableWith({ keyName: 'ci' })
    // @ts-expect-error a keyset needs a description
    void (() => manage.keysets.create({ name: 'orders' }))
  })
})
