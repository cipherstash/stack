import { describe, expect, it } from 'vitest'
import { createManageClient, isManageError } from '../src/index.js'
import { fakeFetch, json, options, text, token } from './helpers.js'

const newKeyset = { name: 'orders', description: 'Order data' }

describe('error responses', () => {
  it('reads the JSON body ZeroKMS sends', async () => {
    const { fetch } = fakeFetch(
      json(401, {
        error: 'missing_token',
        error_description:
          'No bearer token was supplied in the Authorization header.',
      }),
    )
    const { failure } = await createManageClient(options(fetch)).keysets.list(
      {},
    )
    expect(failure).toMatchObject({
      _tag: 'UnauthorizedError',
      code: 'missing_token',
      detail: 'No bearer token was supplied in the Authorization header.',
      description: 'Unauthorized - missing or invalid token',
      documented: true,
      retryable: false,
    })
    expect(failure?.message).toBe(
      'keysets.list failed with 401 Unauthorized from ZeroKMS. ' +
        'No bearer token was supplied in the Authorization header. ' +
        'Unauthorized - missing or invalid token. ' +
        'Check that the credential is for this workspace and has not been revoked.',
    )
  })

  it('reads the plain text CTS sends', async () => {
    const { fetch } = fakeFetch(text(401, 'No bearer token provided'))
    const { failure } = await createManageClient(
      options(fetch),
    ).accessKeys.list()
    expect(failure).toMatchObject({
      _tag: 'UnauthorizedError',
      code: undefined,
      detail: 'No bearer token provided',
    })
  })

  it('prefers cs_code over the OAuth error code', async () => {
    const { fetch } = fakeFetch(
      json(402, {
        error: 'access_denied',
        error_description: 'Over the limit',
        cs_code: 'USAGE_LIMIT_EXCEEDED',
      }),
    )
    const { failure } = await createManageClient(options(fetch)).keysets.list(
      {},
    )
    expect(failure).toMatchObject({
      _tag: 'UsageLimitError',
      code: 'USAGE_LIMIT_EXCEEDED',
      documented: false,
    })
  })

  it('falls back to the API reference when the body is empty', async () => {
    const { fetch } = fakeFetch(new Response(null, { status: 409 }))
    const { failure } = await createManageClient(
      options(fetch),
    ).clients.createDevice({ name: 'laptop', description: 'My laptop' })
    expect(failure).toMatchObject({ _tag: 'ConflictError', detail: undefined })
    expect(failure?.message).toBe(
      'clients.createDevice failed with 409 Conflict from ZeroKMS. ' +
        'Conflict - the device already has a client in this workspace.',
    )
  })

  it('drops an HTML error page', async () => {
    const { fetch } = fakeFetch(
      new Response('<html><body>502 Bad Gateway</body></html>', {
        status: 502,
        headers: { 'content-type': 'text/html' },
      }),
    )
    const { failure } = await createManageClient(options(fetch)).keysets.create(
      newKeyset,
    )
    expect(failure).toMatchObject({
      _tag: 'ServerError',
      status: 502,
      detail: undefined,
      documented: false,
      retryable: true,
    })
    expect(failure?.message).not.toContain('<html>')
  })

  it.each([
    [400, 'InvalidRequestError'],
    [403, 'ForbiddenError'],
    [404, 'NotFoundError'],
    [412, 'ConflictError'],
    [422, 'InvalidRequestError'],
    [418, 'UnexpectedStatusError'],
    [500, 'ServerError'],
  ])('sorts a %i into %s', async (status, tag) => {
    const { fetch } = fakeFetch(text(status, 'because'))
    const { failure } = await createManageClient(
      options(fetch),
    ).oidcProviders.create({ issuer: 'https://idp.test', vendor: 'clerk' })
    expect(failure?._tag).toBe(tag)
    expect(isManageError(failure)).toBe(true)
  })

  it('reports Retry-After on a 429', async () => {
    const { fetch } = fakeFetch(text(429, 'slow down', { 'retry-after': '7' }))
    const { failure } = await createManageClient(options(fetch)).regions.list()
    expect(failure).toMatchObject({
      _tag: 'RateLimitedError',
      retryAfterSeconds: 7,
      retryable: true,
    })
  })

  it('reports a success body that does not match the schema', async () => {
    const { fetch } = fakeFetch(json(200, [{ id: 42 }]))
    const { failure } = await createManageClient(options(fetch)).keysets.list(
      {},
    )
    expect(failure?._tag).toBe('ResponseDecodeError')
    expect(failure?.message).toContain('may have taken effect')
  })

  it('reports a success body that is not JSON', async () => {
    const { fetch } = fakeFetch(text(200, 'OK'))
    const { failure } = await createManageClient(options(fetch)).keysets.list(
      {},
    )
    expect(failure?._tag).toBe('ResponseDecodeError')
  })
})

describe('failures before a response', () => {
  it('rejects an invalid payload without sending it', async () => {
    const { fetch, requests } = fakeFetch(json(200, {}))
    const { failure } = await createManageClient(options(fetch)).keysets.create(
      { name: 'not a valid name!', description: 'x' },
    )
    expect(failure).toMatchObject({
      _tag: 'ValidationError',
      operation: 'keysets.create',
    })
    expect(failure?.message).toContain('name')
    expect(requests).toHaveLength(0)
  })

  it('sends an invalid payload when validation is off', async () => {
    const { fetch, requests } = fakeFetch(text(400, 'bad name'))
    const { failure } = await createManageClient(
      options(fetch, { validate: false }),
    ).keysets.create({ name: 'not a valid name!', description: 'x' })
    expect(failure?._tag).toBe('InvalidRequestError')
    expect(requests).toHaveLength(1)
  })

  it('reports a strategy failure', async () => {
    const { fetch, requests } = fakeFetch(json(200, []))
    const manage = createManageClient({
      fetch,
      authStrategy: {
        getToken: async () => ({
          failure: {
            type: 'NOT_AUTHENTICATED',
            error: new Error('no credentials found'),
            help: 'Run `stash auth login`.',
          },
        }),
      },
    })
    const { failure } = await manage.keysets.list({})
    expect(failure).toMatchObject({
      _tag: 'AuthenticationError',
      reason: 'NOT_AUTHENTICATED',
      help: 'Run `stash auth login`.',
    })
    expect(failure?.message).toBe(
      'keysets.list was not sent: getting a token failed (NOT_AUTHENTICATED): no credentials found Run `stash auth login`.',
    )
    expect(requests).toHaveLength(0)
  })

  it('accepts a strategy that succeeds', async () => {
    const { fetch } = fakeFetch(json(200, []))
    const manage = createManageClient({
      fetch,
      authStrategy: { getToken: async () => ({ data: token }) },
    })
    expect(await manage.keysets.list({})).toEqual({ data: [] })
  })

  it('accepts a strategy that resolves to the token, as the wasm ones do', async () => {
    const { fetch } = fakeFetch(json(200, []))
    const manage = createManageClient({
      fetch,
      authStrategy: { getToken: async () => token },
    })
    expect(await manage.keysets.list()).toEqual({ data: [] })
  })

  it('reports a strategy that throws, as the wasm ones do', async () => {
    const manage = createManageClient({
      fetch: fakeFetch().fetch,
      authStrategy: {
        getToken: async () => {
          throw Object.assign(new Error('access key rejected'), {
            code: 'INVALID_ACCESS_KEY',
          })
        },
      },
    })
    const { failure } = await manage.keysets.list()
    expect(failure).toMatchObject({
      _tag: 'AuthenticationError',
      reason: 'INVALID_ACCESS_KEY',
    })
    expect(failure?.message).toBe(
      'keysets.list was not sent: getting a token failed (INVALID_ACCESS_KEY): access key rejected',
    )
  })

  it('reports a strategy that returns something else', async () => {
    const manage = createManageClient({
      fetch: fakeFetch().fetch,
      // @ts-expect-error not a token
      authStrategy: { getToken: async () => 'just-a-string' },
    })
    const { failure } = await manage.keysets.list()
    expect(failure?._tag).toBe('AuthenticationError')
  })

  it('reports a token with no ZeroKMS host', async () => {
    const manage = createManageClient({
      fetch: fakeFetch().fetch,
      authStrategy: { getToken: async () => ({ ...token, services: {} }) },
    })
    const { failure } = await manage.keysets.list()
    expect(failure?.message).toContain('zerokmsUrl')
  })

  it('reports a request that never got an answer', async () => {
    const { fetch } = fakeFetch(new TypeError('fetch failed'))
    const { failure } = await createManageClient(options(fetch)).keysets.list(
      {},
    )
    expect(failure).toMatchObject({ _tag: 'NetworkError', retryable: true })
    expect(failure?.message).toContain('could not reach ZeroKMS')
  })

  it('times out', async () => {
    const fetch: typeof globalThis.fetch = (_input, init) =>
      new Promise((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () =>
          reject(new Error('aborted')),
        )
      })
    const { failure } = await createManageClient(
      options(fetch, { timeoutMs: 20 }),
    ).keysets.list({})
    expect(failure).toMatchObject({ _tag: 'TimeoutError', timeoutMs: 20 })
  })
})

describe('retries', () => {
  it('retries a 503 for a write', async () => {
    const created = {
      id: '550e8400-e29b-41d4-a716-446655440000',
      ...newKeyset,
      is_disabled: false,
    }
    const { fetch, requests } = fakeFetch(text(503, ''), json(200, created))
    const result = await createManageClient(
      options(fetch, { retries: 2 }),
    ).keysets.create(newKeyset)
    expect(result).toEqual({ data: created })
    expect(requests).toHaveLength(2)
  })

  it('retries a lost connection for a read', async () => {
    const { fetch, requests } = fakeFetch(
      new TypeError('fetch failed'),
      json(200, []),
    )
    const result = await createManageClient(
      options(fetch, { retries: 2 }),
    ).keysets.list({})
    expect(result).toEqual({ data: [] })
    expect(requests).toHaveLength(2)
  })

  it('does not retry a lost connection for a write', async () => {
    const { fetch, requests } = fakeFetch(new TypeError('fetch failed'))
    const result = await createManageClient(
      options(fetch, { retries: 2 }),
    ).keysets.create(newKeyset)
    expect(result.failure?._tag).toBe('NetworkError')
    expect(requests).toHaveLength(1)
  })

  it('does not retry a 502 or a 500 for a write', async () => {
    for (const status of [500, 502]) {
      const { fetch, requests } = fakeFetch(text(status, ''))
      await createManageClient(options(fetch, { retries: 2 })).keysets.create(
        newKeyset,
      )
      expect(requests).toHaveLength(1)
    }
  })

  it('gives up after the configured number of retries', async () => {
    const { fetch, requests } = fakeFetch(text(429, ''))
    const result = await createManageClient(
      options(fetch, { retries: 2 }),
    ).regions.list()
    expect(result.failure?._tag).toBe('RateLimitedError')
    expect(requests).toHaveLength(3)
  })

  it('does not retry a 4xx', async () => {
    const { fetch, requests } = fakeFetch(text(403, ''))
    await createManageClient(options(fetch, { retries: 2 })).regions.list()
    expect(requests).toHaveLength(1)
  })
})
