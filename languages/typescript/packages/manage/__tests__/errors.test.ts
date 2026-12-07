import { inspect } from 'node:util'
import { describe, expect, it, vi } from 'vitest'
import { parseRetryAfter } from '../src/errors.js'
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
      // A write: the gateway may have passed it on before failing.
      retryable: false,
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
      'keysets.list was not sent: getting a token failed (NOT_AUTHENTICATED): no credentials found. Run `stash auth login`.',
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

    // The same failure on a write is not safe to send again.
    const write = await createManageClient(options(fetch)).keysets.create(
      newKeyset,
    )
    expect(write.failure).toMatchObject({
      _tag: 'NetworkError',
      retryable: false,
    })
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
    expect(failure).toMatchObject({
      _tag: 'TimeoutError',
      timeoutMs: 20,
      retryable: true,
    })
    const write = await createManageClient(
      options(fetch, { timeoutMs: 20 }),
    ).keysets.create(newKeyset)
    expect(write.failure).toMatchObject({
      _tag: 'TimeoutError',
      retryable: false,
    })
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

describe('review findings', () => {
  it('reads a JSON error body with none of the known fields', async () => {
    for (const body of [['name is taken'], { reason: 'name is taken' }]) {
      const { fetch } = fakeFetch(json(400, body))
      const { failure } = await createManageClient(
        options(fetch),
      ).keysets.create(newKeyset)
      expect(failure).toMatchObject({
        _tag: 'InvalidRequestError',
        detail: JSON.stringify(body),
      })
      expect(failure?.message).toContain('name is taken')
    }
  })

  it('reads Retry-After as seconds or a date, and an empty one as absent', () => {
    expect(parseRetryAfter('7')).toBe(7)
    expect(parseRetryAfter('')).toBeUndefined()
    expect(parseRetryAfter('  ')).toBeUndefined()
    expect(parseRetryAfter(undefined)).toBeUndefined()
    expect(parseRetryAfter('soon')).toBeUndefined()
    const now = Date.parse('2026-01-01T00:00:00Z')
    expect(parseRetryAfter('Thu, 01 Jan 2026 00:00:30 GMT', now)).toBe(30)
    expect(parseRetryAfter('Wed, 31 Dec 2025 23:00:00 GMT', now)).toBe(0)
  })

  it('waits for Retry-After before retrying a 429', async () => {
    const { fetch, requests } = fakeFetch(
      text(429, '', { 'retry-after': '1' }),
      json(200, []),
    )
    const started = Date.now()
    const result = await createManageClient(
      options(fetch, { retries: 2 }),
    ).keysets.list()
    expect(result).toEqual({ data: [] })
    expect(requests).toHaveLength(2)
    expect(Date.now() - started).toBeGreaterThanOrEqual(990)
  })

  it('does not wait for a Retry-After longer than the timeout', async () => {
    const { fetch, requests } = fakeFetch(
      text(429, '', { 'retry-after': '120' }),
    )
    const { failure } = await createManageClient(
      options(fetch, { retries: 2, timeoutMs: 5_000 }),
    ).keysets.list()
    expect(failure).toMatchObject({
      _tag: 'RateLimitedError',
      retryAfterSeconds: 120,
    })
    expect(requests).toHaveLength(1)
  })

  it('rejects a path parameter that cannot go in a URL, before getting a token', async () => {
    const getToken = vi.fn(async () => ({ data: token }))
    const { fetch, requests } = fakeFetch(json(200, {}))
    const manage = createManageClient({ fetch, authStrategy: { getToken } })
    for (const id of ['', '..', ' ']) {
      const { failure } = await manage.actors.delete(id)
      expect(failure).toMatchObject({
        _tag: 'ValidationError',
        retryable: false,
      })
      expect(failure?.message).toContain('actors.delete was not sent')
    }
    expect(getToken).not.toHaveBeenCalled()
    expect(requests).toHaveLength(0)
  })

  it('validates a payload before getting a token', async () => {
    const getToken = vi.fn(async () => ({ data: token }))
    const manage = createManageClient({
      fetch: fakeFetch().fetch,
      authStrategy: { getToken },
    })
    // @ts-expect-error `description` is required
    const { failure } = await manage.keysets.create({ name: 'orders' })
    expect(failure?._tag).toBe('ValidationError')
    expect(getToken).not.toHaveBeenCalled()
  })

  it('names every invalid field, and never the value given', async () => {
    const manage = createManageClient(options(fakeFetch().fetch))
    const { failure } = await manage.accessKeys.create({
      // @ts-expect-error not a string
      keyName: { leaked: 'CSAK.SECRET' },
      tokenExpiry: -5,
    })
    expect(failure).toMatchObject({
      _tag: 'ValidationError',
      issues: [
        'keyName: Expected string',
        'tokenExpiry: Expected a value greater than or equal to 0',
      ],
    })
    expect(JSON.stringify(failure) + failure?.message).not.toContain(
      'CSAK.SECRET',
    )
  })

  it('keeps a secret in a mismatched response out of the error', async () => {
    const { fetch } = fakeFetch(
      json(201, { accessKey: { leaked: 'CSAK.SECRET' }, role: 'member' }),
    )
    const { failure } = await createManageClient(
      options(fetch),
    ).accessKeys.create({ keyName: 'ci' })
    expect(failure).toMatchObject({
      _tag: 'ResponseDecodeError',
      issues: ['accessKey: Expected RawAccessKey'],
    })
    expect(failure).not.toHaveProperty('cause')
    expect(
      JSON.stringify(failure) +
        failure?.message +
        inspect(failure, { depth: 8 }),
    ).not.toContain('CSAK.SECRET')
  })

  it('reports a payload that cannot be written as JSON, with validation off', async () => {
    const { fetch, requests } = fakeFetch(json(200, {}))
    const circular: Record<string, unknown> = { name: 'a', description: 'b' }
    circular['CSAK.SECRET'] = circular
    const manage = createManageClient(options(fetch, { validate: false }))
    for (const payload of [
      circular,
      { name: 'a', description: 'b', big: 1n },
    ]) {
      const { failure } = await manage.keysets.create(payload as never)
      expect(failure?._tag).toBe('ValidationError')
      expect(failure?.message).toContain('cannot be written as JSON')
      // Node names the property that closes a circle. The error does not.
      expect(failure?.message).not.toContain('CSAK.SECRET')
    }
    expect(requests).toHaveLength(0)
  })

  it('never throws or rejects, even for a bug', async () => {
    const broken = options(fakeFetch(json(200, [])).fetch)
    Object.defineProperty(broken, 'timeoutMs', {
      get() {
        throw new Error('boom')
      },
    })
    const result = await createManageClient(broken).keysets.list()
    expect(result.failure).toMatchObject({
      _tag: 'UnexpectedError',
      type: 'UNEXPECTED',
      retryable: false,
      operation: 'keysets.list',
    })
    expect(result.failure?.message).toBe(
      'keysets.list failed unexpectedly: boom',
    )
    expect(isManageError(result.failure)).toBe(true)
  })
})

describe('the token stays out of errors', () => {
  // Walks every own property, enumerable or not, which is further than a
  // logger goes.
  const holds = (value: unknown, needle: string, seen = new Set()): boolean => {
    if (typeof value === 'string') return value.includes(needle)
    if (typeof value !== 'object' || value === null || seen.has(value)) {
      return false
    }
    seen.add(value)
    return Reflect.ownKeys(value).some((key) =>
      holds(Reflect.get(value, key), needle, seen),
    )
  }

  it.each([
    ['a body that is not JSON', () => text(200, '{not json')],
    ['an empty body', () => new Response(null, { status: 200 })],
    ['a body of the wrong shape', () => json(200, [{ id: 42 }])],
    ['a lost connection', () => new TypeError('fetch failed')],
    ['an error status', () => text(500, 'broken')],
  ])('after %s', async (_name, reply) => {
    const { fetch } = fakeFetch(reply())
    const { failure } = await createManageClient(options(fetch)).keysets.list()
    expect(failure).toBeDefined()
    expect(holds(failure, token.token)).toBe(false)
  })
})
