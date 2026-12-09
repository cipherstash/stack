import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { inspect } from 'node:util'
import { Effect } from 'effect'
import { describe, expect, it, vi } from 'vitest'
import { makeManageClient } from '../src/effect.js'
import { parseRetryAfter } from '../src/errors.js'
import {
  createManageClient,
  isManageError,
  type ManageOptions,
} from '../src/index.js'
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
    Object.defineProperty(broken, 'validate', {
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

  const hangs: typeof globalThis.fetch = (_input, init) =>
    new Promise((_resolve, reject) => {
      init?.signal?.addEventListener('abort', () =>
        reject(new Error('aborted')),
      )
    })
  const throwsAfterTheToken = (): ManageOptions => {
    const broken = options(fakeFetch(json(200, [])).fetch)
    // Read once the token is in hand, so the defect happens with it in scope.
    Object.defineProperty(broken, 'zerokmsUrl', {
      get() {
        throw new Error('boom')
      },
    })
    return broken
  }

  it.each<[string, string, () => ManageOptions]>([
    [
      'a body that is not JSON',
      'ResponseDecodeError',
      () => options(fakeFetch(text(200, '{not json')).fetch),
    ],
    [
      'an empty body',
      'ResponseDecodeError',
      () => options(fakeFetch(new Response(null, { status: 200 })).fetch),
    ],
    [
      'a body of the wrong shape',
      'ResponseDecodeError',
      () => options(fakeFetch(json(200, [{ id: 42 }])).fetch),
    ],
    [
      'a lost connection',
      'NetworkError',
      () => options(fakeFetch(new TypeError('fetch failed')).fetch),
    ],
    [
      'a 500',
      'ServerError',
      () => options(fakeFetch(text(500, 'broken')).fetch),
    ],
    [
      'a 429',
      'RateLimitedError',
      () => options(fakeFetch(text(429, 'slow down')).fetch),
    ],
    [
      'a 403',
      'ForbiddenError',
      () => options(fakeFetch(json(403, { error: 'forbidden' })).fetch),
    ],
    ['a timeout', 'TimeoutError', () => options(hangs, { timeoutMs: 20 })],
    ['a defect', 'UnexpectedError', throwsAfterTheToken],
  ])('after %s', async (_name, tag, make) => {
    const { failure } = await createManageClient(make()).keysets.list()
    expect(failure?._tag).toBe(tag)
    expect(holds(failure, token.token)).toBe(false)
  })

  it('after a token that is refused for having no host', async () => {
    const manage = createManageClient({
      fetch: fakeFetch().fetch,
      authStrategy: { getToken: async () => ({ ...token, services: {} }) },
    })
    const { failure } = await manage.keysets.list()
    expect(failure?._tag).toBe('AuthenticationError')
    expect(holds(failure, token.token)).toBe(false)
  })
})

describe('second review', () => {
  it('validates query parameters before getting a token', async () => {
    const getToken = vi.fn(async () => ({ data: token }))
    const { fetch, requests } = fakeFetch(json(200, {}))
    const manage = createManageClient({ fetch, authStrategy: { getToken } })
    for (const list of [
      () => manage.actors.list({ limit: -1 }),
      () => manage.devices.list({ limit: 1.5 }),
      () => manage.devices.listMine({ limit: -1 }),
    ]) {
      const { failure } = await list()
      expect(failure?._tag).toBe('ValidationError')
      expect(failure?.message).toContain('limit: Expected')
    }
    expect(getToken).not.toHaveBeenCalled()
    expect(requests).toHaveLength(0)
  })

  it('says what a path parameter may be', async () => {
    const manage = createManageClient(options(fakeFetch().fetch))
    // @ts-expect-error a path parameter is required
    const { failure } = await manage.actors.delete(undefined)
    expect(failure?.message).toBe(
      'actors.delete was not sent: the input is not valid. actor_identifier: Expected a string or a finite number',
    )
  })

  it('sends the payload as it was when the call was made', async () => {
    const { fetch, requests } = fakeFetch(json(200, {}))
    const payload = { name: 'orders', description: 'Order data' }
    const manage = createManageClient({
      fetch,
      retries: 0,
      validate: false,
      authStrategy: {
        getToken: async () => {
          // Changed while the call waits for its token.
          payload.name = 'changed after the call'
          return { data: token }
        },
      },
    })
    await manage.keysets.create(payload)
    expect(requests[0]?.body).toEqual({
      name: 'orders',
      description: 'Order data',
    })
  })

  it.each([
    ['retries', Number.NaN],
    ['retries', Number.POSITIVE_INFINITY],
    ['retries', -1],
    ['retries', 1.5],
    ['timeoutMs', Number.NaN],
    ['timeoutMs', 0],
    ['timeoutMs', Number.POSITIVE_INFINITY],
  ])('refuses %s: %s when the client is created', (name, value) => {
    expect(() => createManageClient({ [name]: value })).toThrow(RangeError)
    expect(() => createManageClient({ [name]: value })).toThrow(name)
  })

  it('waits for the Retry-After of a 503', async () => {
    const { fetch, requests } = fakeFetch(
      text(503, '', { 'retry-after': '1' }),
      json(200, []),
    )
    const started = Date.now()
    const result = await createManageClient(
      options(fetch, { retries: 1 }),
    ).keysets.list()
    expect(result).toEqual({ data: [] })
    expect(requests).toHaveLength(2)
    expect(Date.now() - started).toBeGreaterThanOrEqual(990)
  })

  it('reports the Retry-After of a 503', async () => {
    const { fetch } = fakeFetch(text(503, '', { 'retry-after': '90' }))
    const { failure } = await createManageClient(options(fetch)).keysets.list()
    expect(failure).toMatchObject({
      _tag: 'ServerError',
      retryAfterSeconds: 90,
      retryable: true,
    })
  })
})

describe('third review', () => {
  it('leaves out a query parameter that is undefined', async () => {
    const { fetch, requests } = fakeFetch(
      json(200, { items: [], nextCursor: null }),
    )
    const manage = createManageClient(options(fetch))
    const cursor: string | undefined = undefined
    const result = await manage.actors.list({ limit: 50, cursor })
    expect(result.failure).toBeUndefined()
    expect(requests[0]?.url.search).toBe('?limit=50')
  })

  it.each([300, 304])(
    'reports a %i as a status, not a lost connection',
    async (status) => {
      const { fetch, requests } = fakeFetch(new Response(null, { status }))
      const { failure } = await createManageClient(
        options(fetch, { retries: 2 }),
      ).keysets.list()
      expect(failure).toMatchObject({
        _tag: 'UnexpectedStatusError',
        status,
        retryable: false,
      })
      expect(requests).toHaveLength(1)
    },
  )

  it('keeps a secret the schema rejected, where only body() finds it', async () => {
    // A role this SDK does not know: the key was created, and the response
    // is the only place its secret will ever be.
    const sent = { accessKey: 'CSAK.SECRET', role: 'a-role-added-later' }
    const { fetch } = fakeFetch(json(201, sent))
    const { failure } = await createManageClient(
      options(fetch),
    ).accessKeys.create({ keyName: 'ci' })
    if (failure?._tag !== 'ResponseDecodeError') {
      throw new Error(`expected a ResponseDecodeError, got ${failure?._tag}`)
    }
    expect(failure.status).toBe(201)
    expect(JSON.parse(failure.body() ?? '')).toEqual(sent)
    expect(
      JSON.stringify(failure) +
        failure.message +
        inspect(failure, { depth: 8, showHidden: true }),
    ).not.toContain('CSAK.SECRET')
  })

  it('keeps a body that was not JSON', async () => {
    const { fetch } = fakeFetch(text(200, 'OK but not JSON'))
    const { failure } = await createManageClient(options(fetch)).keysets.list()
    if (failure?._tag !== 'ResponseDecodeError') {
      throw new Error(`expected a ResponseDecodeError, got ${failure?._tag}`)
    }
    expect(failure.status).toBe(200)
    expect(failure.body()).toBe('OK but not JSON')
  })

  it('passes on the code of a strategy of the caller', async () => {
    const manage = createManageClient({
      fetch: fakeFetch().fetch,
      authStrategy: {
        getToken: async () => {
          throw Object.assign(new Error('no such file'), { code: 'ENOENT' })
        },
      },
    })
    const { failure } = await manage.keysets.list()
    if (failure?._tag !== 'AuthenticationError') {
      throw new Error(`expected an AuthenticationError, got ${failure?._tag}`)
    }
    // Typed as any string, so this comparison compiles.
    expect(failure.reason === 'ENOENT').toBe(true)
  })
})

describe('fourth review', () => {
  // A 200 whose body stream breaks after the headers: a reset connection.
  const brokenBody = () =>
    new Response(
      new ReadableStream({
        start(controller) {
          controller.enqueue(new TextEncoder().encode('[{"id":'))
          controller.error(new TypeError('terminated'))
        },
      }),
      { status: 200, headers: { 'content-type': 'application/json' } },
    )

  it('retries a read whose response body was cut off', async () => {
    const { fetch, requests } = fakeFetch(brokenBody, json(200, []))
    const result = await createManageClient(
      options(fetch, { retries: 2 }),
    ).keysets.list()
    expect(result).toEqual({ data: [] })
    expect(requests).toHaveLength(2)
  })

  it('reports a cut-off body on a write as a lost connection, not retried', async () => {
    const { fetch, requests } = fakeFetch(brokenBody)
    const { failure } = await createManageClient(
      options(fetch, { retries: 2 }),
    ).keysets.create(newKeyset)
    expect(failure).toMatchObject({ _tag: 'NetworkError', retryable: false })
    expect(failure?.message).toContain('may have taken effect')
    expect(requests).toHaveLength(1)
  })
})

describe('fifth review', () => {
  /** A `fetch` that never answers until its request is aborted. */
  const hangingFetch = () => {
    let calls = 0
    let aborted = false
    const fetch: typeof globalThis.fetch = (_input, init) => {
      calls++
      return new Promise((_, reject) => {
        init?.signal?.addEventListener('abort', () => {
          aborted = true
          reject(init.signal?.reason)
        })
      })
    }
    return { fetch, calls: () => calls, aborted: () => aborted }
  }

  it('cancels a call in flight, aborting the fetch', async () => {
    const hanging = hangingFetch()
    const controller = new AbortController()
    const pending = createManageClient(options(hanging.fetch)).keysets.list(
      undefined,
      { signal: controller.signal },
    )
    await new Promise((resolve) => setTimeout(resolve, 20))
    controller.abort(new Error('the caller gave up'))
    const { failure } = await pending
    expect(failure).toMatchObject({
      _tag: 'CancelledError',
      sent: true,
      retryable: false,
    })
    expect(hanging.calls()).toBe(1)
    expect(hanging.aborted()).toBe(true)
  })

  it('sends nothing when the signal has already fired', async () => {
    const { fetch, requests } = fakeFetch(json(200, []))
    const { failure } = await createManageClient(options(fetch)).actors.list(
      { limit: 5 },
      { signal: AbortSignal.abort() },
    )
    expect(failure).toMatchObject({ _tag: 'CancelledError', sent: false })
    expect(requests).toHaveLength(0)
  })

  it('stops retrying when cancelled between attempts', async () => {
    const { fetch, requests } = fakeFetch(json(503, {}, { 'retry-after': '1' }))
    const controller = new AbortController()
    const pending = createManageClient(
      options(fetch, { retries: 2 }),
    ).keysets.list(undefined, { signal: controller.signal })
    await new Promise((resolve) => setTimeout(resolve, 50))
    controller.abort()
    expect((await pending).failure?._tag).toBe('CancelledError')
    expect(requests).toHaveLength(1)
  })

  it('reports a timeout spent fetching the token as unsent and retryable', async () => {
    const { fetch, requests } = fakeFetch(json(200, {}))
    const manage = createManageClient({
      fetch,
      timeoutMs: 50,
      retries: 0,
      authStrategy: {
        getToken: () =>
          new Promise((resolve) =>
            setTimeout(() => resolve({ data: token }), 300),
          ),
      },
    })
    const { failure } = await manage.keysets.create(newKeyset)
    expect(failure).toMatchObject({
      _tag: 'TimeoutError',
      sent: false,
      retryable: true,
    })
    expect(requests).toHaveLength(0)
  })

  it.each([Number.NaN, Number.POSITIVE_INFINITY])(
    'refuses %s as a path parameter',
    async (id) => {
      const { fetch, requests } = fakeFetch(json(200, {}))
      const { failure } = await createManageClient(
        options(fetch),
      ).workspaces.update(id as unknown as string, { name: 'x' })
      expect(failure).toMatchObject({ _tag: 'ValidationError' })
      expect(requests).toHaveLength(0)
    },
  )
})

describe('sixth review', () => {
  it('reads the signal when the Effect runs, not when it was made', async () => {
    const { fetch, requests } = fakeFetch(json(200, {}))
    const controller = new AbortController()
    const effect = makeManageClient(options(fetch)).keysets.create(newKeyset, {
      signal: controller.signal,
    })
    controller.abort()
    const result = await Effect.runPromise(Effect.result(effect))
    expect(result).toMatchObject({
      _tag: 'Failure',
      failure: { _tag: 'CancelledError', sent: false },
    })
    expect(requests).toHaveLength(0)
  })

  it('gives each run of an Effect its own record of what it sent', async () => {
    const { fetch, requests } = fakeFetch(json(200, {}))
    const controller = new AbortController()
    let slow = false
    const effect = makeManageClient({
      fetch,
      retries: 0,
      authStrategy: {
        getToken: () =>
          new Promise((resolve) =>
            setTimeout(() => resolve({ data: token }), slow ? 300 : 0),
          ),
      },
    }).keysets.create(newKeyset, { signal: controller.signal })
    // The first run sends its request; how it ends does not matter here.
    await Effect.runPromise(Effect.result(effect))
    expect(requests).toHaveLength(1)

    slow = true
    const second = Effect.runPromise(Effect.result(effect))
    await new Promise((resolve) => setTimeout(resolve, 20))
    controller.abort()
    expect(await second).toMatchObject({
      failure: { _tag: 'CancelledError', sent: false },
    })
    expect(requests).toHaveLength(1)
  })

  it('says a write that timed out after sending may have taken effect', async () => {
    const fetch: typeof globalThis.fetch = (_input, init) =>
      new Promise((_, reject) => {
        init?.signal?.addEventListener('abort', () =>
          reject(init.signal?.reason),
        )
      })
    const { failure } = await createManageClient(
      options(fetch, { timeoutMs: 50 }),
    ).keysets.create(newKeyset)
    expect(failure).toMatchObject({ _tag: 'TimeoutError', sent: true })
    expect(failure?.message).toBe(
      'keysets.create did not finish within 50 ms. The call may have taken effect.',
    )
  })

  it('says a write whose connection failed may have taken effect', async () => {
    const { fetch } = fakeFetch(new TypeError('socket hang up'))
    const write = await createManageClient(options(fetch)).keysets.create(
      newKeyset,
    )
    expect(write.failure?._tag).toBe('NetworkError')
    expect(write.failure?.message).toMatch(/The call may have taken effect\.$/)
    const read = await createManageClient(options(fetch)).keysets.list()
    expect(read.failure?.message).not.toMatch(/may have taken effect/)
  })

  it('asks fetch not to follow redirects', async () => {
    const seen: Array<string> = []
    const fetch: typeof globalThis.fetch = async (input, init) => {
      seen.push(new Request(input, init).redirect)
      return json(200, [])
    }
    await createManageClient(options(fetch)).keysets.list()
    expect(seen).toEqual(['manual'])
  })

  it('does not resend a write to where a 302 points', async () => {
    const hits: Array<string> = []
    const server = createServer((request, response) => {
      hits.push(`${request.method} ${request.url}`)
      if (request.url === '/elsewhere') {
        response.writeHead(200, { 'content-type': 'application/json' })
        response.end('{"id":"k","name":"orders"}')
        return
      }
      response.writeHead(302, { location: '/elsewhere' })
      response.end()
    })
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
    try {
      const { port } = server.address() as AddressInfo
      const result = await createManageClient({
        authStrategy: { getToken: async () => ({ data: token }) },
        zerokmsUrl: `http://127.0.0.1:${port}`,
        retries: 0,
      }).keysets.create(newKeyset)
      expect('data' in result).toBe(false)
      expect(result.failure).toMatchObject({ status: 302, retryable: false })
      expect(hits).toEqual(['POST /create-keyset'])
    } finally {
      server.close()
    }
  })

  it('refuses a field a closed body does not name', async () => {
    const { fetch, requests } = fakeFetch(json(200, {}))
    const { failure } = await createManageClient(
      options(fetch),
    ).accessKeys.update({
      keyName: 'k',
      updates: { tokenExpiri: 60 } as unknown as { tokenExpiry: number },
    })
    expect(failure?._tag).toBe('ValidationError')
    expect(failure?.message).toMatch(/tokenExpiri/)
    expect(requests).toHaveLength(0)
  })

  it('still sends a field an open body does not name', async () => {
    const { fetch, requests } = fakeFetch(json(200, {}))
    await createManageClient(options(fetch)).keysets.create({
      ...newKeyset,
      extra: true,
    } as typeof newKeyset)
    expect(requests).toHaveLength(1)
  })

  it('starts the service text with a capital letter', async () => {
    const { fetch } = fakeFetch(
      text(409, 'a device client already exists for this device'),
    )
    const { failure } = await createManageClient(
      options(fetch),
    ).clients.createDevice({ name: 'laptop', description: 'My laptop' })
    expect(failure?.message).toBe(
      'clients.createDevice failed with 409 Conflict from ZeroKMS. ' +
        'A device client already exists for this device. ' +
        'Conflict - the device already has a client in this workspace.',
    )
    expect(failure).toMatchObject({
      detail: 'a device client already exists for this device',
    })
  })
})
