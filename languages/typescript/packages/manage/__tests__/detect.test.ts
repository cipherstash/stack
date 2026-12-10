import { beforeEach, describe, expect, it, vi } from 'vitest'
import { createManageClient } from '../src/index.js'
import { fakeFetch, json, token } from './helpers.js'

// `@cipherstash/auth` is mocked: the real `AutoStrategy.detect()` reads this
// machine's environment and saved login.
const detect = vi.hoisted(() => vi.fn())
vi.mock('@cipherstash/auth', () => ({
  default: { AutoStrategy: { detect } },
}))

describe('with no strategy given', () => {
  beforeEach(() => detect.mockReset())

  it('uses AutoStrategy.detect(), once', async () => {
    const getToken = vi.fn(async () => ({ data: token }))
    detect.mockReturnValue({ data: { getToken } })
    const { fetch, requests } = fakeFetch(json(200, []))
    const manage = createManageClient({ fetch })

    expect(await manage.keysets.list()).toEqual({ data: [] })
    expect(await manage.keysets.list()).toEqual({ data: [] })

    expect(detect).toHaveBeenCalledTimes(1)
    // A token is asked for on every call; the strategy does the caching.
    expect(getToken).toHaveBeenCalledTimes(2)
    expect(requests[0]?.headers.get('authorization')).toBe(
      `Bearer ${token.token}`,
    )
  })

  it('does not detect before the first call', () => {
    createManageClient()
    expect(detect).not.toHaveBeenCalled()
  })

  it('reports that no credentials were found, and looks again next time', async () => {
    detect.mockReturnValueOnce({
      failure: {
        type: 'NOT_AUTHENTICATED',
        error: new Error('no access key and no saved login'),
        help: 'Run `stash auth login`.',
      },
    })
    const { fetch, requests } = fakeFetch(json(200, []))
    const manage = createManageClient({ fetch })

    const { failure } = await manage.keysets.list()
    expect(failure).toMatchObject({
      _tag: 'AuthenticationError',
      reason: 'NOT_AUTHENTICATED',
      help: 'Run `stash auth login`.',
    })
    expect(failure?.message).toBe(
      'keysets.list was not sent: no credentials were found (NOT_AUTHENTICATED): no access key and no saved login. Run `stash auth login`.',
    )
    expect(requests).toHaveLength(0)

    detect.mockReturnValue({
      data: { getToken: async () => ({ data: token }) },
    })
    expect(await manage.keysets.list()).toEqual({ data: [] })
    expect(detect).toHaveBeenCalledTimes(2)
  })

  it('detects once for calls made together', async () => {
    detect.mockImplementation(async () => {
      await new Promise((resolve) => setTimeout(resolve, 10))
      return { data: { getToken: async () => ({ data: token }) } }
    })
    const { fetch } = fakeFetch(json(200, []))
    const manage = createManageClient({ fetch })

    const results = await Promise.all([
      manage.keysets.list(),
      manage.keysets.list(),
      manage.clients.list(),
    ])
    expect(results).toEqual([{ data: [] }, { data: [] }, { data: [] }])
    expect(detect).toHaveBeenCalledTimes(1)
  })

  it('does not detect when a strategy is given', async () => {
    const { fetch } = fakeFetch(json(200, []))
    const manage = createManageClient({
      fetch,
      authStrategy: { getToken: async () => ({ data: token }) },
    })
    await manage.keysets.list()
    expect(detect).not.toHaveBeenCalled()
  })
})
