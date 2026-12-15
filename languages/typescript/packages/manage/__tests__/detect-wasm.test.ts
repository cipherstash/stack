import { describe, expect, it, vi } from 'vitest'
import { createManageClient } from '../src/index.js'
import { fakeFetch, json } from './helpers.js'

// Outside Node.js, `@cipherstash/auth` resolves to its wasm build: named
// exports only, and no `AutoStrategy`.
vi.mock('@cipherstash/auth', () => ({
  default: undefined,
  AccessKeyStrategy: class {},
}))

describe('with no strategy given, where @cipherstash/auth is the wasm build', () => {
  it('says to pass a strategy', async () => {
    const { fetch, requests } = fakeFetch(json(200, []))
    const { failure } = await createManageClient({ fetch }).keysets.list()
    expect(failure?._tag).toBe('AuthenticationError')
    expect(failure?.message).toBe(
      'keysets.list was not sent: no credentials could be looked for: this runtime loads the wasm build of @cipherstash/auth, which cannot find credentials by itself. Pass an `authStrategy` from `@cipherstash/auth/wasm-inline`',
    )
    expect(requests).toHaveLength(0)
  })
})
