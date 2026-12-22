import type { ManageOptions, TokenResult } from '../src/index.js'

export const token: TokenResult = {
  token: 'test-token',
  subject: 'CS|test',
  workspaceId: 'JBSWY3DPEHPK3PXP',
  issuer: 'https://cts.test/',
  services: { zerokms: 'https://zerokms.test/' },
}

export interface Recorded {
  readonly method: string
  readonly url: URL
  readonly headers: Headers
  readonly body: unknown
}

type Reply = Response | Error | ((request: Recorded) => Response | Error)

/**
 * A `fetch` that records each request and answers from `replies` in order,
 * repeating the last one.
 */
export const fakeFetch = (...replies: ReadonlyArray<Reply>) => {
  const requests: Array<Recorded> = []
  const fetch: typeof globalThis.fetch = async (input, init) => {
    const request = new Request(input, init)
    const raw = await request.text()
    const recorded: Recorded = {
      method: request.method,
      url: new URL(request.url),
      headers: request.headers,
      body: raw === '' ? undefined : JSON.parse(raw),
    }
    requests.push(recorded)
    const reply = replies[Math.min(requests.length - 1, replies.length - 1)]
    const outcome = typeof reply === 'function' ? reply(recorded) : reply
    if (outcome === undefined) throw new Error('fakeFetch: no reply configured')
    if (outcome instanceof Error) throw outcome
    return outcome.clone()
  }
  return { fetch, requests }
}

export const json = (status: number, body: unknown, headers = {}) =>
  new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  })

export const text = (status: number, body: string, headers = {}) =>
  new Response(body, {
    status,
    headers: { 'content-type': 'text/plain; charset=utf-8', ...headers },
  })

export const options = (
  fetch: typeof globalThis.fetch,
  extra: Partial<ManageOptions> = {},
): ManageOptions => ({
  authStrategy: { getToken: async () => ({ data: token }) },
  fetch,
  retries: 0,
  ...extra,
})
