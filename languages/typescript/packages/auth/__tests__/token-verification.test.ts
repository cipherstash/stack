import { createSign, generateKeyPairSync } from 'node:crypto'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { MockCtsServer } from './helpers/mock-cts-server'
import { mintJwt, WORKSPACE_ID } from './helpers/test-fixtures'

// Every strategy checks its tokens against the signing keys of the CTS for the
// workspace's region, unless given `skipTokenVerification: true`.

const native = require('../index.js') as typeof import('../index')

const WORKSPACE_CRN = `crn:ap-southeast-2.aws:${WORKSPACE_ID}`
const ACCESS_KEY = 'CSAKtestKeyId.testKeySecret'

type Strategy = {
  getToken(): Promise<{ data?: unknown; failure?: { type: string } }>
}
type Created = { data?: Strategy; failure?: { type: string } }

/** The failure type of building the strategy and asking it for a token. */
async function outcome(created: Created): Promise<string> {
  if (!created.data) {
    return `create failed: ${created.failure?.type}`
  }
  return (await created.data.getToken()).failure?.type ?? 'ok'
}

describe('native strategies given a token the trusted CTS did not issue', () => {
  let server: MockCtsServer
  let profileDir: string

  beforeEach(async () => {
    server = await MockCtsServer.start()
    server.mockAuthorizeEndpoint()
    profileDir = mkdtempSync(join(tmpdir(), 'cs-auth-verify-'))
    const workspaceDir = join(profileDir, 'workspaces', WORKSPACE_ID)
    mkdirSync(workspaceDir, { recursive: true })
    writeFileSync(join(profileDir, 'current_workspace'), WORKSPACE_ID)
    writeFileSync(
      join(workspaceDir, 'auth.json'),
      JSON.stringify({
        access_token: mintJwt(),
        token_type: 'Bearer',
        expires_at: Math.floor(Date.now() / 1000) + 3600,
        region: 'ap-southeast-2.aws',
        client_id: 'cli',
      }),
    )
    vi.stubEnv('CS_CTS_HOST', server.baseUrl)
    vi.stubEnv('CS_CONFIG_PATH', profileDir)
    vi.stubEnv('CS_CLIENT_ACCESS_KEY', undefined)
    vi.stubEnv('CS_WORKSPACE_CRN', undefined)
  })

  afterEach(async () => {
    vi.unstubAllEnvs()
    rmSync(profileDir, { recursive: true, force: true })
    await server.close()
  })

  const getJwt = () => Promise.resolve('header.payload.signature')
  const store = {
    load: () => Promise.resolve(null),
    save: () => Promise.resolve(),
  }
  const strategies: [
    string,
    (options?: { skipTokenVerification?: boolean }) => Created,
  ][] = [
    [
      'AccessKeyStrategy.create',
      (o) => native.AccessKeyStrategy.create(WORKSPACE_CRN, ACCESS_KEY, o),
    ],
    [
      'AutoStrategy.detect with an access key',
      (o) =>
        native.AutoStrategy.detect({
          accessKey: ACCESS_KEY,
          workspaceCrn: WORKSPACE_CRN,
          ...o,
        }),
    ],
    [
      'AutoStrategy.detect with a device session',
      (o) => native.AutoStrategy.detect(o),
    ],
    [
      'DeviceSessionStrategy.fromProfile',
      (o) => native.DeviceSessionStrategy.fromProfile(o),
    ],
    [
      'OidcFederationStrategy.create',
      (o) =>
        native.OidcFederationStrategy.create(
          WORKSPACE_CRN,
          getJwt,
          undefined,
          undefined,
          o,
        ),
    ],
    [
      'OidcFederationStrategy.createWithStore',
      (o) =>
        native.OidcFederationStrategy.createWithStore(
          WORKSPACE_CRN,
          getJwt,
          store.load,
          store.save,
          undefined,
          undefined,
          o,
        ),
    ],
  ]

  it.each(strategies)('%s refuses it by default', async (name, create) => {
    // A saved session names its issuer, so it is refused before any request.
    const refused = /device session|fromProfile/.test(name)
      ? 'create failed: INVALID_TOKEN'
      : 'INVALID_TOKEN'
    expect(await outcome(create())).toBe(refused)
    expect(await outcome(create({}))).toBe(refused)
    expect(await outcome(create({ skipTokenVerification: false }))).toBe(
      refused,
    )
  })

  it.each(strategies)('%s accepts it when told to skip', async (_n, create) => {
    expect(await outcome(create({ skipTokenVerification: true }))).toBe('ok')
  })
})

// The wasm client sends its requests through the global `fetch`, so a stub can
// answer as the trusted CTS. Self-skips without the gitignored wasm build, as
// `wasm-inline-result.test.ts` does.
const WASM_SHIM = join(__dirname, '..', 'wasm', 'stack_auth_wasm_inline.js')

describe.skipIf(!existsSync(WASM_SHIM))('wasm-inline strategies', () => {
  const ISSUER = 'https://ap-southeast-2.aws.cts.cipherstashmanaged.net/'
  const trusted = generateKeyPairSync('rsa', { modulusLength: 2048 })
  const forger = generateKeyPairSync('rsa', { modulusLength: 2048 })
  let keyFetches = 0

  /** A token as the trusted CTS issues it, signed by `signer`. */
  function signedJwt(signer: typeof trusted): string {
    const b64 = (value: unknown) =>
      Buffer.from(JSON.stringify(value)).toString('base64url')
    const payload = mintJwt({ iss: ISSUER, sub: 'CS|CSAKtestKeyId' }).split(
      '.',
    )[1]
    const signed = `${b64({ alg: 'RS256', kid: 'key' })}.${payload}`
    const signature = createSign('RSA-SHA256')
      .update(signed)
      .sign(signer.privateKey, 'base64url')
    return `${signed}.${signature}`
  }

  /** A response with the `url` a real `fetch` sets, which the client parses. */
  function jsonFrom(url: URL, body: unknown): Response {
    return Object.defineProperty(Response.json(body), 'url', {
      value: url.href,
    })
  }

  /** Answer as the trusted CTS, issuing a token signed by `signer`. */
  function stubCts(signer: typeof trusted): void {
    vi.stubGlobal('fetch', async (input: Request | string) => {
      const url = new URL(typeof input === 'string' ? input : input.url)
      if (url.pathname === '/.well-known/jwks.json') {
        expect(`${url.origin}/`).toBe(ISSUER)
        keyFetches += 1
        const jwk = trusted.publicKey.export({ format: 'jwk' })
        return jsonFrom(url, {
          keys: [{ ...jwk, kid: 'key', alg: 'RS256', use: 'sig' }],
        })
      }
      return jsonFrom(url, {
        accessToken: signedJwt(signer),
        expiry: Math.floor(Date.now() / 1000) + 3600,
      })
    })
  }

  afterEach(() => {
    vi.unstubAllGlobals()
  })

  type Options = { skipTokenVerification?: boolean }
  const store = {
    load: () => Promise.resolve(null),
    save: () => Promise.resolve(),
  }
  type Wasm = typeof import('../wasm-inline.mjs')
  const strategies: [string, (wasm: Wasm, options?: Options) => Created][] = [
    [
      'AccessKeyStrategy',
      (w, o) => w.AccessKeyStrategy.create(WORKSPACE_CRN, ACCESS_KEY, o),
    ],
    [
      'AccessKeyStrategy with a store',
      (w, o) =>
        w.AccessKeyStrategy.create(WORKSPACE_CRN, ACCESS_KEY, { store, ...o }),
    ],
    [
      'OidcFederationStrategy',
      (w, o) =>
        w.OidcFederationStrategy.create(WORKSPACE_CRN, async () => 'a.b.c', o),
    ],
    [
      'OidcFederationStrategy with a store',
      (w, o) =>
        w.OidcFederationStrategy.create(WORKSPACE_CRN, async () => 'a.b.c', {
          store,
          ...o,
        }),
    ],
  ]

  it.each(strategies)('%s verifies by default', async (_name, create) => {
    const wasm = await import('../wasm-inline.mjs')
    stubCts(trusted)
    expect(await outcome(create(wasm))).toBe('ok')
    stubCts(forger)
    expect(await outcome(create(wasm))).toBe('INVALID_TOKEN')
    expect(await outcome(create(wasm, { skipTokenVerification: false }))).toBe(
      'INVALID_TOKEN',
    )
  })

  it.each(strategies)('%s can be told not to', async (_name, create) => {
    const wasm = await import('../wasm-inline.mjs')
    stubCts(forger)
    expect(await outcome(create(wasm, { skipTokenVerification: true }))).toBe(
      'ok',
    )
  })

  it('fetches the signing keys once for many strategies', async () => {
    // An adapter builds a strategy per request. Each strategy here trusts the
    // same issuer, so they share one fetch, whether it was made here or by an
    // earlier test in this process.
    const wasm = await import('../wasm-inline.mjs')
    stubCts(trusted)
    expect(await outcome(strategies[0][1](wasm))).toBe('ok')
    const fetchesBefore = keyFetches
    expect(fetchesBefore).toBeGreaterThan(0)

    for (const [name, create] of strategies) {
      expect(await outcome(create(wasm)), name).toBe('ok')
    }

    expect(keyFetches).toBe(fetchesBefore)
  })

  it('replaces a stored token that is refused, in the same call', async () => {
    // csFederate frees its strategy after one call, so a refused cookie would
    // otherwise be loaded and refused again on every request.
    const wasm = await import('../wasm-inline.mjs')
    let saved: string | null = null
    const shared = {
      load: async () => saved,
      save: async (json: string) => {
        saved = json
      },
    }
    const create = (options: Options) =>
      wasm.OidcFederationStrategy.create(WORKSPACE_CRN, async () => 'a.b.c', {
        store: shared,
        ...options,
      })
    stubCts(forger)
    expect(await outcome(create({ skipTokenVerification: true }))).toBe('ok')
    const refused = saved
    expect(refused).not.toBeNull()

    stubCts(trusted)
    expect(await outcome(create({}))).toBe('ok')
    expect(saved).not.toBe(refused)
  })
})
