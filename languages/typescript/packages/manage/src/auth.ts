/**
 * Where the SDK gets its token: `@cipherstash/auth`.
 *
 * The token is a CTS-issued JWT. It names the workspace it is for, the CTS
 * host that issued it and the ZeroKMS host for that workspace's region, so a
 * strategy is the only configuration a client needs. With no strategy given,
 * the client uses `AutoStrategy.detect()`, which finds an access key in the
 * environment or the login `stash auth login` saved.
 *
 * The token and the error codes are `@cipherstash/auth`'s own types.
 */
import type { Result } from '@byteslice/result'
import type { AuthErrorCode, TokenResult } from '@cipherstash/auth'

export type { AuthErrorCode, TokenResult }

/**
 * What a strategy of the `@cipherstash/auth` package root reports in
 * `{ failure }`: that package's `AuthFailure`, which is assignable to this.
 *
 * It is spelled out here because only the Node.js types of `@cipherstash/auth`
 * export that name. A project that resolves the package without the `node`
 * condition (`moduleResolution: "bundler"`) sees its wasm types, and this
 * package's declarations must compile there too.
 */
export interface AuthFailure {
  readonly type: AuthErrorCode
  readonly error: Error
  readonly help?: string | undefined
  readonly url?: string | undefined
}

/**
 * Anything with the `getToken()` of a `@cipherstash/auth` strategy.
 *
 * The strategies of the package root (`AutoStrategy`, `AccessKeyStrategy`,
 * `DeviceSessionStrategy`, `OidcFederationStrategy`) resolve to `{ data }` or
 * `{ failure }`. Those of `@cipherstash/auth/wasm-inline` and `/wasm`, for runtimes without
 * native modules, resolve to the token and throw an `AuthError`. Both fit.
 */
export interface AuthStrategy {
  getToken(): Promise<TokenResult | Result<TokenResult, AuthFailure>>
}

const has = <K extends string>(u: unknown, key: K): u is Record<K, unknown> =>
  (typeof u === 'object' || typeof u === 'function') && u !== null && key in u

/** `AutoStrategy.detect()`, or the failure it reported. */
export const detectStrategy = async (): Promise<
  Result<AuthStrategy, AuthFailure>
> => {
  // Loaded on first use, so a client that is given a strategy never loads the
  // native module of the package root.
  // The package root is CommonJS, so its exports are the default export.
  // Read as `unknown`: which build this is depends on the runtime, and its
  // types differ between the two.
  const loaded: unknown = await import('@cipherstash/auth')
  const root = has(loaded, 'default') ? loaded.default : undefined
  // Outside Node.js the package root resolves to its wasm build, which has no
  // `AutoStrategy`: there is no environment or saved login to look in.
  const auto = has(root, 'AutoStrategy') ? root.AutoStrategy : undefined
  if (!has(auto, 'detect') || typeof auto.detect !== 'function') {
    throw new Error(
      'this runtime loads the wasm build of @cipherstash/auth, which cannot find credentials by itself. Pass an `authStrategy` from `@cipherstash/auth/wasm-inline`',
    )
  }
  return auto.detect()
}
