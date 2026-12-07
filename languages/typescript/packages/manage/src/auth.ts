/**
 * Where the SDK gets its token: `@cipherstash/auth`.
 *
 * The token is a CTS-issued JWT. It names the workspace it is for, the CTS
 * host that issued it and the ZeroKMS host for that workspace's region, so a
 * strategy is the only configuration a client needs. With no strategy given,
 * the client uses `AutoStrategy.detect()`, which finds an access key in the
 * environment or the login `stash auth login` saved.
 *
 * The types are `@cipherstash/auth`'s own. Nothing about tokens or auth
 * failures is defined here.
 */
import type { Result } from '@byteslice/result'
import type { AuthErrorCode, AuthFailure, TokenResult } from '@cipherstash/auth'

export type { AuthErrorCode, AuthFailure, TokenResult }

/**
 * Anything with the `getToken()` of a `@cipherstash/auth` strategy.
 *
 * The strategies of the package root (`AutoStrategy`, `AccessKeyStrategy`,
 * `DeviceSessionStrategy`, `OidcFederationStrategy`) resolve to `{ data }` or
 * `{ failure }`. Those of `@cipherstash/auth/wasm`, for runtimes without
 * native modules, resolve to the token and throw an `AuthError`. Both fit.
 */
export interface AuthStrategy {
  getToken(): Promise<TokenResult | Result<TokenResult, AuthFailure>>
}

/** `AutoStrategy.detect()`, or the failure it reported. */
export const detectStrategy = async (): Promise<
  Result<AuthStrategy, AuthFailure>
> => {
  // Loaded on first use, so a client that is given a strategy never loads the
  // native module of the package root.
  // The package root is CommonJS, so its exports are the default export.
  const loaded: { default?: { AutoStrategy?: unknown } } = await import(
    '@cipherstash/auth'
  )
  // Outside Node.js the package root resolves to its wasm build, which has no
  // `AutoStrategy`: there is no environment or saved login to look in.
  const auto = loaded.default?.AutoStrategy
  if (
    (typeof auto !== 'object' && typeof auto !== 'function') ||
    auto === null ||
    !('detect' in auto) ||
    typeof auto.detect !== 'function'
  ) {
    throw new Error(
      'this runtime loads the wasm build of @cipherstash/auth, which cannot find credentials by itself. Pass an `authStrategy` from `@cipherstash/auth/wasm`',
    )
  }
  return auto.detect()
}
