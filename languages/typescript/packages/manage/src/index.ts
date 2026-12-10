/**
 * `@cipherstash/manage`: manage a CipherStash account from TypeScript.
 *
 * Every method returns a `Promise` of `{ data }` or `{ failure }` and never
 * rejects for a failed call.
 *
 * ```ts
 * import { createManageClient } from '@cipherstash/manage'
 *
 * const manage = createManageClient()
 *
 * const result = await manage.keysets.create({ name: 'orders', description: 'Order data' })
 * if (result.failure) {
 *   if (result.failure.type === 'CONFLICT') console.log('already there')
 *   else throw result.failure
 * }
 * ```
 *
 * The same API as Effects is at `@cipherstash/manage/effect`.
 */
import * as Effect from 'effect/Effect'
import * as Result from 'effect/Result'
import { buildApi, type ManageOptions } from './client.js'
import type { ManageError } from './errors.js'
import type { ManageApi } from './generated/api.generated.js'

export type { ManageOptions } from './client.js'
export * from './shared.js'

/** The management API, with methods that return Promises. */
export type ManageClient = ManageApi<'promise'>

/** Creates a management client whose methods return Promises. */
export const createManageClient = (options: ManageOptions = {}): ManageClient =>
  buildApi<'promise'>(options, (effect: Effect.Effect<unknown, ManageError>) =>
    Effect.runPromise(Effect.result(effect)).then((result) =>
      Result.isSuccess(result)
        ? { data: result.success }
        : { failure: result.failure },
    ),
  )
