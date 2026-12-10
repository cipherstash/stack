/**
 * `@cipherstash/manage/effect`: the management SDK as Effects.
 *
 * Every method returns an `Effect` that fails with a {@link ManageError} and
 * needs nothing from the environment.
 *
 * ```ts
 * import { Effect } from 'effect'
 * import { makeManageClient } from '@cipherstash/manage/effect'
 *
 * const manage = makeManageClient()
 *
 * const program = manage.keysets.create({ name: 'orders', description: 'Order data' }).pipe(
 *   Effect.catchTag('ConflictError', () => Effect.succeed(undefined)),
 * )
 * ```
 */
import * as Context from 'effect/Context'
import type * as Effect from 'effect/Effect'
import * as Layer from 'effect/Layer'
import { buildApi, type ManageOptions } from './client.js'
import type { ManageError } from './errors.js'
import type { ManageApi } from './generated/api.generated.js'

export type { ManageOptions } from './client.js'
export * from './shared.js'

/** The management API, with methods that return Effects. */
export type ManageClient = ManageApi<'effect'>

/** Creates a management client whose methods return Effects. */
export const makeManageClient = (options: ManageOptions = {}): ManageClient =>
  buildApi<'effect'>(
    options,
    (effect: Effect.Effect<unknown, ManageError>) => effect,
  )

/**
 * The management client as a service, for programs that take it from the
 * environment: `const manage = yield* Manage`.
 */
export class Manage extends Context.Service<Manage, ManageClient>()(
  '@cipherstash/manage/Manage',
) {
  /** A layer that provides {@link Manage}, built from `options`. */
  static layer(options: ManageOptions = {}): Layer.Layer<Manage> {
    return Layer.succeed(Manage, makeManageClient(options))
  }
}
