/**
 * Turns the signature of a generated operation into the signature of the SDK
 * method for it.
 *
 * A generated operation takes its path parameters positionally and then one
 * options object: `(id, { payload, params, config })`. The SDK method keeps the
 * path parameters and replaces the options object with the one thing in it:
 * `keysets.create(payload)`, `actors.list(params)`, `actors.delete(id)`. An
 * operation with both a payload and parameters keeps `{ payload, params }`.
 * A payload that may be null, or that has no required field, may be left out:
 * `keysets.list()`.
 *
 * `scripts/lib/prepare-spec.mjs` records the same shape in the operation
 * manifest for the runtime, and `__tests__/operations.test.ts` calls every
 * operation to check the two agree.
 */
import type { Result } from '@byteslice/result'
import type * as Effect from 'effect/Effect'
import type { HttpClientResponse } from 'effect/http/HttpClientResponse'
import type { ManageError } from './errors.js'

/** Options for one call, given after the method's input. */
export interface CallOptions {
  /**
   * Cancels the call when it fires. The call then fails with a
   * `CancelledError` and stops retrying; a request in flight is aborted.
   */
  readonly signal?: AbortSignal | undefined
}

/** What SDK methods return. */
export type Kind = 'effect' | 'promise'

// biome-ignore lint/suspicious/noExplicitAny: matches any generated operation
type AnyOperation = (...args: any) => Effect.Effect<any, any, any>

type Leading<P extends ReadonlyArray<unknown>> = P extends [...infer I, unknown]
  ? I
  : []

type Trailing<P extends ReadonlyArray<unknown>> = P extends [
  ...Array<unknown>,
  infer L,
]
  ? L
  : never

type Options<F extends AnyOperation> = Omit<
  NonNullable<Trailing<Parameters<F>>>,
  'config'
>

type Input<O> = [keyof O] extends [never]
  ? []
  : [keyof O] extends ['payload']
    ? null extends O[keyof O & 'payload']
      ? [payload?: O[keyof O & 'payload']]
      : // biome-ignore lint/complexity/noBannedTypes: `{}` is the empty-object test
        {} extends O[keyof O & 'payload']
        ? [payload?: O[keyof O & 'payload']]
        : [payload: O[keyof O & 'payload']]
    : [keyof O] extends ['params']
      ? // biome-ignore lint/complexity/noBannedTypes: `{}` is the empty-object test
        {} extends O
        ? [params?: NonNullable<O[keyof O & 'params']>]
        : [params: O[keyof O & 'params']]
      : [input: O]

/**
 * The value an operation succeeds with. The generated signature also allows
 * `[value, response]`, which the SDK never asks for.
 */
type Success<F extends AnyOperation> = Exclude<
  Effect.Success<ReturnType<F>>,
  readonly [unknown, HttpClientResponse]
>

/** The SDK method for the generated operation `F`. */
export type Method<F extends AnyOperation, K extends Kind> = (
  ...args: [
    ...Leading<Parameters<F>>,
    ...Input<Options<F>>,
    options?: CallOptions,
  ]
) => K extends 'effect'
  ? Effect.Effect<Success<F>, ManageError>
  : Promise<Result<Success<F>, ManageError>>
