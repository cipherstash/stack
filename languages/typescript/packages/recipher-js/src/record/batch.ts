/**
 * Small functions that the record calls are made from. Each one is pure,
 * and none knows what a record is.
 */
import type { RecipherError } from '../error'
import { err, ok, type Result } from '../result'
import { unsupportedShape } from '../tree'

/** True when a call was given a batch, and not one item. */
function isBatch<T>(items: T | readonly T[]): items is readonly T[] {
  return Array.isArray(items)
}

/** The one result of a batch of one. */
function only<U>(results: readonly U[]): Result<U, RecipherError> {
  for (const result of results) {
    return ok(result)
  }
  return err(unsupportedShape())
}

/**
 * Runs `run` on a batch. One item is a batch of one, and the call then
 * resolves to its one result. So every call has one path: the batch's. An
 * empty batch is an empty result. `run` is not called for it.
 */
export async function oneOrMany<T, U>(
  items: T | readonly T[],
  run: (batch: readonly T[]) => Promise<Result<U[], RecipherError>>,
): Promise<Result<U | U[], RecipherError>> {
  if (!isBatch(items)) {
    return (await run([items])).andThen(only)
  }
  return items.length === 0 ? ok([]) : run(items)
}

/** Returns a function that passes on a list of exactly `count` items. */
export function exactly<T>(
  count: number,
): (items: T[]) => Result<T[], RecipherError> {
  return (items) =>
    items.length === count ? ok(items) : err(unsupportedShape())
}

/** Every value of `results`, in order, or the first error. */
export function collect<T>(
  results: readonly Result<T, RecipherError>[],
): Result<T[], RecipherError> {
  const values: T[] = []
  for (const result of results) {
    if (result.isErr()) {
      return err(result.error)
    }
    values.push(result.value)
  }
  return ok(values)
}

/** `andThen` for a step that returns a promise. An error skips the step. */
export function andThenAsync<T, U>(
  result: Result<T, RecipherError>,
  step: (value: T) => Promise<Result<U, RecipherError>>,
): Promise<Result<U, RecipherError>> {
  return result.isErr()
    ? Promise.resolve(err(result.error))
    : step(result.value)
}
