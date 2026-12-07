/**
 * The outcome every call of the native build returns, and the `Result` the
 * package makes from it.
 *
 * The native build returns a plain object: `{ ok: true, value }` for a
 * success, or `{ ok: false, error }` for a failure, where `error` holds the
 * fields of a `RecipherError`. The native build makes none of the package's
 * classes, so the package's `Result` and `RecipherError` classes are made
 * here, in TypeScript.
 */
import type { RecipherErrorFields } from '../native'
import { RecipherError } from './error'
import { err, ok, type Result } from './result'

/** What a call of the native build returns: a value, or an error's fields. */
export type Outcome<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly error: RecipherErrorFields }

/** The `Result` for an outcome of the native build. */
export function settled<T>(outcome: Outcome<T>): Result<T, RecipherError> {
  return outcome.ok ? ok(outcome.value) : err(new RecipherError(outcome.error))
}
