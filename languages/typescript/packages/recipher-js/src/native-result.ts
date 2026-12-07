/**
 * Turns what the language adapter returns into the package's `Result`.
 *
 * A call of the language adapter that can fail returns a `Native.Result`: a
 * plain object, `{ ok: true, value }` for a success, or `{ ok: false, error }`
 * for a failure. `error` has the fields of a `RecipherError`. The language
 * adapter makes none of the package's classes, so the package's `Result` and
 * `RecipherError` classes are made here, in TypeScript.
 */
import type * as Native from '../native'
import { RecipherError } from './error'
import { err, ok, type Result } from './result'

/** The package's `Result` for a `Native.Result` of the language adapter. */
export function settled<T>(result: Native.Result<T>): Result<T, RecipherError> {
  return result.ok ? ok(result.value) : err(new RecipherError(result.error))
}
