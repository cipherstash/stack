/**
 * `RUNTIME.ABORTED` errors tagged with cipherstash's own phases.
 *
 * The framework's `runtimeAborted(phase)`
 * (`@prisma/orm-framework/components/runtime`) builds the canonical
 * `RUNTIME.ABORTED` envelope: `code === 'RUNTIME.ABORTED'`,
 * `category === 'RUNTIME'`, `details.phase`, and `cause`. The `phase`
 * parameter is typed as the framework's `RuntimeAbortedPhase` union. In
 * Prisma 8 that union is `encode`, `decode`, `stream`, `beforeEncode`, and
 * `onRow`.
 *
 * Those tags name phases of `runtime.execute()` itself. See the table
 * "Where the runtime observes abort" in architecture decision record (ADR)
 * 207. Cipherstash observes an abort at three points of its own
 * asynchronous work. None is a phase of the framework runtime:
 *
 *   - `bulk-encrypt`: the bulk-encrypt middleware's SDK call inside
 *     `beforeEncode`. The call is part of the framework's `beforeEncode`
 *     phase. A separate tag lets a caller attribute the abort to the
 *     cipherstash SDK call, not to a generic middleware step.
 *   - `decrypt`: the single-cell `EncryptedString#decrypt()` SDK call. The
 *     application makes this call after the framework returns the row, so
 *     the call is not inside any framework phase.
 *   - `decrypt-all`: the `bulkDecrypt` calls of the `decryptAll` walker.
 *     The application makes them after the framework returns the row set,
 *     so they are not inside any framework phase.
 *
 * This module does not widen the framework union. Widening would mix
 * extension-specific tags with the tags for the framework's own phases.
 * Instead the module calls the framework's `runtimeError(...)` envelope
 * builder directly.
 *
 * The envelope shape is unchanged: the `RuntimeErrorEnvelope` interface,
 * and the `code`, `category`, `details.phase`, and `cause` fields. Only the
 * set of legal `phase` strings grows. So the envelope contract of ADR 027
 * is kept exactly.
 *
 * `raceCipherstashAbort` copies the framework's `raceAgainstAbort`. So a
 * cipherstash SDK call site also returns promptly when the SDK ignores the
 * signal. That is the cooperative-cancellation model from ADR 207. The
 * helper rejects with a sentinel object and checks for it by identity, as
 * the framework does. That check separates an abort from an envelope that
 * a codec threw.
 *
 * The logic is duplicated here. The alternative was to pass a cast tag to
 * the framework helper. Duplicating keeps the cipherstash `phase` strings
 * inside cipherstash, and the framework union is not widened.
 */

import type { RuntimeErrorEnvelope } from '@prisma/orm-framework/components/runtime'
import { runtimeError } from '@prisma/orm-framework/components/runtime'

/**
 * The framework's code for a cancelled operation. Prisma publishes the
 * code as a string and not as a constant.
 */
export const RUNTIME_ABORTED = 'RUNTIME.ABORTED'

/** Discriminator placed in `details.phase` of cipherstash-issued aborts. */
export type CipherstashAbortPhase = 'bulk-encrypt' | 'decrypt' | 'decrypt-all'

/**
 * Construct a `RUNTIME.ABORTED` envelope tagged with a cipherstash
 * phase. Reuses the framework`s `runtimeError(RUNTIME_ABORTED, ...)`
 * envelope builder so the structural shape (`code`, `category`,
 * `severity`, `message`, `details.phase`, `cause`) matches everything
 * else the framework emits. Only the `phase` string set is
 * cipherstash-specific.
 */
export function cipherstashAborted(
  phase: CipherstashAbortPhase,
  cause?: unknown,
): RuntimeErrorEnvelope {
  const envelope = runtimeError(
    RUNTIME_ABORTED,
    `Operation aborted during ${phase}`,
    { phase },
  )
  return Object.assign(envelope, { cause })
}

/**
 * Pre-check helper: throw a cipherstash-tagged `RUNTIME.ABORTED`
 * envelope if the supplied signal is already aborted at the call
 * site. Mirrors framework `checkAborted` (which is typed against the
 * framework`s phase union) — used to short-circuit the bulk-encrypt
 * middleware`s pre-flight, the single-cell `decrypt()` pre-flight,
 * and the `decryptAll` walker`s pre-flight before any SDK round-trip
 * is scheduled.
 */
export function checkCipherstashAborted(
  signal: AbortSignal | undefined,
  phase: CipherstashAbortPhase,
): void {
  if (signal?.aborted) {
    throw cipherstashAborted(phase, signal.reason)
  }
}

/**
 * Race a cipherstash SDK promise against the supplied `AbortSignal`
 * so the awaiting caller is rejected promptly with a
 * `RUNTIME.ABORTED` envelope as soon as the signal aborts — even
 * when the SDK body itself ignores the signal. Cooperative
 * cancellation: in-flight SDK calls that ignore the signal continue
 * running in the background and complete; the abort-attributed
 * rejection is what the cipherstash caller sees (the SDK`s eventual
 * resolution is silently abandoned per ADR 207`s "cooperative
 * cancellation, not termination" contract).
 *
 * Mirrors framework `raceAgainstAbort` line-for-line aside from the
 * cipherstash-typed phase parameter and the cipherstash-tagged
 * envelope construction. The sentinel-identity attribution is
 * load-bearing for the same reason ADR 207 spells out: a codec /
 * SDK that itself throws a `RUNTIME.ENCODE_FAILED` /
 * `RUNTIME.DECODE_FAILED` (or any other named envelope) must pass
 * through unchanged — only the cipherstash-installed listener ever
 * rejects with the local sentinel reference, so an `error ===
 * sentinel` identity check after the race is unambiguous.
 */
export async function raceCipherstashAbort<T>(
  work: Promise<T>,
  signal: AbortSignal | undefined,
  phase: CipherstashAbortPhase,
): Promise<T> {
  if (signal === undefined) {
    return await work
  }
  const sentinel: { reason: unknown } = { reason: undefined }
  let onAbort: (() => void) | undefined

  const abortPromise = new Promise<never>((_, reject) => {
    if (signal.aborted) {
      sentinel.reason = signal.reason
      reject(sentinel)
      return
    }
    onAbort = () => {
      sentinel.reason = signal.reason
      reject(sentinel)
    }
    signal.addEventListener('abort', onAbort, { once: true })
  })

  try {
    return await Promise.race([work, abortPromise])
  } catch (error) {
    if (error === sentinel) {
      throw cipherstashAborted(phase, sentinel.reason)
    }
    throw error
  } finally {
    if (onAbort) {
      signal.removeEventListener('abort', onAbort)
    }
  }
}
