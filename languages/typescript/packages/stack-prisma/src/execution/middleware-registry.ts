/**
 * Per-process registry of `CipherstashSdk` instances that have been
 * wired up via `bulkEncryptMiddlewareV3(sdk)`. The codec's `toWire`
 * consults it when an envelope arrives with no ciphertext, to say which
 * mistake that is: no middleware was ever built for this SDK, or one was
 * built and did not run for the statement. Either way the codec throws,
 * since the failure is otherwise an opaque Postgres domain error.
 *
 * Keyed on `CipherstashSdk` reference identity via a `WeakSet`, so
 * multi-tenant deployments that construct one SDK per tenant
 * correctly distinguish each tenant's middleware lifecycle, and no
 * strong references leak.
 */

import type { CipherstashSdk } from './sdk'

const REGISTERED: WeakSet<CipherstashSdk> = new WeakSet()

export function markBulkEncryptMiddlewareRegistered(sdk: CipherstashSdk): void {
  REGISTERED.add(sdk)
}

export function isBulkEncryptMiddlewareRegistered(
  sdk: CipherstashSdk,
): boolean {
  return REGISTERED.has(sdk)
}
