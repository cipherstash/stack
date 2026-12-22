/**
 * A registry, one for each process, of the `CipherstashSdk` instances that
 * `bulkEncryptMiddlewareV3(sdk)` was called with. The codec's `toWire`
 * reads the registry when an envelope arrives with no ciphertext. The
 * registry shows which mistake that is:
 *
 *   - no middleware was ever built for this SDK
 *   - a middleware was built that did not run for the statement
 *
 * The codec throws in both cases. Without the throw, the failure would be a
 * Postgres domain error that does not explain the cause.
 *
 * The registry is a `WeakSet` keyed on the identity of the `CipherstashSdk`
 * object. So a multi-tenant deployment that builds one SDK for each tenant
 * tracks each tenant's middleware separately. The registry also keeps no
 * SDK in memory, because a `WeakSet` references its members weakly.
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
