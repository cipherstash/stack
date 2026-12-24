/**
 * The framework-native shape of the CipherStash SDK that the cipherstash
 * extension wraps.
 *
 * The first-attempt SDK has a large interface, shaped for a Prisma adapter.
 * The framework-native shape is smaller on purpose. The codec runtime, the
 * bulk-encrypt middleware, and `decryptAll` use it. The shape has three
 * async methods. Each maps to one kind of CipherStash call:
 *
 *   - `decrypt`: reads a single cell. `EncryptedString#decrypt()` uses it
 *     when the user opts out of bulk decryption.
 *   - `bulkEncrypt`: encrypts the values of a write in one call. The
 *     bulk-encrypt middleware calls it from `beforeEncode`.
 *   - `bulkDecrypt`: decrypts the values of a read in one call.
 *     `decryptAll` calls it from a recursive walker.
 *
 * Each method accepts an optional `AbortSignal` and passes it directly to
 * the SDK. The signal comes from one of two places:
 *
 *   - the per-execute `MiddlewareContext.signal`, at the point where the
 *     middleware rewrites params
 *   - the signal the caller passes to `decrypt({signal})`
 */

/**
 * Routing-key tuple used by `bulkEncrypt`/`bulkDecrypt` to group requests
 * so each ZeroKMS round-trip handles one homogeneous batch. Routing key
 * is `(table, column)`.
 */
export interface CipherstashRoutingKey {
  readonly table: string
  readonly column: string
}

export interface CipherstashSingleDecryptArgs {
  /**
   * The wire ciphertext to decrypt. Opaque to the framework; the SDK
   * inspects the embedded `i.t` / `i.c` schema markers to pick the
   * right `cast_as` for the round-trip.
   */
  readonly ciphertext: unknown
  readonly table: string
  readonly column: string
  readonly signal?: AbortSignal
}

export interface CipherstashBulkEncryptArgs {
  readonly routingKey: CipherstashRoutingKey
  /**
   * Plaintext values to encrypt. Polymorphic at the SDK boundary: each
   * batch is homogeneously typed by its `(table, column)` routing key,
   * so the SDK derives the EQL `cast_as` from the search-config already
   * registered on the column rather than from a per-batch hint.
   */
  readonly values: ReadonlyArray<unknown>
  readonly signal?: AbortSignal
}

export interface CipherstashBulkDecryptArgs {
  readonly routingKey: CipherstashRoutingKey
  readonly ciphertexts: ReadonlyArray<unknown>
  readonly signal?: AbortSignal
}

/**
 * The framework-native CipherStash SDK contract consumed by the envelope,
 * codec, middleware, and `decryptAll` surfaces. Real implementations wrap
 * a CipherStash `EncryptionClient`; tests construct mock SDKs that
 * implement these three methods directly.
 */
export interface CipherstashSdk {
  decrypt(args: CipherstashSingleDecryptArgs): Promise<string>
  bulkEncrypt(args: CipherstashBulkEncryptArgs): Promise<ReadonlyArray<unknown>>
  bulkDecrypt(args: CipherstashBulkDecryptArgs): Promise<ReadonlyArray<unknown>>
}
