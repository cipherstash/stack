/**
 * `@cipherstash/recipher` encrypts values through the Stack Encrypt engine,
 * CipherStash's encryption engine. Each value gets a data key of its own
 * from ZeroKMS, CipherStash's key service.
 *
 * ```ts
 * import { Cipher } from '@cipherstash/recipher'
 *
 * const cipher = (await Cipher.create()).unwrap()
 * const keyset = cipher.defaultKeyset()
 *
 * const sealed = await keyset.encrypt('a secret message')
 * if (sealed.isErr()) {
 *   return sealed
 * }
 * const opened = await cipher.decrypt(sealed.value)
 * ```
 *
 * Every call returns, or resolves to, a `Result`. No promise rejects. A call
 * with an argument of the wrong type is an `Err`, not an exception.
 *
 * One exception is a method called without its object, as in
 * `stored.map(cipher.decrypt)`. The JavaScript engine throws a `TypeError`
 * for it, before any of the package's code runs. Call each method on its
 * object: `stored.map((ciphertext) => cipher.decrypt(ciphertext))`.
 *
 * A wrapper class represents a type that JavaScript does not have, such as
 * `RcDate` for a calendar date. A wrapper class's constructor, such as
 * `new RcDate(..)`, also throws a `TypeError` when its argument is not a
 * string.
 */
export {
  Cipher,
  type CipherClass,
  type CipherOptions,
  Ciphertext,
  type CiphertextClass,
  Keyset,
  type KeysetClass,
} from './cipher'
export {
  type ErrorCause,
  RecipherError,
  type RecipherErrorFields,
  type Severity,
} from './error'
export {
  type Declared,
  type EncryptOptions,
  type FixedWidthName,
  type Kind,
  kinds,
  type OpenedAs,
  type ReadAs,
  type ValueOf,
} from './kinds'
export {
  checkDeclarations,
  encrypt,
  type Field,
  type Index,
  type NullMode,
  type PassthroughField,
  type Plaintext,
  passthrough,
  type RecordDeclaration,
  record,
  type SealedField,
  type SealedFieldName,
  type SealedOptions,
  type Stored,
  type StoredField,
} from './record'
export { Err, err, Ok, ok, type Result } from './result'
export {
  type Json,
  type JsonFunction,
  type JsonValue,
  json,
  type Opened,
  type OpenedJson,
  type OpenedScalar,
  RcDate,
  RcDecimal,
  RcTimestamp,
  RcUuid,
  type Scalar,
  type Value,
  type WrapperConstructor,
} from './values'
