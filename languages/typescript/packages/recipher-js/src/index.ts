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
 * `stored.map(cipher.decrypt)`. The method throws a `TypeError` when it reads
 * its object's private native handle, before it calls the language adapter.
 * Call each method on its object: `stored.map((ciphertext) =>
 * cipher.decrypt(ciphertext))`.
 *
 * A class whose type has no constructor throws when `new` is called on it
 * anyway, from JavaScript or past a cast. Those classes are `Cipher`,
 * `Keyset`, `Ciphertext`, and the wrapper classes, such as `RcDate`.
 * TypeScript refuses the call before it runs. A wrapper class throws a
 * `TypeError` that names `from`. Make a wrapper with its static `from`,
 * which returns a `Result`: `RcDate.from('2026-11-23')`.
 */
export {
  Cipher,
  type CipherClass,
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
  type Nullable,
  type NullableKind,
  nullable,
  type OpenedAs,
  type ReadAs,
  type ValueOf,
} from './kinds'
export {
  type CipherOptions,
  type CiphertextDeclaration,
  type CiphertextFieldName,
  type CiphertextOptions,
  checkDeclarations,
  ciphertext,
  type Encrypted,
  type EncryptedField,
  type FieldDeclaration,
  type FieldOptions,
  type Index,
  type NullMode,
  type PassthroughDeclaration,
  type Plaintext,
  passthrough,
  type RecordDeclaration,
  type RecordOptions,
  record,
} from './record'
export { Err, err, Ok, ok, type Result } from './result'
export {
  type CipherTextNode,
  DefaultVisitor,
  decodeCipherText,
  encodeCipherText,
  MAX_DEPTH,
  type MapReader,
  type SequenceReader,
  type Visitor,
} from './tree'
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
  type WrapperClass,
} from './values'
