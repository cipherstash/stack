/**
 * Records. A record is an object of named fields, such as a user. Its
 * record declaration says how each field is encrypted: encrypted,
 * encrypted with indexes, or passed through unencrypted.
 *
 * ```ts
 * import { encrypt, kinds, passthrough, record } from '@cipherstash/recipher'
 *
 * export const UserRecord = record('users', {
 *   id: passthrough<bigint>(),
 *   email: encrypt(kinds.string, { index: ['equality'] }),
 *   name: encrypt(kinds.string, { index: ['match'] }),
 *   age: encrypt(kinds.int32, { index: ['equality'], null: 'sealed' }),
 *   notes: encrypt(kinds.string, { null: 'sql' }),
 * })
 * ```
 *
 * A call takes the record first, and the declaration in its options:
 * `keyset.encrypt(user, { record: UserRecord })` and
 * `cipher.decrypt(encrypted, { record: UserRecord })`. One field of a
 * record adds its name: `{ record: UserRecord, field: 'email' }`.
 *
 * The module's files, from the bottom up: `types` and `errors`, then
 * `declaration`, `plan`, and the two calls, `encrypt` and `decrypt`. A file
 * uses only the files before it.
 */

export { encrypt, passthrough, record } from './declaration'
export { decryptRecord, type RecordOpener } from './decrypt'
export { encryptRecord } from './encrypt'
export {
  checkCipherOptions,
  checkDeclarations,
  isRecordCall,
} from './plan'
export type {
  CipherOptions,
  Encrypted,
  EncryptedField,
  Field,
  FieldOptions,
  Index,
  NullMode,
  PassthroughField,
  Plaintext,
  RecordDeclaration,
  RecordOptions,
  SealedField,
  SealedFieldName,
  SealedOptions,
} from './types'
