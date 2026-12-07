/**
 * Records. A record is an object of named fields, such as a user. Its
 * record declaration says how each field is encrypted: encrypted,
 * encrypted with indexes, or passed through unencrypted.
 *
 * ```ts
 * import { ciphertext, kinds, passthrough, record } from '@cipherstash/recipher'
 *
 * export const UserRecord = record('users', {
 *   id: passthrough<bigint>(),
 *   email: ciphertext(kinds.string, { index: ['equality'] }),
 *   name: ciphertext(kinds.string, { index: ['match'] }),
 *   age: ciphertext(kinds.int32, { index: ['equality'], null: 'sealed' }),
 *   notes: ciphertext(kinds.string, { null: 'sql' }),
 * })
 * ```
 *
 * A call takes the record first, and the declaration in its options:
 * `keyset.encrypt(user, { record: UserRecord })` and
 * `cipher.decrypt(encrypted, { record: UserRecord })`. One field of a
 * record adds its name: `{ record: UserRecord, field: 'email' }`.
 *
 * The module's files, from the bottom up: `types`, `errors`, `outputs` and
 * `batch`, then `declaration`, `plan`, and the two calls, `encrypt` and
 * `decrypt`. A file uses only the files before it.
 */

export { ciphertext, passthrough, record } from './declaration'
export {
  decryptRecords,
  decryptValues,
  type RecordOpener,
} from './decrypt'
export { encryptRecords, encryptValues } from './encrypt'
export {
  checkCipherOptions,
  checkDeclarations,
  isFieldCall,
  isRecordCall,
} from './plan'
export type {
  CipherOptions,
  CiphertextDeclaration,
  CiphertextFieldName,
  CiphertextOptions,
  Encrypted,
  EncryptedField,
  EncryptedRecord,
  EncryptedValue,
  FieldCall,
  FieldDeclaration,
  FieldOptions,
  Index,
  NullMode,
  PassthroughDeclaration,
  Plaintext,
  RecordCall,
  RecordDeclaration,
  RecordOptions,
} from './types'
