/**
 * Kinds. A kind names the type that a stored ciphertext decrypts to, as in
 * `Ciphertext.fromBytes(bytes, kinds.string)`. Each kind has the name that
 * the engine uses for the type. The engine is Stack Encrypt, CipherStash's
 * encryption engine.
 *
 * A kind is plain data: `{ name }`. `name` is the engine's name for the
 * type. The kind's TypeScript type records the type of the kind's values. An
 * integer kind's values are a `bigint` at every width.
 */
import type {
  JsonMarker,
  OpenedJson,
  RcDate,
  RcDecimal,
  RcTimestamp,
  RcUuid,
} from './value-types'

/** A kind: the type of a value, by the engine's name for it. */
export interface Kind<Name extends string = string, T = unknown> {
  /** The engine's name for the kind, such as `int32`. */
  readonly name: Name
  /** Stores `T` for the type checker. The property never exists at run time. */
  readonly __value?: T
}

function kind<Name extends string, T>(name: Name): Kind<Name, T> {
  return Object.freeze({ name })
}

/** The TypeScript type of a value of kind `K`. */
export type ValueOf<K> = K extends Kind<string, infer T> ? T : never

/**
 * The names of the fixed-width kinds. A value of a fixed-width kind always
 * takes the same number of bytes, so a ciphertext of a `null` declared as
 * that kind can look like the ciphertext of a value.
 */
export type FixedWidthName =
  | 'bool'
  | 'int8'
  | 'int16'
  | 'int32'
  | 'int64'
  | 'int128'
  | 'uint8'
  | 'uint16'
  | 'uint32'
  | 'uint64'
  | 'uint128'
  | 'float32'
  | 'float64'
  | 'decimal'
  | 'date'
  | 'timestamp'
  | 'uuid'

/**
 * The values that `encrypt` takes with the declared kind `K`. A value of an
 * integer kind is a `bigint`, or a `number` that is a whole number. A
 * `json` value is a `Json` from `json(..)`. A fixed-width kind also takes
 * `null`.
 */
export type Declared<K extends Kind> =
  | (K['name'] extends 'json'
      ? JsonMarker
      : ValueOf<K> extends bigint
        ? number | bigint
        : ValueOf<K>)
  | (K['name'] extends FixedWidthName ? null : never)

/**
 * The type that a value of type `V`, encrypted with the declared kind `K`,
 * decrypts to.
 */
export type OpenedAs<K extends Kind, V> = V extends null ? null : ValueOf<K>

/** The options of `encrypt`: the kind declared for the value. */
export interface EncryptOptions<K extends Kind = Kind> {
  /** The kind of the value, from `kinds`, such as `kinds.uint64`. */
  readonly kind: K
}

/**
 * The kinds, by the engine's names for them. An integer kind's values are a
 * `bigint` at every width. `json` is a JSON document, encrypted as its JSON
 * text.
 */
export const kinds = Object.freeze({
  string: kind<'string', string>('string'),
  boolean: kind<'bool', boolean>('bool'),
  int8: kind<'int8', bigint>('int8'),
  int16: kind<'int16', bigint>('int16'),
  int32: kind<'int32', bigint>('int32'),
  int64: kind<'int64', bigint>('int64'),
  int128: kind<'int128', bigint>('int128'),
  uint8: kind<'uint8', bigint>('uint8'),
  uint16: kind<'uint16', bigint>('uint16'),
  uint32: kind<'uint32', bigint>('uint32'),
  uint64: kind<'uint64', bigint>('uint64'),
  uint128: kind<'uint128', bigint>('uint128'),
  float32: kind<'float32', number>('float32'),
  float64: kind<'float64', number>('float64'),
  decimal: kind<'decimal', RcDecimal>('decimal'),
  date: kind<'date', RcDate>('date'),
  timestamp: kind<'timestamp', Date | RcTimestamp>('timestamp'),
  bytes: kind<'bytes', Uint8Array>('bytes'),
  uuid: kind<'uuid', RcUuid>('uuid'),
  json: kind<'json', OpenedJson>('json'),
})
