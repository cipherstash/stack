/**
 * Kinds. A kind names the type that a stored ciphertext decrypts to, as in
 * `Ciphertext.fromBytes(bytes, kinds.string)`. Each kind has the name that
 * the engine uses for the type. The engine is Stack Encrypt, CipherStash's
 * encryption engine.
 *
 * A kind is plain data: `{ name }`. `name` is the engine's name for the
 * type. The kind's TypeScript type records the type of the kind's values. An
 * integer kind's values are a `bigint` at every width.
 *
 * A kind from `kinds` does not take `null`, as a Rust type that is not an
 * `Option` does not. `nullable(kind)` is the kind that also takes `null`,
 * as Rust's `Option<T>` is: `{ name, nullable: true }`.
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

/**
 * A kind that also takes `null`, from `nullable(kind)`. It is the kind's
 * `Option`: a stored null decrypts as `null`.
 */
export interface NullableKind<Name extends string = string, T = unknown>
  extends Kind<Name, T> {
  /** Marks the kind as one that takes `null`. */
  readonly nullable: true
}

/** The kind `K` that also takes `null`: the type of `nullable(kind)`. */
export type Nullable<K extends Kind> =
  K extends Kind<infer Name, infer T> ? NullableKind<Name, T> : never

/**
 * The kind `kind` that also takes `null`, as Rust's `Option<T>` is the type
 * `T` that also takes `None`. The result is frozen, as each of `kinds` is.
 *
 * ```ts
 * const stored = Ciphertext.fromBytes(bytes, nullable(kinds.int64))
 * // Result<Ciphertext<bigint | null>, RecipherError>
 * ```
 *
 * A stored null read with `nullable(kind)` decrypts as `null`. Read with
 * the plain kind, it is an `Err` with the code `recipher_js::opened_null`.
 *
 * `nullable` never throws. A `kind` that is not a kind gives a value that
 * `encrypt` and `Ciphertext.fromBytes` refuse with the code
 * `recipher_js::not_a_kind`.
 */
export function nullable<K extends Kind>(kind: K): Nullable<K> {
  // biome-ignore lint/plugin: the object is `{ name, nullable: true }`, the shape `Nullable<K>` gives the type checker.
  return Object.freeze({
    name: nameOf(kind),
    nullable: true,
  }) as unknown as Nullable<K>
}

/**
 * The name of a kind, read without throwing. A value that is not an object,
 * and an object whose `name` getter throws, have no name. The addon refuses
 * a kind with no name.
 */
function nameOf(kind: unknown): unknown {
  if (typeof kind !== 'object' || kind === null) {
    return undefined
  }
  try {
    return Reflect.get(kind, 'name')
  } catch {
    return undefined
  }
}

/** Whether a kind is `nullable(..)`, by its type. */
type IsNullable<K> = K extends { readonly nullable: true } ? true : false

/** The TypeScript type of a value of kind `K`. */
export type ValueOf<K> = K extends Kind<string, infer T> ? T : never

/**
 * The type that a stored ciphertext read as kind `K` decrypts to. A kind
 * from `kinds` decrypts to its values only: a stored null is an `Err`. A
 * `nullable(..)` kind also decrypts a stored null as `null`, for a kind of
 * any width. For a union of kinds, a value of any kind in the union.
 */
export type ReadAs<K> = K extends Kind
  ? ValueOf<K> | (IsNullable<K> extends true ? null : never)
  : never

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
 * integer kind is a `bigint`, or a whole `number` in the safe range. The
 * safe range is 2^53 - 1 either side of zero. The type cannot check the
 * range, so `encrypt` refuses a larger `number` when it runs. A `json`
 * value is a `Json` from `json(..)`. For a union of kinds, a value of any
 * kind in the union.
 *
 * `nullable(..)` of a fixed-width kind also takes `null`, as the type of a
 * value that will encrypt as a typed null. The engine does not encrypt a
 * typed null as one value yet. So `encrypt` refuses the `null` when it
 * runs, with the code `recipher_js::null_value`. A kind from `kinds` takes
 * no `null`. Nor does `nullable(..)` of a variable-width kind, such as
 * `nullable(kinds.string)`: a value of that kind has no fixed size, so a
 * null cannot be padded to look like one.
 */
export type Declared<K extends Kind> = K extends Kind
  ?
      | (K['name'] extends 'json'
          ? JsonMarker
          : ValueOf<K> extends bigint
            ? number | bigint
            : ValueOf<K>)
      | (IsNullable<K> extends true
          ? K['name'] extends FixedWidthName
            ? null
            : never
          : never)
  : never

/**
 * The type that a value of type `V`, encrypted with the declared kind `K`,
 * decrypts to. A `null` decrypts as `null`. Until the engine encrypts a
 * typed null as one value, `encrypt` refuses a `null` when it runs, so no
 * such ciphertext is made.
 */
export type OpenedAs<K extends Kind, V> = V extends null ? null : ValueOf<K>

/**
 * The options of `encrypt` for one value, or an array of values: the kind
 * declared for the value. A row takes `RecordOptions` instead.
 */
export interface EncryptOptions<K extends Kind = Kind> {
  /**
   * The kind of the value, from `kinds`, such as `kinds.uint64`, or
   * `nullable(..)` of one.
   */
  readonly kind: K
  /** A value with a kind is not a row, so it has no record. */
  readonly record?: never
  /** A field is named only with its record. */
  readonly field?: never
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
