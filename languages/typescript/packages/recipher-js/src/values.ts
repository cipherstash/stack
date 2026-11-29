/**
 * The values the SDK encrypts, and the types they decrypt to.
 *
 * A value's type decides how it is encrypted. The value bridge defines the
 * mapping. The value bridge is the part of the native addon that converts
 * JavaScript values.
 *
 * | Value | Encrypted as | Decrypts as |
 * |---|---|---|
 * | `string` | text | `string` |
 * | `boolean` | a boolean | `boolean` |
 * | `number` | a 64-bit float | `number` |
 * | `bigint` | an integer, at the narrowest width that fits it | `bigint` |
 * | `Uint8Array`, `Buffer` | bytes | `Uint8Array` |
 * | `Date` | a timestamp | `Date` |
 * | `RcTimestamp` | a timestamp, in nanoseconds | `Date` when it is whole milliseconds, else `RcTimestamp` |
 * | `RcDate` | a calendar date | `RcDate` |
 * | `RcDecimal` | a decimal, with its scale | `RcDecimal` |
 * | `RcUuid` | a UUID | `RcUuid` |
 * | `null` | refused: see below | `null`, for a stored null |
 * | `json(value)` | a JSON document, as its text | the document |
 *
 * Integers are a `bigint`. A `number` is a float. The `number` `5` does not
 * equal the integer `5n`.
 *
 * A ciphertext contains one value, and `null` is the absence of one. So
 * `encrypt` refuses a lone `null`. A `null` declared as `nullable(..)` of a
 * fixed-width kind, such as `nullable(kinds.int64)`, will encrypt once the
 * engine encrypts a typed null as one value. A stored null decrypts as
 * `null` when it is read with no kind, or with `nullable(..)` of a kind.
 * Read with a kind from `kinds`, it is an `Err` with the code
 * `recipher_js::opened_null`. A stored null can be one in an older
 * ciphertext, or one that Rust's `encrypt_tree` wrote.
 *
 * A plain object is refused, because an object has no single stored form.
 * `json(..)` encrypts it as a JSON document. `opaque(..)`, for a whole
 * object in the engine's own format, is not built yet. The engine is Stack
 * Encrypt, CipherStash's encryption engine.
 *
 * The native addon defines `json` and the wrapper classes: `RcDate`,
 * `RcTimestamp`, `RcDecimal`, and `RcUuid`. A wrapper class represents a
 * type that JavaScript does not have. Make an instance with the class's
 * static `from(text)`, which returns a `Result`: `RcDate.from('2026-11-23')`.
 * `from` checks the text with the rule `encrypt` uses, so an instance that
 * exists is valid. `from` returns an `Err` for text that is not a value of
 * the class, and for a value that is not a string. The code is the value
 * bridge's, such as `ERR_INVALID_DATE`.
 *
 * A wrapper class has no constructor in its type. When `new` is called on
 * one anyway, from JavaScript or past a cast, it throws a `TypeError` that
 * names `from`. A decrypted value is an instance of the same classes.
 *
 * When the addon did not load, this module exports stand-ins instead. A
 * stand-in's `from` returns the `Err` that says why the addon did not load,
 * and its `new` throws as the class's does.
 */
import type * as Native from '../native'
import { type Binding, binding } from './binding'
import type { RecipherError } from './error'
import { err, type Result } from './result'
import type * as Types from './value-types'

export type {
  JsonValue,
  Opened,
  OpenedJson,
  OpenedScalar,
  Scalar,
} from './value-types'

/** A value that `encrypt` accepts: one scalar, or a `Json` document. */
export type Value = Native.Value

/**
 * A wrapper class, without a constructor: its static `from`, its
 * prototype, and `instanceof`.
 */
export interface WrapperClass<W> {
  /** The class's name, such as `RcDate`. */
  readonly name: string
  /**
   * Makes an instance holding `text`, when `text` is a value of the class.
   * Returns an `Err` otherwise, with the value bridge's code for the class,
   * such as `ERR_INVALID_DATE`. The `Err` contains no part of the text.
   * `from` never throws. It reads no `this`, so it works taken off its
   * class: `texts.map(RcDate.from)`.
   */
  from(text: string): Result<W, RecipherError>
  readonly prototype: W
  /** Whether `value` is an instance of the class, for `instanceof`. */
  [Symbol.hasInstance](value: unknown): value is W
}

type WrapperName = 'RcDate' | 'RcTimestamp' | 'RcDecimal' | 'RcUuid'

/**
 * A stand-in for the wrapper class `name`, for when the native addon did not
 * load. `from` returns an `Err` of `error`, the reason the addon did not
 * load. `new` throws the `TypeError` that the class's `new` throws. The
 * class and its prototype are frozen, and no value is an instance of it.
 */
export function standInWrapper<W>(
  name: WrapperName,
  error: RecipherError,
): WrapperClass<W> {
  const StandIn = class {
    constructor() {
      throw new TypeError(
        `${name} has no public constructor. Make one with ${name}.from(text), which returns a Result.`,
      )
    }
    static from(): Result<W, RecipherError> {
      return err(error)
    }
  }
  Object.defineProperty(StandIn, 'name', { value: name })
  Object.freeze(StandIn.prototype)
  // biome-ignore lint/plugin: a stand-in for the class. Its `instanceof` narrows to the class's instances, which a function's `boolean` `Symbol.hasInstance` cannot say.
  return Object.freeze(StandIn) as unknown as WrapperClass<W>
}

/**
 * The class that the native addon defines. When the addon did not load, a
 * stand-in class instead.
 */
function wrapperClass<W>(name: WrapperName): WrapperClass<W> {
  if (binding.isOk()) {
    // The addon exports each class under its name (`crate/src/lib.rs`).
    // napi-rs does not declare these classes, so this code gives them types.
    return Reflect.get(binding.value, name) as WrapperClass<W>
  }
  return standInWrapper(name, binding.error)
}

// A class is a constant and a type of one name. The addon's declarations
// name the types, so `./value-types` declares them. A module cannot export a
// type from another module and a constant under the same name. So each
// constant here has its type beside it.

/** A calendar date, such as `RcDate.from('2026-11-23')`. */
export const RcDate: WrapperClass<RcDate> = wrapperClass('RcDate')
export type RcDate = Types.RcDate

/**
 * A UTC instant, to the nanosecond, such as
 * `RcTimestamp.from('2026-11-23T01:02:03.000000001Z')`.
 */
export const RcTimestamp: WrapperClass<RcTimestamp> =
  wrapperClass('RcTimestamp')
export type RcTimestamp = Types.RcTimestamp

/** A decimal with its scale, such as `RcDecimal.from('1.50')`. */
export const RcDecimal: WrapperClass<RcDecimal> = wrapperClass('RcDecimal')
export type RcDecimal = Types.RcDecimal

/**
 * A universally unique identifier (UUID), such as
 * `RcUuid.from('123e4567-e89b-12d3-a456-426614174000')`.
 *
 * The text must be hyphenated hex, in upper or lower case. `RcUuid.from`
 * refuses other text with an `Err` with the code `ERR_INVALID_UUID`.
 * Examples of other text are:
 *
 * - text in braces;
 * - text of the wrong length;
 * - text with a digit that is not hex.
 *
 * A decrypted `RcUuid` contains lowercase hyphenated hex, whatever case it
 * was built with.
 */
export const RcUuid: WrapperClass<RcUuid> = wrapperClass('RcUuid')
export type RcUuid = Types.RcUuid

/**
 * A JSON document to encrypt as one ciphertext, as its JSON text. Make one
 * with `json(..)`. `toString()` and Node's `inspect` hide the document.
 *
 * The type is the native addon's `Json` class.
 */
export type Json = Native.Json

/**
 * The type of `json`. `json` makes a JSON document to encrypt as one
 * ciphertext.
 */
export type JsonFunction = Binding['json']

/**
 * Makes a JSON document, to encrypt as one ciphertext. `json` reads the
 * document immediately, so a later change to the object does not change what
 * is encrypted.
 *
 * ```ts
 * const sealed = await keyset.encrypt(json({ name: 'Ada', visits: 3 }))
 * ```
 *
 * A whole `number` within 2^53 - 1 of zero is stored as an integer, and any
 * other `number` as a float. A whole `number` from 2^53 up to 2^64, or from
 * -2^53 down to -2^63, is refused. Pass a `bigint` instead. A whole `number`
 * below -2^63 and above -2^64 is refused too. An integer in that range has
 * no exact form in a document, because a `bigint` that size is refused as
 * well. A `bigint` is stored as its exact digits, from `-(2n ** 63n)` to
 * `2n ** 64n - 1n`. A `bigint` outside that range is refused.
 *
 * A decrypted integer is a `number` when it is within 2^53 - 1 of zero, and
 * a `bigint` otherwise. So `json({ a: 5n })` decrypts as `{ a: 5 }`. A
 * decrypted object lists its members sorted by key.
 *
 * `json` never throws. A document that cannot be encrypted is an `Err` from
 * `encrypt`. Examples are a document that contains `undefined`, bytes, or a
 * `Date`, and a document nested deeper than 127 levels.
 */
export const json: JsonFunction = binding.isOk()
  ? binding.value.json
  : standInJson

/** The stand-in for `json` when the native addon did not load. */
function standInJson(): Json {
  // biome-ignore lint/plugin: a stand-in `Json`. `encrypt` refuses it with the load error.
  return Object.freeze({ toString: () => 'Json(***)' }) as unknown as Json
}
