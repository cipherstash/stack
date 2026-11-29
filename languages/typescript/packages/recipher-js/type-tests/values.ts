// Compile-time tests: `pnpm run typecheck` compiles this file and nothing
// runs it. Each `@ts-expect-error` is a line that must not compile.
import type {
  Cipher,
  Json,
  Keyset,
  Nullable,
  OpenedJson,
  OpenedScalar,
  RcDate,
  RcDecimal,
  RcTimestamp,
  RcUuid,
  RecipherError,
  Result,
  Value,
} from '../src/index'
import {
  Ciphertext,
  json,
  kinds,
  nullable,
  RcDate as RcDateClass,
  RcDecimal as RcDecimalClass,
  RcTimestamp as RcTimestampClass,
  RcUuid as RcUuidClass,
} from '../src/index'

declare const keyset: Keyset
declare const cipher: Cipher

type Exact<A, B> = [A] extends [B] ? ([B] extends [A] ? true : false) : false
function expectType<T>(_: T): void {}
function check<_ extends true>(): void {}

// One value gives one ciphertext. The type of the ciphertext is the type the
// value decrypts to. A literal widens.
const text = await keyset.encrypt('a secret')
check<Exact<typeof text, Result<Ciphertext<string>, RecipherError>>>()
const count = await keyset.encrypt(5n)
check<Exact<typeof count, Result<Ciphertext<bigint>, RecipherError>>>()
const flag = await keyset.encrypt(true)
check<Exact<typeof flag, Result<Ciphertext<boolean>, RecipherError>>>()
const bytes = await keyset.encrypt(new Uint8Array(1))
check<Exact<typeof bytes, Result<Ciphertext<Uint8Array>, RecipherError>>>()
const when = await keyset.encrypt(new Date())
check<Exact<typeof when, Result<Ciphertext<Date>, RecipherError>>>()
declare const instant: RcTimestamp
const fine = await keyset.encrypt(instant)
check<
  Exact<typeof fine, Result<Ciphertext<Date | RcTimestamp>, RecipherError>>
>()
declare const day: RcDate
const dated = await keyset.encrypt(day)
check<Exact<typeof dated, Result<Ciphertext<RcDate>, RecipherError>>>()
declare const price: RcDecimal
const priced = await keyset.encrypt(price)
check<Exact<typeof priced, Result<Ciphertext<RcDecimal>, RecipherError>>>()
declare const id: RcUuid
const identified = await keyset.encrypt(id)
check<Exact<typeof identified, Result<Ciphertext<RcUuid>, RecipherError>>>()
const document = await keyset.encrypt(json({ a: [1, 2n, null] }))
check<Exact<typeof document, Result<Ciphertext<OpenedJson>, RecipherError>>>()

// An array is an array.
const many = await keyset.encrypt(['a', 'b'])
check<Exact<typeof many, Result<Ciphertext<string>[], RecipherError>>>()

// Decrypting gives the type back, for one ciphertext or for an array.
if (text.isOk()) {
  const opened = await cipher.decrypt(text.value)
  check<Exact<typeof opened, Result<string, RecipherError>>>()
}
if (many.isOk()) {
  const opened = await keyset.decrypt(many.value)
  check<Exact<typeof opened, Result<string[], RecipherError>>>()
}

// A plain object needs json(..).
// @ts-expect-error: a plain object is not a value.
void keyset.encrypt({ name: 'Ada' })
// @ts-expect-error: a plain object is not a value.
void keyset.encrypt({ a: 1 })
const plainObject = { a: 1 }
// @ts-expect-error: a plain object is not a `Json`, though it has a `toString`.
expectType<Json>(plainObject)
// @ts-expect-error: a plain object is not a `Value`.
expectType<Value>(plainObject)
// What `json(..)` returns is both.
expectType<Json>(json({ a: 1 }))
expectType<Value>(json({ a: 1 }))
// @ts-expect-error: undefined is not a value.
void keyset.encrypt(undefined)
// With no kind, a null is refused. So is an array that contains one.
// @ts-expect-error: a lone null is not a value.
void keyset.encrypt(null)
// @ts-expect-error: a lone null is not a value.
void keyset.encrypt(['x', null])
// @ts-expect-error: a Map is not a value.
void keyset.encrypt(new Map())
// @ts-expect-error: bytes have no JSON form.
void json({ b: new Uint8Array(1) })
// @ts-expect-error: a date has no JSON form.
void json({ d: new Date() })
// The wrapper types are distinct.
// @ts-expect-error: an RcDate is not an RcDecimal.
expectType<RcDecimal>(day)
// @ts-expect-error: an RcUuid is not an RcDate.
expectType<RcDate>(id)

// A ciphertext read from stored bytes has the type of the kind named. A
// kind from `kinds` is not nullable, as a Rust type that is not an `Option`
// is not: a stored null read as it is an `Err`. With no kind, its type is
// any scalar, or null.
declare const stored: Uint8Array
const typed = Ciphertext.fromBytes(stored, kinds.int64)
check<Exact<typeof typed, Result<Ciphertext<bigint>, RecipherError>>>()
const typedUuid = Ciphertext.fromBytes(stored, kinds.uuid)
check<Exact<typeof typedUuid, Result<Ciphertext<RcUuid>, RecipherError>>>()
const maybeUuid = Ciphertext.fromBytes(stored, nullable(kinds.uuid))
check<
  Exact<typeof maybeUuid, Result<Ciphertext<RcUuid | null>, RecipherError>>
>()
const typedText = Ciphertext.fromBytes(stored, kinds.string)
check<Exact<typeof typedText, Result<Ciphertext<string>, RecipherError>>>()
const typedJson = Ciphertext.fromBytes(stored, kinds.json)
check<Exact<typeof typedJson, Result<Ciphertext<OpenedJson>, RecipherError>>>()
const untyped = Ciphertext.fromBytes(stored)
check<Exact<typeof untyped, Result<Ciphertext<OpenedScalar>, RecipherError>>>()
// @ts-expect-error: a kind is one of `kinds`.
void Ciphertext.fromBytes(stored, 'string')

// `nullable(..)` of a kind reads a stored null as null, for a kind of any
// width: a stored null can exist for any type.
const maybe = Ciphertext.fromBytes(stored, nullable(kinds.int64))
check<Exact<typeof maybe, Result<Ciphertext<bigint | null>, RecipherError>>>()
const maybeText = Ciphertext.fromBytes(stored, nullable(kinds.string))
check<
  Exact<typeof maybeText, Result<Ciphertext<string | null>, RecipherError>>
>()
const maybeJson = Ciphertext.fromBytes(stored, nullable(kinds.json))
check<
  Exact<typeof maybeJson, Result<Ciphertext<OpenedJson | null>, RecipherError>>
>()
// `nullable` of a nullable kind is the same nullable kind.
const twice = Ciphertext.fromBytes(stored, nullable(nullable(kinds.date)))
check<Exact<typeof twice, Result<Ciphertext<RcDate | null>, RecipherError>>>()
// A union of kinds reads each kind as it would alone.
declare const intOrMaybeText: typeof kinds.int64 | Nullable<typeof kinds.string>
const mixed = Ciphertext.fromBytes(stored, intOrMaybeText)
check<
  Exact<typeof mixed, Result<Ciphertext<bigint | string | null>, RecipherError>>
>()
// @ts-expect-error: `nullable` takes a kind.
void nullable('int64')

// A declared kind sets the type the ciphertext decrypts to. A whole
// `number` declared as an integer kind decrypts as a `bigint`.
const age = await keyset.encrypt(34, { kind: kinds.uint64 })
check<Exact<typeof age, Result<Ciphertext<bigint>, RecipherError>>>()
const ages = await keyset.encrypt([34, 35n], { kind: kinds.int32 })
check<Exact<typeof ages, Result<Ciphertext<bigint>[], RecipherError>>>()
const named = await keyset.encrypt('Ada', { kind: kinds.string })
check<Exact<typeof named, Result<Ciphertext<string>, RecipherError>>>()
const declaredDocument = await keyset.encrypt(json({ a: 1 }), {
  kind: kinds.json,
})
check<
  Exact<typeof declaredDocument, Result<Ciphertext<OpenedJson>, RecipherError>>
>()
// A null declared as `nullable(..)` of a fixed-width kind decrypts as null.
// Until the engine change in #2023 merges, encrypting it is an `Err` at run
// time.
const absent = await keyset.encrypt(null, { kind: nullable(kinds.int64) })
check<Exact<typeof absent, Result<Ciphertext<null>, RecipherError>>>()
const absentId = await keyset.encrypt(null, { kind: nullable(kinds.uuid) })
check<Exact<typeof absentId, Result<Ciphertext<null>, RecipherError>>>()
for (const kind of [
  nullable(kinds.boolean),
  nullable(kinds.uint8),
  nullable(kinds.float32),
  nullable(kinds.decimal),
  nullable(kinds.date),
  nullable(kinds.timestamp),
  nullable(kinds.uuid),
]) {
  void keyset.encrypt(null, { kind })
}
// A value that is not null, declared as a nullable kind, encrypts as the
// plain kind would.
const present = await keyset.encrypt(34, { kind: nullable(kinds.int64) })
check<Exact<typeof present, Result<Ciphertext<bigint>, RecipherError>>>()
// Each value of an array of a nullable kind decrypts as its own type.
const someAbsent = await keyset.encrypt([34, null], {
  kind: nullable(kinds.int64),
})
check<
  Exact<typeof someAbsent, Result<Ciphertext<bigint | null>[], RecipherError>>
>()
// @ts-expect-error: a plain kind takes no null.
void keyset.encrypt(null, { kind: kinds.int64 })
// @ts-expect-error: a plain kind takes no null.
void keyset.encrypt(null, { kind: kinds.boolean })
// @ts-expect-error: a plain kind takes no null, in an array either.
void keyset.encrypt([34, null], { kind: kinds.int64 })
// @ts-expect-error: a null of a variable-width kind is not a value.
void keyset.encrypt(null, { kind: nullable(kinds.string) })
// @ts-expect-error: a null of a variable-width kind is not a value.
void keyset.encrypt(null, { kind: nullable(kinds.bytes) })
// @ts-expect-error: a null of a variable-width kind is not a value.
void keyset.encrypt(null, { kind: nullable(kinds.json) })
// @ts-expect-error: a plain kind takes no null.
void keyset.encrypt(null, { kind: kinds.uuid })
// @ts-expect-error: a null of a variable-width kind is not a value.
void keyset.encrypt(null, { kind: kinds.string })
// A value of a variable-width nullable kind encrypts as the plain kind.
const nullableText = await keyset.encrypt('Ada', {
  kind: nullable(kinds.string),
})
check<Exact<typeof nullableText, Result<Ciphertext<string>, RecipherError>>>()
// @ts-expect-error: a value of another type than the kind is refused.
void keyset.encrypt('34', { kind: kinds.uint64 })
// @ts-expect-error: a number is not a string.
void keyset.encrypt(34, { kind: kinds.string })
// @ts-expect-error: only a `json(..)` value has the kind `json`.
void keyset.encrypt('{"a":1}', { kind: kinds.json })
// @ts-expect-error: the kind is one of `kinds`, inside `{ kind }`.
void keyset.encrypt(34, kinds.uint64)
// @ts-expect-error: the options take only `kind`.
void keyset.encrypt(34, { kind: kinds.uint64, context: 'users' })

// A union of kinds takes a value of each kind in it, and no other.
declare const intOrJson: typeof kinds.int64 | typeof kinds.json
// @ts-expect-error: a plain object is neither an int64 nor a `json(..)`.
void keyset.encrypt({ a: 1 }, { kind: intOrJson })
void keyset.encrypt(json({ a: 1 }), { kind: intOrJson })
void keyset.encrypt(34, { kind: intOrJson })
declare const intOrText: typeof kinds.int64 | typeof kinds.string
const either = await keyset.encrypt(34, { kind: intOrText })
check<
  Exact<typeof either, Result<Ciphertext<bigint | string>, RecipherError>>
>()
void keyset.encrypt('Ada', { kind: intOrText })
// @ts-expect-error: a boolean is neither an int64 nor a string.
void keyset.encrypt(true, { kind: intOrText })

// A wrapper is made with its static `from`, which returns a `Result`. The
// classes have no constructor.
const madeDay = RcDateClass.from('2026-11-23')
check<Exact<typeof madeDay, Result<RcDate, RecipherError>>>()
const madeInstant = RcTimestampClass.from('2026-11-23T01:02:03.000000001Z')
check<Exact<typeof madeInstant, Result<RcTimestamp, RecipherError>>>()
const madePrice = RcDecimalClass.from('1.50')
check<Exact<typeof madePrice, Result<RcDecimal, RecipherError>>>()
const madeUuid = RcUuidClass.from('123e4567-e89b-12d3-a456-426614174000')
check<Exact<typeof madeUuid, Result<RcUuid, RecipherError>>>()
// @ts-expect-error: a wrapper class has no constructor.
void new RcDateClass('2026-11-23')
// @ts-expect-error: a wrapper class has no constructor.
void new RcDecimalClass('1.50')
// @ts-expect-error: `from` takes a string.
void RcDateClass.from(20261123)
// `instanceof` narrows to the class's instances.
declare const something: unknown
if (something instanceof RcDateClass) {
  expectType<RcDate>(something)
}
