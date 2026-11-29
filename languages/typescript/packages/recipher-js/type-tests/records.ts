// Compile-time tests: `pnpm run typecheck` compiles this file and nothing
// runs it. Each `@ts-expect-error` is a line that must not compile.
import type {
  Cipher,
  Keyset,
  Plaintext,
  RcDate,
  RcDecimal,
  RcTimestamp,
  RcUuid,
  RecipherError,
  Result,
  Stored,
} from '../src/index'
import { encrypt, kinds, nullable, passthrough, record } from '../src/index'

type Exact<A, B> = [A] extends [B] ? ([B] extends [A] ? true : false) : false
function check<_ extends true>(): void {}

const UserRecord = record('users', {
  id: passthrough<bigint>(),
  email: encrypt(kinds.string, { index: ['equality'] }),
  name: encrypt(kinds.string, { index: ['match'] }),
  age: encrypt(kinds.int32, { index: ['equality', 'ore'] }),
  notes: encrypt(kinds.string),
})

// The plaintext row: an integer field is a bigint at every width.
check<
  Exact<
    Plaintext<typeof UserRecord>,
    { id: bigint; email: string; name: string; age: bigint; notes: string }
  >
>()

// A field that accepts a null may be null. A sealed null is stored like a
// value. A SQL null is a null in the stored row.
const withNulls = record('n', {
  sealed: encrypt(kinds.int64, { index: ['equality'], null: 'sealed' }),
  sql: encrypt(kinds.string, { null: 'sql' }),
})
check<
  Exact<
    Plaintext<typeof withNulls>,
    { sealed: bigint | null; sql: string | null }
  >
>()
// A field's kind is not `nullable(..)`: the null mode says whether the
// field takes a null.
// @ts-expect-error: a field's kind is not nullable(..).
void encrypt(nullable(kinds.int64))
// @ts-expect-error: a field's kind is not nullable(..).
void encrypt(nullable(kinds.string), { null: 'sql' })
declare const storedNullable: Stored<typeof withNulls>
check<Exact<typeof storedNullable.sealed.equality, Uint8Array>>()
// @ts-expect-error: a SQL null field may be null in the stored row.
void storedNullable.sql.ciphertext

// The stored row: a ciphertext and the declared terms, and nothing else.
declare const stored: Stored<typeof UserRecord>
check<Exact<typeof stored.id, bigint>>()
check<Exact<typeof stored.email.ciphertext, Uint8Array>>()
check<Exact<typeof stored.email.equality, Uint8Array>>()
check<Exact<typeof stored.age.ore, Uint8Array>>()
// @ts-expect-error: notes declares no index, so it stores no equality term.
void stored.notes.equality
// @ts-expect-error: name stores a match term, not an equality term.
void stored.name.equality

// Each kind's type.
const all = record('all', {
  flag: encrypt(kinds.boolean),
  real: encrypt(kinds.float32),
  price: encrypt(kinds.decimal),
  day: encrypt(kinds.date),
  at: encrypt(kinds.timestamp),
  blob: encrypt(kinds.bytes),
  small: encrypt(kinds.uint8),
  id: encrypt(kinds.uuid, { index: ['equality'] }),
})
check<
  Exact<
    Plaintext<typeof all>,
    {
      flag: boolean
      real: number
      price: RcDecimal
      day: RcDate
      at: Date | RcTimestamp
      blob: Uint8Array
      small: bigint
      id: RcUuid
    }
  >
>()

declare const keyset: Keyset
declare const cipher: Cipher
const user: Plaintext<typeof UserRecord> = {
  id: 1n,
  email: 'a',
  name: 'b',
  age: 3n,
  notes: 'c',
}

// encrypt and decrypt take the row first and the record in the options.
// They keep the record's types, for one row or for an array.
const one = await keyset.encrypt(user, { record: UserRecord })
check<Exact<typeof one, Result<Stored<typeof UserRecord>, RecipherError>>>()
const many = await keyset.encrypt([user, user], { record: UserRecord })
check<Exact<typeof many, Result<Stored<typeof UserRecord>[], RecipherError>>>()
const opened = await cipher.decrypt(stored, { record: UserRecord })
check<
  Exact<typeof opened, Result<Plaintext<typeof UserRecord>, RecipherError>>
>()
const openedMany = await keyset.decrypt([stored, stored], {
  record: UserRecord,
})
check<
  Exact<
    typeof openedMany,
    Result<Plaintext<typeof UserRecord>[], RecipherError>
  >
>()

// A row of another shape does not compile.
// @ts-expect-error: age is a bigint, not a number.
void keyset.encrypt({ ...user, age: 3 }, { record: UserRecord })
const noEmail = { id: 1n, name: 'b', age: 3n, notes: 'c' }
// @ts-expect-error: email is missing.
void keyset.encrypt(noEmail, { record: UserRecord })
// @ts-expect-error: a field the record does not declare.
void keyset.encrypt({ ...user, extra: 1 }, { record: UserRecord })
// @ts-expect-error: email takes no null.
void keyset.encrypt({ ...user, email: null }, { record: UserRecord })
// @ts-expect-error: a stored row of another record.
void cipher.decrypt(storedNullable, { record: UserRecord })

// The options decide what the first argument is, and only these
// combinations compile.
// @ts-expect-error: a plain object with no record is not a value.
void keyset.encrypt(user)
// @ts-expect-error: a plain object with no record, with a kind.
void keyset.encrypt(user, { kind: kinds.string })
// @ts-expect-error: a plain object with no record or kind.
void keyset.encrypt(user, {})
// @ts-expect-error: `kind` and `record` together.
void keyset.encrypt(user, { record: UserRecord, kind: kinds.string })
// @ts-expect-error: `kind` and `record` together, for one field.
void keyset.encrypt('x', {
  record: UserRecord,
  field: 'email',
  kind: kinds.string,
})
// @ts-expect-error: `kind` and `record` together, for one value.
void keyset.encrypt('x', { kind: kinds.string, record: UserRecord })
// @ts-expect-error: `field` without `record`.
void keyset.encrypt('x', { field: 'email' })
// @ts-expect-error: `field` without `record`, with a kind.
void keyset.encrypt('x', { kind: kinds.string, field: 'email' })
// @ts-expect-error: `field` without `record`, to decrypt.
void cipher.decrypt(stored.email, { field: 'email' })
// @ts-expect-error: `decrypt` takes no kind.
void cipher.decrypt(stored.email, { kind: kinds.string })
// @ts-expect-error: the record goes in the options, not first.
void keyset.encrypt(UserRecord, user)
// @ts-expect-error: the record goes in the options, not first.
void cipher.decrypt(UserRecord, stored)
// @ts-expect-error: the options take no `context` yet.
void keyset.encrypt(user, { record: UserRecord, context: 'tenant' })

// One field: its stored form and its value.
const email = await keyset.encrypt('x', { record: UserRecord, field: 'email' })
check<
  Exact<typeof email, Result<Stored<typeof UserRecord>['email'], RecipherError>>
>()
const age = await cipher.decrypt(stored.age, {
  record: UserRecord,
  field: 'age',
})
check<Exact<typeof age, Result<bigint, RecipherError>>>()
// @ts-expect-error: a field the record does not declare.
void keyset.encrypt('x', { record: UserRecord, field: 'missing' })
// @ts-expect-error: id is passed through, not encrypted.
void keyset.encrypt(1n, { record: UserRecord, field: 'id' })
// @ts-expect-error: the value is the field's type.
void keyset.encrypt('x', { record: UserRecord, field: 'age' })
// @ts-expect-error: the stored form is the field's own.
void cipher.decrypt(stored.name, { record: UserRecord, field: 'email' })
// @ts-expect-error: a whole row is not one field.
void keyset.encrypt(user, { record: UserRecord, field: 'email' })

// One field, many values: an array in is an array out.
const emails = await keyset.encrypt(['x', 'y'], {
  record: UserRecord,
  field: 'email',
})
check<
  Exact<
    typeof emails,
    Result<Stored<typeof UserRecord>['email'][], RecipherError>
  >
>()
const ages = await cipher.decrypt([stored.age, stored.age], {
  record: UserRecord,
  field: 'age',
})
check<Exact<typeof ages, Result<bigint[], RecipherError>>>()

// The README's Records example, as written there.
{
  const UserRecord = record('users', {
    id: passthrough<bigint>(),
    email: encrypt(kinds.string, { index: ['equality'] }),
    age: encrypt(kinds.int32, { index: ['equality'], null: 'sealed' }),
  })
  const user = { id: 1n, email: 'ada@example.com', age: 36n }
  const stored = await keyset.encrypt(user, { record: UserRecord })
  if (stored.isOk()) {
    const opened = await cipher.decrypt(stored.value, { record: UserRecord })
    check<
      Exact<typeof opened, Result<Plaintext<typeof UserRecord>, RecipherError>>
    >()
  }
  const email = await keyset.encrypt('ada@example.com', {
    record: UserRecord,
    field: 'email',
  })
  check<
    Exact<
      typeof email,
      Result<Stored<typeof UserRecord>['email'], RecipherError>
    >
  >()
}

// A declaration is plain data, read by any library.
check<Exact<typeof UserRecord.type, 'record'>>()
check<Exact<typeof UserRecord.name, 'users'>>()
check<Exact<typeof UserRecord.fields.email.type, 'sealed'>>()
