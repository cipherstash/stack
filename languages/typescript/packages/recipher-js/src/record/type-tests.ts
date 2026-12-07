// Compile-time tests: `pnpm run typecheck` compiles this file and nothing
// runs it. Each `@ts-expect-error` is a line that must not compile.
import type {
  Cipher,
  Encrypted,
  Keyset,
  Plaintext,
  RcDate,
  RcDecimal,
  RcTimestamp,
  RecipherError,
  Result,
} from '../index'
import { ciphertext, kinds, nullable, passthrough, record } from '../index'

type Exact<A, B> = [A] extends [B] ? ([B] extends [A] ? true : false) : false
function check<_ extends true>(): void {}

const UserRecord = record('users', {
  id: passthrough<bigint>(),
  email: ciphertext(kinds.string, { index: ['equality'] }),
  name: ciphertext(kinds.string, { index: ['match'] }),
  age: ciphertext(kinds.int32, { index: ['equality', 'ore'] }),
  notes: ciphertext(kinds.string),
})

// The plaintext record: an integer field is a bigint at every width.
check<
  Exact<
    Plaintext<typeof UserRecord>,
    { id: bigint; email: string; name: string; age: bigint; notes: string }
  >
>()

// A field that accepts a null may be null. A sealed null is encrypted like a
// value. A SQL null is a null in the encrypted record.
const withNulls = record('n', {
  sealed: ciphertext(kinds.int64, { index: ['equality'], null: 'sealed' }),
  sql: ciphertext(kinds.string, { null: 'sql' }),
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
void ciphertext(nullable(kinds.int64))
// @ts-expect-error: a field's kind is not nullable(..).
void ciphertext(nullable(kinds.string), { null: 'sql' })
declare const encryptedNullable: Encrypted<typeof withNulls>
check<Exact<typeof encryptedNullable.sealed.equality, Uint8Array>>()
// @ts-expect-error: a SQL null field may be null in the encrypted record.
void encryptedNullable.sql.ciphertext

// The encrypted record: a ciphertext and the declared terms, and nothing else.
declare const encrypted: Encrypted<typeof UserRecord>
check<Exact<typeof encrypted.id, bigint>>()
check<Exact<typeof encrypted.email.ciphertext, Uint8Array>>()
check<Exact<typeof encrypted.email.equality, Uint8Array>>()
check<Exact<typeof encrypted.age.ore, Uint8Array>>()
// @ts-expect-error: notes declares no index, so it stores no equality term.
void encrypted.notes.equality
// @ts-expect-error: name stores a match term, not an equality term.
void encrypted.name.equality

// Each kind's type.
const all = record('all', {
  flag: ciphertext(kinds.boolean),
  real: ciphertext(kinds.float32),
  price: ciphertext(kinds.decimal),
  day: ciphertext(kinds.date),
  at: ciphertext(kinds.timestamp),
  blob: ciphertext(kinds.bytes),
  small: ciphertext(kinds.uint8),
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

// encrypt and decrypt take the record first and its declaration in the options.
// They keep the declaration's types, for one record or for an array.
const one = await keyset.encrypt(user, { record: UserRecord })
check<Exact<typeof one, Result<Encrypted<typeof UserRecord>, RecipherError>>>()
const many = await keyset.encrypt([user, user], { record: UserRecord })
check<
  Exact<typeof many, Result<Encrypted<typeof UserRecord>[], RecipherError>>
>()
const opened = await cipher.decrypt(encrypted, { record: UserRecord })
check<
  Exact<typeof opened, Result<Plaintext<typeof UserRecord>, RecipherError>>
>()
const openedMany = await keyset.decrypt([encrypted, encrypted], {
  record: UserRecord,
})
check<
  Exact<
    typeof openedMany,
    Result<Plaintext<typeof UserRecord>[], RecipherError>
  >
>()

// A record of another shape does not compile.
// @ts-expect-error: age is a bigint, not a number.
void keyset.encrypt({ ...user, age: 3 }, { record: UserRecord })
const noEmail = { id: 1n, name: 'b', age: 3n, notes: 'c' }
// @ts-expect-error: email is missing.
void keyset.encrypt(noEmail, { record: UserRecord })
// @ts-expect-error: a field the declaration does not declare.
void keyset.encrypt({ ...user, extra: 1 }, { record: UserRecord })
// @ts-expect-error: email takes no null.
void keyset.encrypt({ ...user, email: null }, { record: UserRecord })
// @ts-expect-error: an encrypted record of another declaration.
void cipher.decrypt(encryptedNullable, { record: UserRecord })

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
void cipher.decrypt(encrypted.email, { field: 'email' })
// @ts-expect-error: `decrypt` takes no kind.
void cipher.decrypt(encrypted.email, { kind: kinds.string })
// @ts-expect-error: the declaration goes in the options, not first.
void keyset.encrypt(UserRecord, user)
// @ts-expect-error: the declaration goes in the options, not first.
void cipher.decrypt(UserRecord, encrypted)
// @ts-expect-error: the options take no `context` yet.
void keyset.encrypt(user, { record: UserRecord, context: 'tenant' })

// One field: its encrypted form and its value.
const email = await keyset.encrypt('x', { record: UserRecord, field: 'email' })
check<
  Exact<
    typeof email,
    Result<Encrypted<typeof UserRecord>['email'], RecipherError>
  >
>()
const age = await cipher.decrypt(encrypted.age, {
  record: UserRecord,
  field: 'age',
})
check<Exact<typeof age, Result<bigint, RecipherError>>>()
// @ts-expect-error: a field the declaration does not declare.
void keyset.encrypt('x', { record: UserRecord, field: 'missing' })
// @ts-expect-error: id is passed through, not encrypted.
void keyset.encrypt(1n, { record: UserRecord, field: 'id' })
// @ts-expect-error: the value is the field's type.
void keyset.encrypt('x', { record: UserRecord, field: 'age' })
// @ts-expect-error: the encrypted form is the field's own.
void cipher.decrypt(encrypted.name, { record: UserRecord, field: 'email' })
// @ts-expect-error: a whole record is not one field.
void keyset.encrypt(user, { record: UserRecord, field: 'email' })

// One field, many values: an array in is an array out.
const emails = await keyset.encrypt(['x', 'y'], {
  record: UserRecord,
  field: 'email',
})
check<
  Exact<
    typeof emails,
    Result<Encrypted<typeof UserRecord>['email'][], RecipherError>
  >
>()
const ages = await cipher.decrypt([encrypted.age, encrypted.age], {
  record: UserRecord,
  field: 'age',
})
check<Exact<typeof ages, Result<bigint[], RecipherError>>>()

// The README's Records example, as written there.
{
  const UserRecord = record('users', {
    id: passthrough<bigint>(),
    email: ciphertext(kinds.string, { index: ['equality'] }),
    age: ciphertext(kinds.int32, { index: ['equality'], null: 'sealed' }),
  })
  const user = { id: 1n, email: 'ada@example.com', age: 36n }
  const encrypted = await keyset.encrypt(user, { record: UserRecord })
  if (encrypted.isOk()) {
    const opened = await cipher.decrypt(encrypted.value, { record: UserRecord })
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
      Result<Encrypted<typeof UserRecord>['email'], RecipherError>
    >
  >()
}

// A declaration is plain data, read by any library.
check<Exact<typeof UserRecord.type, 'record'>>()
check<Exact<typeof UserRecord.name, 'users'>>()
check<Exact<typeof UserRecord.fields.email.type, 'ciphertext'>>()
