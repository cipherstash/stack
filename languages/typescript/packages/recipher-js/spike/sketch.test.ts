// A spike, not for merging. A sketch of the developer API, as code that
// compiles and runs. Needs the native build: see `napi.test.ts`.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { kinds, nullable } from '../src/kinds.ts'
import { testKeyset } from './addon.ts'
import { client } from './client.ts'
import { field } from './field.ts'
import { type Encrypted, type Opened, type Plain, record, sealed } from './record.ts'
import { TextEq } from './texteq.ts'
import { TextMatch } from './textmatch.ts'

// A record, declared once as an object of fields.
const Profile = record('profiles', {
  email: TextEq, // an EQL type: its indexes and options are fixed
  name: TextMatch,
  notes: sealed(kinds.string), // one argument: the kind
  // A field that is not an EQL type, built step by step.
  nickname: field(kinds.string).equality().match({ k: 6, m: 2048 }),
})

// The field-by-field form gives the same record.
const SameProfile = record('profiles')
  .field('email', TextEq)
  .field('name', TextMatch)
  .field('notes', sealed(kinds.string))
  .field('nickname', field(kinds.string).equality().match({ k: 6, m: 2048 }))

// The types come from the declared record.
type EncryptedProfile = Encrypted<typeof Profile>
type NewProfile = Plain<typeof Profile>
type ReadProfile = Opened<typeof Profile>

test('the sketched API encrypts, queries and decrypts', async () => {
  const profiles = client(Profile, await testKeyset())

  const ada: NewProfile = {
    email: 'ada@example.com',
    name: 'Ada Lovelace',
    notes: 'likes engines',
    nickname: 'countess',
  }
  const encrypted = await profiles.encrypt([ada])
  assert.ok(encrypted.ok)
  const row: EncryptedProfile = encrypted.value[0] ?? assert.fail()

  // The nickname's type has what its steps added, and nothing else.
  const { ciphertext, equality, match } = row.nickname
  assert.ok(ciphertext.length > 0 && equality.length === 32 && match.length > 0)

  // It answers the two queries its steps added.
  const exact = await profiles.query.nickname.eq('countess')
  const partial = await profiles.query.nickname.matches('count')
  assert.ok(exact.ok && partial.ok)
  assert.deepEqual(exact.value, equality)
  assert.ok(partial.value.every((position) => match.includes(position)))

  const decrypted = await profiles.decrypt([row])
  assert.ok(decrypted.ok)
  const read: ReadProfile = decrypted.value[0] ?? assert.fail()
  assert.deepEqual(read, ada)
})

test('both forms of a record give the same plan', () => {
  assert.deepEqual(SameProfile.plan, Profile.plan)
})

test('the kind gives the plaintext types', () => {
  // A 64-bit integer takes a number or a bigint, and reads back a bigint.
  const Account = record('accounts')
    .field('balance', sealed(kinds.int64))
    .field('closed', sealed(nullable(kinds.date)))
  const given: Plain<typeof Account> = { balance: 5, closed: null }
  const alsoGiven: Plain<typeof Account> = { balance: 5n, closed: null }
  const read = (row: Opened<typeof Account>): bigint => row.balance
  assert.ok(given && alsoGiven && read)
  assert.deepEqual(Account.plan, {
    balance: { context: ['accounts', 'balance'], outputs: ['c'], type: 'int64' },
    closed: { context: ['accounts', 'closed'], outputs: ['c'], type: 'date' },
  })
})

// What the compiler refuses. This function is never called.
export function refusedByTheCompiler(): void {
  // @ts-expect-error The name `email` is already a field.
  record('profiles').field('email', TextEq).field('email', TextMatch)
  // @ts-expect-error A field has one equality index.
  field(kinds.string).equality().equality()
  // @ts-expect-error A match index is for text.
  field(kinds.int64).match()
  // @ts-expect-error A boolean has no equality term.
  field(kinds.boolean).equality()
  const Account = record('accounts').field('balance', sealed(kinds.int64))
  // @ts-expect-error A 64-bit integer does not take a string.
  const wrong: Plain<typeof Account> = { balance: '5' }
  // @ts-expect-error A kind that is not nullable does not take null.
  const alsoWrong: Plain<typeof Account> = { balance: null }
  void [wrong, alsoWrong]
}
