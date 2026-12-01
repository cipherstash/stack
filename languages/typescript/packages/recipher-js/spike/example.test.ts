// A spike, not for merging. What a developer writes, as a test that runs.
// Needs the native build: see `napi.test.ts`.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { testKeyset } from './addon.ts'
import { client } from './client.ts'
import { type Encrypted, record, sealed } from './record.ts'
import { kinds } from '../src/kinds.ts'
import { TextEq } from './texteq.ts'
import { TextMatch } from './textmatch.ts'

// 1. Declare the record once. Each field names the type it encrypts into.
const fields = {
  email: TextEq, // found by equality
  name: TextMatch, // found by text match
  notes: sealed(kinds.string), // encrypted, and not searchable
}
const Profile = record('profiles', fields)

// The encrypted type comes from the declaration:
// { email: TextEq; name: TextMatch; notes: Uint8Array }
type EncryptedProfile = Encrypted<typeof fields>

test('a developer encrypts, queries and decrypts with one declaration', async () => {
  // 2. Bind the declaration to a keyset.
  const profiles = client(Profile, await testKeyset())

  // 3. Encrypt. The argument is checked against the declaration.
  const encrypted = await profiles.encrypt([
    { email: 'ada@example.com', name: 'Ada Lovelace', notes: 'likes engines' },
    { email: 'grace@example.com', name: 'Grace Hopper', notes: 'likes compilers' },
  ])
  assert.ok(encrypted.ok)
  const rows: EncryptedProfile[] = encrypted.value

  // Each field is its EQL value, ready to store as JSON.
  //   INSERT INTO profiles (email, name, notes) VALUES ($1, $2, $3)
  const ada = rows[0] ?? assert.fail()
  assert.deepEqual(Object.keys(ada.email), ['v', 'i', 'c', 'hm'])
  assert.deepEqual(Object.keys(ada.name), ['v', 'i', 'c', 'bf'])

  // 4. Query. Each field has the operators its type answers, and no others.
  const byEmail = await profiles.query.email.eq('ada@example.com')
  const byName = await profiles.query.name.matches('lovelace')
  assert.ok(byEmail.ok && byName.ok)

  // The query value goes to SQL as a parameter:
  //   SELECT * FROM profiles WHERE email = $1::text::jsonb::eql_v4.query_text_eq
  //   SELECT * FROM profiles WHERE name @@ $1::text::jsonb::eql_v4.query_text_match
  const emailParameter = JSON.stringify(byEmail.value)
  const nameParameter = JSON.stringify(byName.value)
  assert.match(emailParameter, /^\{"v":4,"i":\{"t":"profiles","c":"email"\},"hm":"[0-9a-f]{64}"\}$/)
  assert.match(nameParameter, /^\{"v":4,"i":\{"t":"profiles","c":"name"\},"bf":\[[0-9,]+\]\}$/)

  // What the database would do with them: the queries find Ada's row.
  assert.equal(byEmail.value.hm, ada.email.hm)
  assert.ok(byName.value.bf.every((position) => ada.name.bf.includes(position)))
  const grace = rows[1] ?? assert.fail()
  assert.notEqual(byEmail.value.hm, grace.email.hm)
  assert.ok(!byName.value.bf.every((position) => grace.name.bf.includes(position)))

  // 5. Decrypt what the database returned.
  const decrypted = await profiles.decrypt(rows)
  assert.ok(decrypted.ok)
  assert.equal(decrypted.value[0]?.name, 'Ada Lovelace')
  assert.equal(decrypted.value[1]?.notes, 'likes compilers')
})

// What the compiler refuses. This function is never called.
export async function refusedByTheCompiler(): Promise<void> {
  const profiles = client(Profile, await testKeyset())
  // @ts-expect-error TextEq answers `eq`, not `matches`.
  await profiles.query.email.matches('ada')
  // @ts-expect-error A field that is only sealed answers no query.
  await profiles.query.notes.eq('likes engines')
  // @ts-expect-error A query on a text field takes a string.
  await profiles.query.name.matches(42)
  // @ts-expect-error A record needs every declared field.
  await profiles.encrypt([{ email: 'ada@example.com' }])
}
