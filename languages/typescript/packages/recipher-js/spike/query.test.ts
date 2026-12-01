// A spike, not for merging. A query value has no ciphertext, so the value a
// TypeScript type builds must equal Rust's in every byte. The vector holds
// the values Rust's EQL types built, under the Go binding's test seed.
// Needs the native build: see `napi.test.ts`.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { testKeyset } from './addon.ts'
import { client } from './client.ts'
import { record } from './record.ts'
import { TextEq } from './texteq.ts'
import { TextMatch } from './textmatch.ts'

interface Query {
  type: 'TextEqQuery' | 'TextMatchQuery'
  input: string
  rust_json: string
}

const vector: { queries: Query[] } = JSON.parse(
  readFileSync(
    new URL(
      '../../../../golang/encrypt/transcode/testdata/queries.json',
      import.meta.url,
    ),
    'utf8',
  ),
)

test('TypeScript builds the query values that Rust built', async () => {
  const keyset = await testKeyset()
  const users = client(record('users', { email: TextEq }), keyset)
  const profiles = client(record('profiles', { name: TextMatch }), keyset)
  assert.ok(vector.queries.length >= 6)
  for (const query of vector.queries) {
    const built =
      query.type === 'TextEqQuery'
        ? await users.query.email.eq(query.input)
        : await profiles.query.name.matches(query.input)
    assert.ok(built.ok, `${query.type} ${query.input}`)
    assert.equal(JSON.stringify(built.value), query.rust_json)
  }
})

test('a query whose text cuts no token is refused by Stack Encrypt', async () => {
  const profiles = client(record('profiles', { name: TextMatch }), await testKeyset())
  assert.deepEqual(await profiles.query.name.matches(''), { ok: false, failure: 'refused' })
})
