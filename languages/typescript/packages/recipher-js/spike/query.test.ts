// A spike, not for merging. A query value has no ciphertext, so the value a
// TypeScript type builds must equal Rust's in every byte. The vector holds
// the values Rust's EQL types built, under the Go binding's test seed.
// Needs the native build: see `napi.test.ts`.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { test } from 'node:test'
import { textEqQueryOf, textMatchQueryOf } from './queries.ts'
import { record } from './record.ts'
import { TextEq } from './texteq.ts'
import { TextMatch } from './textmatch.ts'

class Ok {
  value: unknown
  constructor(value: unknown) {
    this.value = value
  }
}
class Err {
  error: unknown
  constructor(error: unknown) {
    this.error = error
  }
}
class RecipherError {
  fields: unknown
  constructor(fields: unknown) {
    this.fields = fields
  }
}

interface Keyset {
  spikeQueryTerm(
    plan: string,
    field: string,
    operator: string,
    input: string,
  ): Promise<Ok | Err>
}

const addon = createRequire(import.meta.url)('./recipher.node')
addon.installResult({ Ok, Err, RecipherError })

interface Query {
  type: 'TextEqQuery' | 'TextMatchQuery'
  table: string
  column: string
  operator: string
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

// The same declarations that encrypt the records give the plans to query.
const plans = {
  TextEqQuery: JSON.stringify(record('users', { email: TextEq }).plan),
  TextMatchQuery: JSON.stringify(record('profiles', { name: TextMatch }).plan),
}

async function keyset(): Promise<Keyset> {
  const seed = Buffer.from('encrypt round-trip tests seed v1')
  const cipher = await addon.createTesting(seed)
  assert.ok(cipher instanceof Ok)
  return (cipher.value as { defaultKeyset(): Keyset }).defaultKeyset()
}

test('TypeScript builds the query values that Rust built', async () => {
  const ks = await keyset()
  assert.ok(vector.queries.length >= 6)
  for (const query of vector.queries) {
    const result = await ks.spikeQueryTerm(
      plans[query.type],
      query.column,
      query.operator,
      JSON.stringify(query.input),
    )
    if (result instanceof Err) assert.fail(JSON.stringify(result.error))
    const answer = JSON.parse(result.value as string)
    assert.equal(answer.encoding, 'bytes')
    const term = Uint8Array.from(answer.term)
    const built =
      query.type === 'TextEqQuery'
        ? textEqQueryOf(query.table, query.column, term)
        : textMatchQueryOf(query.table, query.column, term)
    assert.equal(JSON.stringify(built), query.rust_json, `${query.type} ${query.input}`)
  }
})

test('a query whose text cuts no token is refused by Stack Encrypt', async () => {
  const ks = await keyset()
  const result = await ks.spikeQueryTerm(plans.TextMatchQuery, 'name', 'matches', '""')
  assert.ok(result instanceof Err)
})
