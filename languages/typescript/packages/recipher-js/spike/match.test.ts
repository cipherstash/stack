// A spike, not for merging. The match term is the first term a type must
// decode. Needs the native build: see `napi.test.ts`.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { test } from 'node:test'
import { type Encrypted, record } from './record.ts'
import { leafOf } from './texteq.ts'
import { TextMatch } from './textmatch.ts'
import { decode, encode, seq } from './transcode.ts'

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
  spikeEncryptRecords(plan: string, records: string): Promise<Ok | Err>
  spikeDecryptRecords(plan: string, tree: Uint8Array): Promise<Ok | Err>
}

const addon = createRequire(import.meta.url)('./recipher.node')
addon.installResult({ Ok, Err, RecipherError })

function value<T>(result: Ok | Err): T {
  if (result instanceof Err) assert.fail(JSON.stringify(result.error))
  return result.value as T
}

// All a developer writes.
const fields = { name: TextMatch }
const Profile = record('profiles', fields)
type EncryptedProfile = Encrypted<typeof fields>

const vector: { names: string[]; tree_hex: string; rows_json: string[] } = JSON.parse(
  readFileSync(
    new URL(
      '../../../../golang/encrypt/transcode/testdata/name_tree.json',
      import.meta.url,
    ),
    'utf8',
  ),
)

test('the recorded tree decodes to the TextMatch values the Go binding built', () => {
  const tree = new Uint8Array(Buffer.from(vector.tree_hex, 'hex'))
  const decoded = decode(tree, seq(Profile.visitor))
  assert.ok(decoded.ok)
  assert.deepEqual(
    decoded.value.map((row) => JSON.stringify(row.name)),
    vector.rows_json,
  )
})

test('a TextMatch built across napi has the filter the Go binding built', async () => {
  // The Go binding's hermetic tests use this seed.
  const seed = Buffer.from('encrypt round-trip tests seed v1')
  const cipher = value<{ defaultKeyset(): Keyset }>(await addon.createTesting(seed))
  const keyset = cipher.defaultKeyset()
  const plan = JSON.stringify(Profile.plan)
  const records = vector.names.map((name) => ({ name }))

  const tree = value<Uint8Array>(
    await keyset.spikeEncryptRecords(plan, JSON.stringify(records)),
  )
  const decoded = decode(tree, seq(Profile.visitor))
  assert.ok(decoded.ok)
  const rows: EncryptedProfile[] = decoded.value

  rows.forEach((row, i) => {
    const fromGo = JSON.parse(vector.rows_json[i] ?? '')
    assert.deepEqual(row.name.bf, fromGo.bf)
    assert.equal(JSON.stringify({ ...row.name, c: fromGo.c }), vector.rows_json[i])
  })

  const sealed = encode({
    seq: rows.map((row) => ({
      map: { name: { map: { c: { leaf: leafOf(row.name) ?? assert.fail() } } } },
    })),
  })
  const opened = value<string>(await keyset.spikeDecryptRecords(plan, sealed))
  assert.deepEqual(JSON.parse(opened), records)
})

test('text that cuts no token is refused by the type', async () => {
  const seed = Buffer.from('encrypt round-trip tests seed v1')
  const cipher = value<{ defaultKeyset(): Keyset }>(await addon.createTesting(seed))
  const tree = value<Uint8Array>(
    await cipher
      .defaultKeyset()
      .spikeEncryptRecords(JSON.stringify(Profile.plan), JSON.stringify([{ name: '' }])),
  )
  assert.deepEqual(decode(tree, seq(Profile.visitor)), {
    ok: false,
    failure: 'unsupported_shape',
  })
})
