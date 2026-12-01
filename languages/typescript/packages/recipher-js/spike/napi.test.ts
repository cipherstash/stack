// A spike, not for merging. It needs the native build with the `testing`
// feature, copied to `spike/recipher.node`:
//
//   cargo build --features testing -p recipher-js
//   cp target/debug/librecipher_js.dylib spike/recipher.node
//   node --test spike/napi.test.ts
//
// The tree crosses the napi boundary as bytes. TypeScript reads it with a
// visitor, builds the EQL value, and hands a tree back to decrypt.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { test } from 'node:test'
import { contact } from './contact.ts'
import { leafOf } from './texteq.ts'
import { decode, encode, type Node, seq } from './transcode.ts'

// Stand-ins for the package's `Ok`, `Err` and `RecipherError`, which the
// addon builds its results from.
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

// The Go binding's hermetic tests use this seed. Every key is derived from
// the seed and the context, so the two bindings share their keys.
const seed = Buffer.from('encrypt round-trip tests seed v1')

async function keyset(): Promise<Keyset> {
  const cipher = value<{ defaultKeyset(): Keyset }>(await addon.createTesting(seed))
  return cipher.defaultKeyset()
}

// Contact's plan, with no EQL type in it: the email's ciphertext and its
// equality term, and the notes' ciphertext.
const plan = JSON.stringify({
  email: { context: ['users', 'email'], outputs: ['c', 'eq'], type: 'string' },
  notes: { context: ['users', 'notes'], outputs: ['c'], type: 'string' },
})

const contacts = [
  { email: 'bob@example.com', notes: 'likes cats' },
  { email: 'alice@example.com', notes: 'likes dogs' },
  { email: 'bob@example.com', notes: '' },
]

const vector: {
  tree_hex: string
  rows: { email_json: string }[]
} = JSON.parse(
  readFileSync(
    new URL(
      '../../../../golang/encrypt/transcode/testdata/contact_tree.json',
      import.meta.url,
    ),
    'utf8',
  ),
)

test('a TypeScript type builds the EQL value from a tree that crossed napi', async () => {
  const ks = await keyset()
  const tree = value<Uint8Array>(
    await ks.spikeEncryptRecords(plan, JSON.stringify(contacts)),
  )
  const decoded = decode(tree, seq(contact))
  assert.ok(decoded.ok)
  const rows = decoded.value
  assert.equal(rows.length, contacts.length)

  for (const row of rows) {
    assert.deepEqual(Object.keys(row.email), ['v', 'i', 'c', 'hm'])
    assert.equal(row.email.v, 4)
    assert.deepEqual(row.email.i, { t: 'users', c: 'email' })
    assert.ok(row.email.c.startsWith('stack-encrypt:1:'))
    assert.match(row.email.hm, /^[0-9a-f]{64}$/)
  }
  // Equal plaintexts share the equality term and nothing else.
  assert.equal(rows[0]?.email.hm, rows[2]?.email.hm)
  assert.notEqual(rows[0]?.email.hm, rows[1]?.email.hm)
  assert.notEqual(rows[0]?.email.c, rows[2]?.email.c)

  // The Go binding derived the same terms for the same emails, under the
  // same seed. The value it recorded differs from this one in `c` alone.
  rows.forEach((row, i) => {
    const fromGo = JSON.parse(vector.rows[i]?.email_json ?? '')
    assert.equal(row.email.hm, fromGo.hm)
    assert.equal(
      JSON.stringify({ ...row.email, c: fromGo.c }),
      vector.rows[i]?.email_json,
    )
  })

  // The other direction. Each type hands back its sealed leaf, and the
  // tree of leaves crosses to be decrypted.
  const stored: Node = {
    seq: rows.map((row) => ({
      map: {
        email: { map: { c: { leaf: leafOf(row.email) ?? assert.fail() } } },
        notes: { map: { c: { leaf: row.notes } } },
      },
    })),
  }
  const opened = value<string>(await ks.spikeDecryptRecords(plan, encode(stored)))
  assert.deepEqual(JSON.parse(opened), contacts)
})

test('the TypeScript binding decrypts the tree the Go binding recorded', async () => {
  const ks = await keyset()
  const tree = new Uint8Array(Buffer.from(vector.tree_hex, 'hex'))
  const opened = value<string>(await ks.spikeDecryptRecords(plan, tree))
  assert.deepEqual(JSON.parse(opened), contacts)
})

test('a leaf moved to another field does not decrypt', async () => {
  const ks = await keyset()
  const tree = value<Uint8Array>(
    await ks.spikeEncryptRecords(plan, JSON.stringify(contacts.slice(0, 1))),
  )
  const decoded = decode(tree, seq(contact))
  assert.ok(decoded.ok)
  const row = decoded.value[0] ?? assert.fail()
  // The notes' leaf under the email's name, and the email's under notes'.
  const swapped: Node = {
    seq: [
      {
        map: {
          email: { map: { c: { leaf: row.notes } } },
          notes: { map: { c: { leaf: leafOf(row.email) ?? assert.fail() } } },
        },
      },
    ],
  }
  const result = await ks.spikeDecryptRecords(plan, encode(swapped))
  assert.ok(result instanceof Err)
})
