// A spike, not for merging. Run it with:
//
//   node --test languages/typescript/packages/recipher-js/spike/
//
// The tree in the vector was returned by the Go binding's guest, and the
// Go spike recorded what it built from it. The TypeScript types must build
// the same bytes from the same tree.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { contact } from './contact.ts'
import { leafOf, textEqOf } from './texteq.ts'
import { decode, type MapAccess, Refuse, seq } from './transcode.ts'

interface Vector {
  tree_hex: string
  rows: { email_json: string; notes_leaf_hex: string }[]
}

const vector: Vector = JSON.parse(
  readFileSync(
    new URL(
      '../../../../golang/encrypt/transcode/testdata/contact_tree.json',
      import.meta.url,
    ),
    'utf8',
  ),
)
const tree = new Uint8Array(Buffer.from(vector.tree_hex, 'hex'))

test('the recorded tree decodes to the values the Go binding built', () => {
  const decoded = decode(tree, seq(contact))
  assert.ok(decoded.ok)
  assert.equal(decoded.value.length, vector.rows.length)
  decoded.value.forEach((row, i) => {
    const want = vector.rows[i]
    assert.equal(JSON.stringify(row.email), want?.email_json)
    assert.equal(Buffer.from(row.notes).toString('hex'), want?.notes_leaf_hex)
    assert.ok((leafOf(row.email)?.length ?? 0) > 0)
  })
})

test('every truncation of the tree is refused, and none throws', () => {
  for (let n = 0; n < tree.length; n++) {
    assert.deepEqual(decode(tree.subarray(0, n), seq(contact)), {
      ok: false,
      failure: 'malformed',
    })
  }
  const longer = new Uint8Array(tree.length + 1)
  longer.set(tree)
  assert.deepEqual(decode(longer, seq(contact)), { ok: false, failure: 'malformed' })
})

test('a type refuses a shape it does not store', () => {
  // The whole batch is a sequence, and TextEq stores one field's map.
  assert.deepEqual(decode(tree, textEqOf('users', 'email')), {
    ok: false,
    failure: 'unsupported_shape',
  })
  // A row is a map of fields, and TextEq stores the outputs of one field.
  assert.deepEqual(decode(tree, seq(textEqOf('users', 'email'))), {
    ok: false,
    failure: 'unsupported_shape',
  })
})

test('entries a visitor does not read are skipped', () => {
  class CountFields extends Refuse<number> {
    override map(fields: MapAccess): number {
      return fields.remaining
    }
  }
  assert.deepEqual(decode(tree, seq(new CountFields())), {
    ok: true,
    value: vector.rows.map(() => 2),
  })
})
