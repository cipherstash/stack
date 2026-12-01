// A spike, not for merging. A record declared as a value builds the same
// encrypted records as the hand-written visitor, and gives the same plan.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { contact } from './contact.ts'
import { record, sealed, type Encrypted } from './record.ts'
import { kinds } from '../src/kinds.ts'
import { TextEq } from './texteq.ts'
import { decode, seq } from './transcode.ts'

// All a developer writes for a custom type.
const fields = { email: TextEq, notes: sealed(kinds.string) }
const Contact = record('users', fields)
type EncryptedContact = Encrypted<typeof fields>

const vector: { tree_hex: string } = JSON.parse(
  readFileSync(
    new URL(
      '../../../../golang/encrypt/transcode/testdata/contact_tree.json',
      import.meta.url,
    ),
    'utf8',
  ),
)
const tree = new Uint8Array(Buffer.from(vector.tree_hex, 'hex'))

test('a declared record decodes as the hand-written visitor does', () => {
  const declared = decode(tree, seq(Contact.visitor))
  const byHand = decode(tree, seq(contact))
  assert.ok(declared.ok)
  assert.deepEqual(declared, byHand)

  // The compiler knows each field's encrypted type from the declaration.
  const first: EncryptedContact | undefined = declared.value[0]
  const email: TextEq | undefined = first?.email
  const notes: Uint8Array | undefined = first?.notes
  assert.equal(email?.i.c, 'email')
  assert.ok((notes?.length ?? 0) > 0)
})

test('the declaration gives the plan', () => {
  assert.deepEqual(Contact.plan, {
    email: { context: ['users', 'email'], outputs: ['c', 'eq'], type: 'string' },
    notes: { context: ['users', 'notes'], outputs: ['c'], type: 'string' },
  })
})

test('a record refuses a field it does not declare, and a missing one', () => {
  const fewer = record('users', { email: TextEq })
  assert.deepEqual(decode(tree, seq(fewer.visitor)), {
    ok: false,
    failure: 'unsupported_shape',
  })
  const more = record('users', { ...fields, phone: sealed(kinds.string) })
  assert.deepEqual(decode(tree, seq(more.visitor)), {
    ok: false,
    failure: 'unsupported_shape',
  })
})
