/**
 * Records through the adapter: the adapter's `encryptRecord`
 * returns a ciphertext tree, the TypeScript reader reads it, and its
 * `decryptRecord` takes it back. These tests call the adapter's
 * handles with plan objects written by hand. `record.adapter.test.ts` tests
 * the package's record calls.
 */
import { describe, expect, it } from 'vitest'
import type * as Native from '../../native'
import { adapter } from '../adapter'
import type { RecipherError } from '../error'
import { settled } from '../native-result'
import { err, ok, type Result } from '../result'
import {
  type CipherTextNode,
  DefaultVisitor,
  decodeCipherText,
  encodeCipherText,
  type MapReader,
  type SequenceReader,
  type Visitor,
} from '../tree'
import type { OpenedRecord, RecordFields } from '../value-types'

/** The test cipher's handle, made with the default test seed. */
async function testHandle(): Promise<Native.Cipher> {
  const seed = new Uint8Array(32).fill(0x2a)
  return settled(await adapter.unwrap().createTesting(seed)).unwrap()
}

/** The adapter's plan handle of a plan object. */
const planOf = (plan: object): Native.RecordPlan =>
  settled(adapter.unwrap().RecordPlan.read(plan)).unwrap()

/**
 * The adapter's two record calls, with their native results as
 * `Result`s.
 */
const calls = (cipher: Native.Cipher) => ({
  encryptRecord: async (
    record: RecordFields | readonly RecordFields[],
    plan: object,
  ): Promise<Result<Uint8Array, RecipherError>> =>
    settled(await cipher.defaultKeyset().encryptRecord(record, planOf(plan))),
  decryptRecord: async (
    tree: Uint8Array,
    plan: object,
  ): Promise<Result<OpenedRecord | OpenedRecord[], RecipherError>> =>
    settled(await cipher.decryptRecord(tree, planOf(plan))),
})

const plan = {
  age: { context: ['users', 'age'], outputs: ['c', 'eq'], type: 'uint32' },
  name: { context: ['users', 'name'], outputs: ['passthrough'] },
}

/** What a reader finds under one field: its output names, in order. */
class Outputs extends DefaultVisitor<string[]> {
  override map(entries: MapReader) {
    const names: string[] = []
    for (;;) {
      const key = entries.nextKey()
      if (key === undefined) return ok(names)
      if (key.isErr()) return key.map(() => names)
      names.push(key.value)
    }
  }
}

/** The fields of one record, and the outputs under each. */
class Fields extends DefaultVisitor<Record<string, string[]>> {
  override map(entries: MapReader) {
    const fields: Record<string, string[]> = {}
    for (;;) {
      const key = entries.nextKey()
      if (key === undefined) return ok(fields)
      if (key.isErr()) return key.map(() => fields)
      const outputs = entries.nextValue(new Outputs())
      if (outputs.isErr()) return outputs.map(() => fields)
      fields[key.value] = outputs.value
    }
  }
}

/** Reads every node, so the tree can be written back. */
class Whole implements Visitor<CipherTextNode> {
  sealed(leaf: Uint8Array) {
    return ok<CipherTextNode, RecipherError>({ kind: 'sealed', leaf })
  }
  emptySequence(marker: Uint8Array) {
    return ok<CipherTextNode, RecipherError>({ kind: 'emptySequence', marker })
  }
  emptyMap(marker: Uint8Array) {
    return ok<CipherTextNode, RecipherError>({ kind: 'emptyMap', marker })
  }
  passthrough(frame: Uint8Array) {
    return ok<CipherTextNode, RecipherError>({ kind: 'passthrough', frame })
  }
  term(term: Uint8Array) {
    return ok<CipherTextNode, RecipherError>({ kind: 'term', term })
  }
  sequence(elements: SequenceReader): Result<CipherTextNode, RecipherError> {
    const out: CipherTextNode[] = []
    for (;;) {
      const next = elements.next(this)
      if (next === undefined) {
        return ok<CipherTextNode, RecipherError>({
          kind: 'sequence',
          elements: out,
        })
      }
      if (next.isErr()) return next
      out.push(next.value)
    }
  }
  map(entries: MapReader): Result<CipherTextNode, RecipherError> {
    const out: [string, CipherTextNode][] = []
    for (;;) {
      const key = entries.nextKey()
      if (key === undefined) {
        return ok<CipherTextNode, RecipherError>({ kind: 'map', entries: out })
      }
      if (key.isErr()) return err<RecipherError, CipherTextNode>(key.error)
      const value = entries.nextValue(this)
      if (value.isErr()) return value
      out.push([key.value, value.value])
    }
  }
}

class Records extends DefaultVisitor<number> {
  override sequence(elements: SequenceReader) {
    return ok(elements.remaining())
  }
}

describe('a record', () => {
  it('encrypts to a tree that TypeScript reads, and decrypts from it', async () => {
    const cipher = await testHandle()
    const record = { age: 34, name: 'Ada' }
    const tree = (await calls(cipher).encryptRecord(record, plan)).unwrap()
    expect(tree).toBeInstanceOf(Uint8Array)

    const fields = decodeCipherText(tree, new Fields()).unwrap()
    expect(Object.keys(fields).sort()).toEqual(['age', 'name'])
    expect(fields.age).toEqual(['c', 'eq'])
    expect(fields.name).toEqual(['passthrough'])

    const opened = (await calls(cipher).decryptRecord(tree, plan)).unwrap()
    expect(opened).toEqual({ age: 34n, name: 'Ada' })
  })

  it('decrypts a batch that TypeScript read and wrote back', async () => {
    const cipher = await testHandle()
    const records = [
      { age: 1, name: 'a' },
      { age: 2, name: 'b' },
    ]
    const tree = (await calls(cipher).encryptRecord(records, plan)).unwrap()
    expect(decodeCipherText(tree, new Records()).unwrap()).toBe(2)

    const written = encodeCipherText(
      decodeCipherText(tree, new Whole()).unwrap(),
    ).unwrap()
    expect(written).toEqual(tree)
    const opened = (await calls(cipher).decryptRecord(written, plan)).unwrap()
    expect(opened).toEqual([
      { age: 1n, name: 'a' },
      { age: 2n, name: 'b' },
    ])
  })

  it('refuses a number outside the safe range in an integer field', async () => {
    const cipher = await testHandle()
    const wide = {
      id: { context: ['users', 'id'], outputs: ['c'], type: 'uint64' },
    }
    const keyset = calls(cipher)
    // The literal 9007199254740993 is already the number 2^53.
    for (const id of [2 ** 53, -(2 ** 53), 1e17]) {
      const out = await keyset.encryptRecord({ id }, wide)
      expect(out.err()?.code).toBe('stack_encrypt::dynamic_source')
    }
    const safe = await keyset.encryptRecord(
      { id: Number.MAX_SAFE_INTEGER },
      wide,
    )
    expect(safe.isOk()).toBe(true)
    const big = (
      await keyset.encryptRecord({ id: 2n ** 53n + 1n }, wide)
    ).unwrap()
    const opened = (await calls(cipher).decryptRecord(big, wide)).unwrap()
    expect(opened).toEqual({ id: 2n ** 53n + 1n })
  })

  it('refuses bytes that are not one tree, and names no value', async () => {
    const cipher = await testHandle()
    const tree = (
      await calls(cipher).encryptRecord({ age: 34, name: 'Ada' }, plan)
    ).unwrap()
    for (const bad of [
      tree.subarray(0, tree.length - 1),
      Uint8Array.of(0x02),
      'not bytes',
    ]) {
      const out = await calls(cipher).decryptRecord(bad as Uint8Array, plan)
      expect(out.err()?.code).toBe('recipher_js::not_a_tree')
      expect(out.err()?.message).not.toContain('Ada')
    }
  })
})
