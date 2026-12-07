/**
 * Encrypts a record, an array of records, or the values of one field.
 *
 * The record's encrypted fields go to stack-encrypt with the declaration's
 * plan. stack-encrypt returns a ciphertext tree, and this module reads the
 * encrypted record from it. A passthrough field never reaches
 * stack-encrypt: this module copies its value from the record to the
 * encrypted record.
 */
import type * as Native from '../../native'
import type { RecipherError } from '../error'
import { settled } from '../native-result'
import { err, ok, type Result } from '../result'
import {
  DefaultVisitor,
  decodeCipherText,
  type MapReader,
  type SequenceReader,
  unsupportedShape,
} from '../tree'
import type { RecordFields } from '../value-types'
import { inRecord, RECORD, refusal } from './errors'
import { bare, type Compiled, fieldPlan, readOptions } from './plan'

/** The encrypted field's name for each output key of stack-encrypt's tree. */
const ENCRYPTED_NAMES: ReadonlyMap<string, string> = new Map([
  ['c', 'ciphertext'],
  ['eq', 'equality'],
  ['match', 'match'],
  ['ore', 'ore'],
  ['ope', 'ope'],
])

/** A record read for encryption. */
interface ReadRecord {
  /** The encrypted fields the record has, for stack-encrypt. */
  readonly source: Record<string, unknown>
  /** The passthrough fields' values. */
  readonly passthrough: Record<string, unknown>
}

/** Reads a record of `compiled` for encryption. */
function readRecord(
  compiled: Compiled,
  record: unknown,
): Result<ReadRecord, RecipherError> {
  const { name, ciphertextFields, passthrough } = compiled
  if (typeof record !== 'object' || record === null || Array.isArray(record)) {
    return err(refusal(RECORD, 'a record is an object of its fields', name))
  }
  try {
    const source = bare()
    const kept = bare()
    for (const key of Object.keys(record)) {
      if (!ciphertextFields.has(key) && !passthrough.has(key)) {
        return err(
          refusal(
            RECORD,
            'the record has a field that its declaration does not declare',
            name,
            key,
          ),
        )
      }
    }
    for (const field of ciphertextFields.keys()) {
      if (Object.hasOwn(record, field)) {
        source[field] = Reflect.get(record, field)
      }
    }
    for (const field of passthrough) {
      if (!Object.hasOwn(record, field)) {
        return err(
          refusal(RECORD, 'the record has no value for the field', name, field),
        )
      }
      kept[field] = Reflect.get(record, field)
    }
    return ok({ source: { ...source }, passthrough: kept })
  } catch {
    return err(refusal(RECORD, 'reading the record threw an exception', name))
  }
}

/** One field as stack-encrypt's tree has it: each output's bytes. */
type TreeField = Record<string, Uint8Array>

/** Reads one field's outputs: its ciphertext and its terms. */
class FieldOutputs extends DefaultVisitor<TreeField> {
  override map(entries: MapReader): Result<TreeField, RecipherError> {
    const field: TreeField = {}
    for (;;) {
      const key = entries.nextKey()
      if (key === undefined) {
        return ok(field)
      }
      if (key.isErr()) {
        return err(key.error)
      }
      const name = ENCRYPTED_NAMES.get(key.value)
      if (name === undefined) {
        return err(unsupportedShape())
      }
      const bytes = entries.nextValue(key.value === 'c' ? LEAF : TERM)
      if (bytes.isErr()) {
        return err(bytes.error)
      }
      field[name] = bytes.value
    }
  }
}

/** Reads a sealed leaf's bytes. */
class Leaf extends DefaultVisitor<Uint8Array> {
  override sealed(leaf: Uint8Array): Result<Uint8Array, RecipherError> {
    return ok(leaf)
  }
}

/** Reads a term's bytes. */
class Term extends DefaultVisitor<Uint8Array> {
  override term(term: Uint8Array): Result<Uint8Array, RecipherError> {
    return ok(term)
  }
}

const LEAF = new Leaf()
const TERM = new Term()

/** Reads one record of a tree: each field's outputs, by field name. */
class RecordOutputs extends DefaultVisitor<Map<string, TreeField>> {
  override map(
    entries: MapReader,
  ): Result<Map<string, TreeField>, RecipherError> {
    const record = new Map<string, TreeField>()
    for (;;) {
      const key = entries.nextKey()
      if (key === undefined) {
        return ok(record)
      }
      if (key.isErr()) {
        return err(key.error)
      }
      const field = entries.nextValue(new FieldOutputs())
      if (field.isErr()) {
        return err(field.error)
      }
      record.set(key.value, field.value)
    }
  }
}

/** Reads a batch's tree: one record for each element. */
class RecordsOutputs extends DefaultVisitor<Map<string, TreeField>[]> {
  override sequence(
    elements: SequenceReader,
  ): Result<Map<string, TreeField>[], RecipherError> {
    const records: Map<string, TreeField>[] = []
    for (;;) {
      const record = elements.next(new RecordOutputs())
      if (record === undefined) {
        return ok(records)
      }
      if (record.isErr()) {
        return err(record.error)
      }
      records.push(record.value)
    }
  }
}

/** The records of a ciphertext tree, for one record or for a batch. */
function treeRecords(
  tree: Uint8Array,
  many: boolean,
): Result<Map<string, TreeField>[], RecipherError> {
  return many
    ? decodeCipherText(tree, new RecordsOutputs())
    : decodeCipherText(tree, new RecordOutputs()).map((record) => [record])
}

/** An encrypted field from the tree, or `null` for a SQL null. */
function encryptedField(
  compiled: Compiled,
  record: Map<string, TreeField>,
  field: string,
): Result<TreeField | null, RecipherError> {
  const outputs = record.get(field)
  if (outputs !== undefined) {
    return ok(outputs)
  }
  return compiled.ciphertextFields.get(field) === 'sql'
    ? ok(null)
    : err(unsupportedShape())
}

/**
 * Encrypts a record, an array of records, or the values of one field, for
 * `keyset.encrypt` with a declaration's options. Every refusal is an `Err`.
 * The promise does not reject.
 */
export async function encryptRecord(
  keyset: Native.Keyset,
  values: unknown,
  options: object,
): Promise<Result<unknown, RecipherError>> {
  const read = readOptions(options)
  if (read.isErr()) {
    return err(read.error)
  }
  const { compiled, field } = read.value
  const many = Array.isArray(values)
  const items: readonly unknown[] = many ? values : [values]
  if (items.length === 0) {
    return ok([])
  }
  const plan =
    field === undefined ? ok(compiled.plan) : fieldPlan(compiled, field)
  if (plan.isErr()) {
    return err(plan.error)
  }
  const records: ReadRecord[] = []
  for (const item of items) {
    if (field !== undefined) {
      const source = bare()
      source[field] = item
      records.push({ source: { ...source }, passthrough: bare() })
      continue
    }
    const record = readRecord(compiled, item)
    if (record.isErr()) {
      return err(record.error)
    }
    records.push(record.value)
  }
  const sources = records.map((record) => record.source)
  const [first] = sources
  // The overloads let only the values of the declaration's fields reach
  // this call. The adapter checks each value at run time.
  const result = await keyset.encryptRecord(
    (many ? sources : first) as RecordFields | readonly RecordFields[],
    plan.value,
  )
  const tree = settled(result).mapErr((error) => inRecord(error, compiled.name))
  if (tree.isErr()) {
    return err(tree.error)
  }
  const fromTree = treeRecords(tree.value, many)
  if (fromTree.isErr()) {
    return err(inRecord(fromTree.error, compiled.name))
  }
  if (fromTree.value.length !== items.length) {
    return err(inRecord(unsupportedShape(), compiled.name))
  }
  const encrypted: unknown[] = []
  for (const [i, treeRecord] of fromTree.value.entries()) {
    if (field !== undefined) {
      const value = encryptedField(compiled, treeRecord, field)
      if (value.isErr()) {
        return err(value.error)
      }
      encrypted.push(value.value)
      continue
    }
    const out: Record<string, unknown> = {}
    for (const name of compiled.order) {
      if (compiled.passthrough.has(name)) {
        out[name] = records[i]?.passthrough[name]
        continue
      }
      const value = encryptedField(compiled, treeRecord, name)
      if (value.isErr()) {
        return err(value.error)
      }
      out[name] = value.value
    }
    encrypted.push(out)
  }
  return ok(many ? encrypted : encrypted[0])
}
