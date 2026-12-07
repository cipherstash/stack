/**
 * Decrypts an encrypted record, an array of encrypted records, or the
 * encrypted values of one field.
 *
 * This module writes each field's ciphertext into a ciphertext tree for
 * stack-encrypt. It writes no index term, because a term is one-way. A
 * passthrough field never reaches stack-encrypt: this module copies its
 * value from the encrypted record to the record.
 */
import type * as Native from '../../native'
import type { RecipherError } from '../error'
import { settled } from '../native-result'
import { err, ok, type Result } from '../result'
import {
  type CipherTextNode,
  encodeCipherText,
  isUint8Array,
  unsupportedShape,
} from '../tree'
import { ENCRYPTED_RECORD, inRecord, refusal } from './errors'
import { bare, type Compiled, fieldPlan, readOptions } from './plan'

/** The tree node of one encrypted field, or `undefined` for a SQL null. */
function fieldNode(
  compiled: Compiled,
  field: string,
  value: unknown,
): Result<CipherTextNode | undefined, RecipherError> {
  if (value === null || value === undefined) {
    return compiled.ciphertextFields.get(field) === 'sql'
      ? ok(undefined)
      : err(
          refusal(
            ENCRYPTED_RECORD,
            'the encrypted record has no ciphertext for the field',
            compiled.name,
            field,
          ),
        )
  }
  const leaf =
    typeof value === 'object' && Object.hasOwn(value, 'ciphertext')
      ? Reflect.get(value, 'ciphertext')
      : undefined
  if (!isUint8Array(leaf)) {
    return err(
      refusal(
        ENCRYPTED_RECORD,
        'an encrypted field is an object with its `ciphertext`, a Uint8Array',
        compiled.name,
        field,
      ),
    )
  }
  return ok({ kind: 'map', entries: [['c', { kind: 'sealed', leaf }]] })
}

/** An encrypted record read for decryption. */
interface ReadEncrypted {
  readonly node: CipherTextNode
  readonly passthrough: Record<string, unknown>
}

/** Reads an encrypted record of `compiled`, or an encrypted field. */
function readEncrypted(
  compiled: Compiled,
  encrypted: unknown,
  field: string | undefined,
): Result<ReadEncrypted, RecipherError> {
  try {
    const entries: [string, CipherTextNode][] = []
    const kept = bare()
    if (field !== undefined) {
      const node = fieldNode(compiled, field, encrypted)
      if (node.isErr()) {
        return err(node.error)
      }
      if (node.value !== undefined) {
        entries.push([field, node.value])
      }
      return ok({ node: { kind: 'map', entries }, passthrough: kept })
    }
    if (
      typeof encrypted !== 'object' ||
      encrypted === null ||
      Array.isArray(encrypted)
    ) {
      return err(
        refusal(
          ENCRYPTED_RECORD,
          'an encrypted record is an object of its fields',
          compiled.name,
        ),
      )
    }
    for (const name of compiled.order) {
      const present = Object.hasOwn(encrypted, name)
      if (compiled.passthrough.has(name)) {
        if (!present) {
          return err(
            refusal(
              ENCRYPTED_RECORD,
              'the encrypted record has no value for the field',
              compiled.name,
              name,
            ),
          )
        }
        kept[name] = Reflect.get(encrypted, name)
        continue
      }
      const node = fieldNode(
        compiled,
        name,
        present ? Reflect.get(encrypted, name) : undefined,
      )
      if (node.isErr()) {
        return err(node.error)
      }
      if (node.value !== undefined) {
        entries.push([name, node.value])
      }
    }
    return ok({ node: { kind: 'map', entries }, passthrough: kept })
  } catch {
    return err(
      refusal(
        ENCRYPTED_RECORD,
        'reading the encrypted record threw an exception',
        compiled.name,
      ),
    )
  }
}

/** The key that Node's `util.inspect` and `console.log` call. */
const INSPECT = Symbol.for('nodejs.util.inspect.custom')

/**
 * Gives a decrypted record an `inspect` method that names its fields and
 * hides their values. So `console.log(user)` prints
 * `users { email: [hidden] }`. The method is not enumerable, so a copy, a
 * spread, or `JSON.stringify` of the record leaves it out, and shows the
 * values.
 */
function hidden(record: object, compiled: Compiled): object {
  const shown = `${compiled.name} { ${compiled.order
    .map((name) => `${name}: [hidden]`)
    .join(', ')} }`
  Object.defineProperty(record, INSPECT, { value: () => shown })
  return record
}

/** A native handle that decrypts a record's tree: a cipher or a keyset. */
export interface RecordOpener {
  decryptRecord(
    tree: unknown,
    plan: Native.RecordPlan,
  ): Promise<Native.Result<unknown>>
}

/**
 * Decrypts an encrypted record, an array of them, or the encrypted values
 * of one field, for `decrypt` with a declaration's options. Every refusal
 * is an `Err`. The promise does not reject.
 */
export async function decryptRecord(
  opener: RecordOpener,
  encrypted: unknown,
  options: object,
): Promise<Result<unknown, RecipherError>> {
  const read = readOptions(options)
  if (read.isErr()) {
    return err(read.error)
  }
  const { compiled, field } = read.value
  const many = Array.isArray(encrypted)
  const items: readonly unknown[] = many ? encrypted : [encrypted]
  if (items.length === 0) {
    return ok([])
  }
  const plan =
    field === undefined ? ok(compiled.plan) : fieldPlan(compiled, field)
  if (plan.isErr()) {
    return err(plan.error)
  }
  const records: ReadEncrypted[] = []
  for (const item of items) {
    const record = readEncrypted(compiled, item, field)
    if (record.isErr()) {
      return err(record.error)
    }
    records.push(record.value)
  }
  const nodes = records.map((record) => record.node)
  const tree = encodeCipherText(
    many ? { kind: 'sequence', elements: nodes } : (nodes[0] as CipherTextNode),
  )
  if (tree.isErr()) {
    return err(tree.error)
  }
  const result = await opener.decryptRecord(tree.value, plan.value)
  const opened = settled(result).mapErr((error) =>
    inRecord(error, compiled.name),
  )
  if (opened.isErr()) {
    return err(opened.error)
  }
  const openedRecords: readonly unknown[] = many
    ? Array.isArray(opened.value)
      ? opened.value
      : []
    : [opened.value]
  if (openedRecords.length !== items.length) {
    return err(inRecord(unsupportedShape(), compiled.name))
  }
  const out: unknown[] = []
  for (const [i, openedRecord] of openedRecords.entries()) {
    if (typeof openedRecord !== 'object' || openedRecord === null) {
      return err(inRecord(unsupportedShape(), compiled.name))
    }
    /** A field's opened value, or `null` when the tree had no ciphertext. */
    const openedField = (name: string): unknown =>
      Object.hasOwn(openedRecord, name) ? Reflect.get(openedRecord, name) : null
    if (field !== undefined) {
      out.push(openedField(field))
      continue
    }
    const record: Record<string, unknown> = {}
    for (const name of compiled.order) {
      record[name] = compiled.passthrough.has(name)
        ? records[i]?.passthrough[name]
        : openedField(name)
    }
    out.push(hidden(record, compiled))
  }
  return ok(many ? out : out[0])
}
