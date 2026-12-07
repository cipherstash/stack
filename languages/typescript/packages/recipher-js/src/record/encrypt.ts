/**
 * Encrypts a record, an array of records, or the values of one field.
 *
 * stack-encrypt does the work, and makes every check of a record against
 * its declaration. It takes the whole record, with its passthrough fields,
 * and returns a ciphertext tree. This module changes the tree's shape into
 * the encrypted record.
 */
import type * as Native from '../../native'
import { adapter } from '../adapter'
import type { RecipherError } from '../error'
import { settled } from '../native-result'
import { err, ok, type Result } from '../result'
import { decodeCipherText, unsupportedShape, type Visitor } from '../tree'
import type { Encryptable, Plain, RecordFields } from '../value-types'
import {
  andThen,
  mapOf,
  passthrough,
  sealed,
  sequenceOf,
  term,
} from '../visitors'
import { andThenAsync, exactly, oneOrMany } from './batch'
import { inRecord } from './errors'
import { CIPHERTEXT, outputName, PASSTHROUGH } from './outputs'
import { type Checked, fieldCall, recordCall } from './plan'
import type {
  EncryptedOutputs,
  EncryptedRecord,
  EncryptedValue,
  FieldCall,
  RecordCall,
} from './types'

/** The visitor of one output of a field, by the output's key. */
function output(key: string): Visitor<Uint8Array> {
  return key === CIPHERTEXT ? sealed : key === PASSTHROUGH ? passthrough : term
}

/**
 * One field as the tree has it: each output's bytes, by its key. Returns
 * the field as an encrypted record has it. That is a passthrough field's
 * value, or an encrypted field's ciphertext and terms by name.
 */
function fieldValue(
  outputs: ReadonlyMap<string, Uint8Array>,
): Result<EncryptedOutputs | Plain, RecipherError> {
  const frame = outputs.get(PASSTHROUGH)
  if (frame !== undefined) {
    return adapter.andThen((native) => settled(native.passthroughValue(frame)))
  }
  const named = [...outputs].map(([key, bytes]) => [outputName(key), bytes])
  return named.every(([name]) => name !== undefined) && outputs.has(CIPHERTEXT)
    ? ok(Object.fromEntries(named))
    : err(unsupportedShape())
}

/** Reads a batch's tree: each record's fields, by name. */
const RECORDS = sequenceOf(mapOf(() => andThen(mapOf(output), fieldValue)))

/**
 * Returns a function that makes an encrypted record of `checked` from the
 * fields of a tree. A field that the tree leaves out is `null`:
 * stack-encrypt leaves out only a missing value of a field with the null
 * mode `sql`.
 */
function encryptedRecord(
  checked: Checked,
): (fields: ReadonlyMap<string, EncryptedOutputs | Plain>) => EncryptedRecord {
  return (fields) =>
    Object.fromEntries(
      checked.fields.map(({ name }) => [
        name,
        fields.has(name) ? fields.get(name) : null,
      ]),
    )
}

/** Encrypts a batch of records of `checked`, with one key request. */
async function seal(
  keyset: Native.Keyset,
  checked: Checked,
  records: readonly RecordFields[],
): Promise<Result<EncryptedRecord[], RecipherError>> {
  const tree = settled(await keyset.encryptRecord(records, checked.plan))
  return tree
    .andThen((bytes) => decodeCipherText(bytes, RECORDS))
    .andThen(exactly(records.length))
    .map((read) => read.map(encryptedRecord(checked)))
    .mapErr(inRecord(checked.name))
}

/**
 * Encrypts a record, or an array of records, for `keyset.encrypt` with
 * `{ record }`. Every refusal is an `Err`. The promise does not reject.
 */
export function encryptRecords(
  keyset: Native.Keyset,
  records: RecordFields | readonly RecordFields[],
  options: RecordCall,
): Promise<Result<EncryptedRecord | EncryptedRecord[], RecipherError>> {
  return andThenAsync(recordCall(options), (checked) =>
    oneOrMany(records, (batch) => seal(keyset, checked, batch)),
  )
}

/**
 * Encrypts a value of one field, or an array of them, for `keyset.encrypt`
 * with `{ record, field }`. A value is encrypted as a record of that one
 * field. Every refusal is an `Err`. The promise does not reject.
 */
export function encryptValues(
  keyset: Native.Keyset,
  values: Encryptable | readonly Encryptable[],
  options: FieldCall,
): Promise<Result<EncryptedValue | EncryptedValue[], RecipherError>> {
  return andThenAsync(fieldCall(options), ({ field, checked }) =>
    oneOrMany(values, async (batch) => {
      const records = batch.map((value) => Object.fromEntries([[field, value]]))
      const sealed = await seal(keyset, checked, records)
      return sealed.andThen((encrypted) => collectValues(encrypted, field))
    }),
  )
}

/** The encrypted value of `field` in each encrypted record. */
function collectValues(
  encrypted: readonly EncryptedRecord[],
  field: string,
): Result<EncryptedValue[], RecipherError> {
  const values: EncryptedValue[] = []
  for (const record of encrypted) {
    const value = record[field]
    if (!isEncryptedValue(value)) {
      return err(unsupportedShape())
    }
    values.push(value)
  }
  return ok(values)
}

/** True when `value` is an encrypted field, or the `null` of a SQL null. */
export function isEncryptedValue(value: unknown): value is EncryptedValue {
  return (
    value === null ||
    (typeof value === 'object' &&
      Object.hasOwn(value, 'ciphertext') &&
      Reflect.get(value, 'ciphertext') instanceof Uint8Array)
  )
}
