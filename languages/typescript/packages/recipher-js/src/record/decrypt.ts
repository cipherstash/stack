/**
 * Decrypts an encrypted record, an array of encrypted records, or the
 * encrypted values of one field.
 *
 * This module changes an encrypted record's shape into a ciphertext tree:
 * each encrypted field's ciphertext, and each passthrough field's value.
 * It writes no index term, because a term is one-way. stack-encrypt checks
 * the tree against the declaration, decrypts it, and returns the record.
 */
import type * as Native from '../../native'
import { adapter } from '../adapter'
import type { RecipherError } from '../error'
import { settled } from '../native-result'
import { err, ok, type Result } from '../result'
import {
  type CipherTextNode,
  encodeCipherText,
  isUint8Array,
  unsupportedShape,
} from '../tree'
import type { OpenedRecord, OpenedValue, Plain } from '../value-types'
import { andThenAsync, collect, exactly, oneOrMany } from './batch'
import type { DeclaredField } from './declaration'
import { ENCRYPTED_RECORD, inRecord, refusal } from './errors'
import { CIPHERTEXT, PASSTHROUGH } from './outputs'
import { type Checked, fieldCall, recordCall } from './plan'
import type {
  EncryptedRecord,
  EncryptedValue,
  FieldCall,
  RecordCall,
} from './types'

/** A tree's entry for one field: its name, and its one output. */
type Entry = readonly [name: string, node: CipherTextNode]

/** The entry of a field with one output: the node `node`, under `key`. */
function entry(name: string, key: string, node: CipherTextNode): Entry {
  return [name, { kind: 'map', entries: [[key, node]] }]
}

/**
 * Returns a function that makes the tree entry of one field of an
 * encrypted record.
 *
 * The function returns no entry for a field that the record leaves out.
 * It returns none for an encrypted field that is `null`. stack-encrypt
 * then decides. A field with the null mode `sql` decrypts to `null`. Any
 * other field is refused.
 */
function fieldEntry(
  checked: Checked,
  record: EncryptedRecord,
): (field: DeclaredField) => Result<Entry | undefined, RecipherError> {
  return ({ name, passthrough }) => {
    if (
      typeof record !== 'object' ||
      record === null ||
      !Object.hasOwn(record, name)
    ) {
      return ok(undefined)
    }
    const value = record[name]
    if (passthrough) {
      return adapter
        .andThen((native) => settled(native.passthroughFrame(value)))
        .map((frame) =>
          entry(name, PASSTHROUGH, { kind: 'passthrough', frame }),
        )
    }
    if (value === null || value === undefined) {
      return ok(undefined)
    }
    const leaf =
      typeof value === 'object' ? Reflect.get(value, 'ciphertext') : undefined
    return isUint8Array(leaf)
      ? ok(entry(name, CIPHERTEXT, { kind: 'sealed', leaf }))
      : err(
          refusal(
            ENCRYPTED_RECORD,
            'an encrypted field is an object with its `ciphertext`, a Uint8Array',
            checked.name,
            name,
          ),
        )
  }
}

/** Returns a function that makes the tree of one encrypted record. */
function recordNode(
  checked: Checked,
): (record: EncryptedRecord) => Result<CipherTextNode, RecipherError> {
  return (record) =>
    collect(checked.fields.map(fieldEntry(checked, record))).map((entries) => ({
      kind: 'map',
      entries: entries.filter((each) => each !== undefined),
    }))
}

/**
 * The transport bytes of a batch's tree. A property of an encrypted record
 * can be a getter that throws. The exception becomes an `Err`.
 */
function batchTree(
  checked: Checked,
  encrypted: readonly EncryptedRecord[],
): Result<Uint8Array, RecipherError> {
  try {
    return collect(encrypted.map(recordNode(checked))).andThen((elements) =>
      encodeCipherText({ kind: 'sequence', elements }),
    )
  } catch {
    return err(
      refusal(
        ENCRYPTED_RECORD,
        'reading the encrypted record threw an exception',
        checked.name,
      ),
    )
  }
}

/** The key that Node's `util.inspect` and `console.log` call. */
const INSPECT = Symbol.for('nodejs.util.inspect.custom')

/**
 * Returns a function that gives a decrypted record an `inspect` method.
 * The method names the record's fields and hides their values. So
 * `console.log(user)` prints `users { email: [hidden] }`. The method is not
 * enumerable, so a copy, a spread, or `JSON.stringify` of the record
 * leaves it out, and shows the values.
 */
function hidden(checked: Checked): (record: OpenedRecord) => OpenedRecord {
  const shown = `${checked.name} { ${checked.fields
    .map(({ name }) => `${name}: [hidden]`)
    .join(', ')} }`
  return (record) =>
    Object.defineProperty(record, INSPECT, { value: () => shown })
}

/** A native handle that decrypts a record's tree: a cipher or a keyset. */
export interface RecordOpener {
  decryptRecord(
    tree: Uint8Array,
    plan: Native.RecordPlan,
  ): Promise<Native.Result<OpenedRecord | OpenedRecord[]>>
}

/** The records that a batch's tree decrypted to. */
function batchOf(
  opened: OpenedRecord | OpenedRecord[],
): Result<OpenedRecord[], RecipherError> {
  return Array.isArray(opened) ? ok(opened) : err(unsupportedShape())
}

/** Decrypts a batch of encrypted records of `checked`. */
async function open(
  opener: RecordOpener,
  checked: Checked,
  encrypted: readonly EncryptedRecord[],
): Promise<Result<OpenedRecord[], RecipherError>> {
  const opened = await andThenAsync(
    batchTree(checked, encrypted),
    async (tree) => settled(await opener.decryptRecord(tree, checked.plan)),
  )
  return opened
    .andThen(batchOf)
    .andThen(exactly(encrypted.length))
    .mapErr(inRecord(checked.name))
}

/**
 * Decrypts an encrypted record, or an array of them, for `decrypt` with
 * `{ record }`. Every refusal is an `Err`. The promise does not reject.
 */
export function decryptRecords(
  opener: RecordOpener,
  encrypted: EncryptedRecord | readonly EncryptedRecord[],
  options: RecordCall,
): Promise<Result<OpenedRecord | OpenedRecord[], RecipherError>> {
  return andThenAsync(recordCall(options), (checked) =>
    oneOrMany(encrypted, async (batch) =>
      (await open(opener, checked, batch)).map((records) =>
        records.map(hidden(checked)),
      ),
    ),
  )
}

/**
 * Decrypts an encrypted value of one field, or an array of them, for
 * `decrypt` with `{ record, field }`. A value is decrypted as a record of
 * that one field. Every refusal is an `Err`. The promise does not reject.
 */
export function decryptValues(
  opener: RecordOpener,
  encrypted: EncryptedValue | readonly EncryptedValue[],
  options: FieldCall,
): Promise<
  Result<OpenedValue | Plain | (OpenedValue | Plain)[], RecipherError>
> {
  return andThenAsync(fieldCall(options), ({ field, checked }) =>
    oneOrMany(encrypted, async (batch) => {
      const records = batch.map((value) => Object.fromEntries([[field, value]]))
      const opened = await open(opener, checked, records)
      return opened.map((values) => values.map((record) => record[field]))
    }),
  )
}
