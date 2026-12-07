/**
 * Records: declarations of a row's fields. Each field is encrypted,
 * encrypted with indexes, or passed through unencrypted.
 *
 * ```ts
 * import { encrypt, kinds, passthrough, record } from '@cipherstash/recipher'
 *
 * export const UserRecord = record('users', {
 *   id: passthrough<bigint>(),
 *   email: encrypt(kinds.string, { index: ['equality'] }),
 *   name: encrypt(kinds.string, { index: ['match'] }),
 *   age: encrypt(kinds.int32, { index: ['equality'], null: 'sealed' }),
 *   notes: encrypt(kinds.string, { null: 'sql' }),
 * })
 * ```
 *
 * A call takes the row first, and the declaration in its options:
 * `keyset.encrypt(user, { record: UserRecord })` and
 * `cipher.decrypt(stored, { record: UserRecord })`. One field of a row adds
 * its name: `{ record: UserRecord, field: 'email' }`.
 *
 * A declaration is a plain, frozen object:
 * `{ type: 'record', name, fields }`, with a declaration for each field.
 *
 * A plan is stack-encrypt's description of how to encrypt each field of a
 * row. This module turns a declaration into a plan object, and the
 * language binding reads it with `RecordPlan.read`. stack-encrypt checks
 * the plan then. The package reads each frozen declaration once, at the
 * first of these events:
 *
 * - a cipher or a keyset uses the declaration;
 * - `Cipher.create({ records })` is called with the declaration;
 * - `checkDeclarations(..)` is called with the declaration.
 *
 * A passthrough field never reaches stack-encrypt. This module copies its
 * value from the row to the stored row, and back.
 *
 * The types are in `record-types.ts`.
 */
import type * as Native from '../native'
import { binding } from './binding'
import { RecipherError } from './error'
import type { Kind } from './kinds'
import { type Outcome, settled } from './outcome'
import type {
  Field,
  Index,
  NullMode,
  PassthroughField,
  RecordDeclaration,
  SealedField,
  SealedOptions,
} from './record-types'
import { err, ok, type Result } from './result'
import {
  type CipherTextNode,
  DefaultVisitor,
  decodeCipherText,
  encodeCipherText,
  isUint8Array,
  type MapReader,
  type SequenceReader,
  unsupportedShape,
} from './tree'

export type {
  CipherOptions,
  Field,
  FieldOptions,
  Index,
  NullMode,
  PassthroughField,
  Plaintext,
  RecordDeclaration,
  RecordOptions,
  SealedField,
  SealedFieldName,
  SealedOptions,
  Stored,
  StoredField,
} from './record-types'

/** An encrypted field of the kind `kind`. */
export function encrypt<
  K extends Kind,
  const I extends readonly Index[] = readonly [],
  N extends NullMode | undefined = undefined,
>(
  // A field says whether it takes a null with its null mode, not its kind,
  // so `nullable(..)` of a kind does not compile here.
  kind: K & { readonly nullable?: never },
  options: SealedOptions<I, N> = {},
  // `NoInfer`: TypeScript reads what a field declares from `options` only.
  // TypeScript never takes it from the type that the caller's code expects.
  // That type names every index and every null mode.
): SealedField<K, NoInfer<I>, NoInfer<N>> {
  const index = Object.freeze([...(options.index ?? [])])
  const field =
    options.null === undefined
      ? { type: 'sealed', kind, index }
      : { type: 'sealed', kind, index, null: options.null }
  // biome-ignore lint/plugin: an empty array is the default `I`, `readonly []`.
  return Object.freeze(field) as unknown as SealedField<K, I, N>
}

/** A field passed through as it is. See `PassthroughField`. */
export function passthrough<T>(): PassthroughField<T> {
  return Object.freeze({ type: 'passthrough' })
}

/**
 * Makes a record named `name`, with `fields`. Each field's context is its
 * field path: the record's name, then the field's name. A context is data
 * that a ciphertext is bound to. The ciphertext decrypts only under the same
 * context.
 */
export function record<
  const Name extends string,
  const F extends { readonly [field: string]: Field },
>(name: Name, fields: F): RecordDeclaration<Name, F> {
  return Object.freeze({
    type: 'record',
    name,
    fields: Object.freeze({ ...fields }),
  })
}

/**
 * Checks declarations with stack-encrypt. The check needs no credentials,
 * and makes no network request. Use it in a test or a continuous
 * integration (CI) step.
 *
 * The `Err` is the first refusal. The error's `record` names the record,
 * and its `field` names the field, where there is one. When the language
 * binding did not load, the `Err` says why.
 */
export function checkDeclarations(
  records: readonly RecordDeclaration[],
): Result<void, RecipherError> {
  if (!Array.isArray(records)) {
    return err(
      new RecipherError({
        code: OPTIONS,
        message: 'the records to check are an array of record declarations',
      }),
    )
  }
  for (const declaration of records) {
    const compiled = compile(declaration)
    if (compiled.isErr()) {
      return err(compiled.error)
    }
  }
  return ok(undefined)
}

/** A declaration that is not one: a field of an unknown type, say. */
export const DECLARATION = 'recipher_js::declaration'
/** Options of a record call that are not `{ record }` or `{ record, field }`. */
export const OPTIONS = 'recipher_js::options'
/** A row that does not fit its record. */
export const ROW = 'recipher_js::row'
/** A stored row that does not fit its record. */
export const STORED_ROW = 'recipher_js::stored_row'

/** The output key of each index in stack-encrypt's plan and tree. */
const INDEX_KEYS: Readonly<Record<string, string>> = Object.freeze({
  equality: 'eq',
  match: 'match',
  ore: 'ore',
  ope: 'ope',
})

/** The stored field's name for each output key of stack-encrypt's tree. */
const STORED_NAMES: ReadonlyMap<string, string> = new Map([
  ['c', 'ciphertext'],
  ['eq', 'equality'],
  ['match', 'match'],
  ['ore', 'ore'],
  ['ope', 'ope'],
])

/** A declaration as this module reads it once, with its plans. */
interface Compiled {
  readonly name: string
  /** Every field's name, in the declaration's order. */
  readonly order: readonly string[]
  /** Each encrypted field's null mode, by name. */
  readonly sealed: ReadonlyMap<string, NullMode | undefined>
  /** The passthrough fields' names. */
  readonly passthrough: ReadonlySet<string>
  /** Each encrypted field's entry in a plan, by name. */
  readonly entries: ReadonlyMap<string, object>
  /** The plan of a whole row. */
  readonly plan: Native.RecordPlan
  /** The plan of each encrypted field alone, made at its first use. */
  readonly fieldPlans: Map<string, Result<Native.RecordPlan, RecipherError>>
}

/**
 * The compiled form of each frozen declaration. A declaration that is not
 * frozen could change after it is read, so it is read again at each call.
 */
const compiledDeclarations = new WeakMap<
  object,
  Result<Compiled, RecipherError>
>()

/** `error`, naming `record` as the record at fault if it names none. */
function inRecord(error: RecipherError, record: string): RecipherError {
  if (error.record !== undefined) {
    return error
  }
  return new RecipherError({
    code: error.code,
    message: error.message,
    severity: error.severity,
    fields: { ...error.fields },
    causes: [...error.causes],
    record,
    ...(error.help === undefined ? {} : { help: error.help }),
    ...(error.url === undefined ? {} : { url: error.url }),
    ...(error.field === undefined ? {} : { field: error.field }),
  })
}

/** An error of this module, naming the record and the field. */
function refusal(
  code: string,
  message: string,
  record?: string,
  field?: string,
): RecipherError {
  return new RecipherError({
    code,
    message,
    ...(record === undefined ? {} : { record }),
    ...(field === undefined ? {} : { field }),
  })
}

/**
 * True when `value` is a frozen object with no getters or setters. Every
 * read of such an object gives the same value.
 */
function fixed(value: unknown): value is object {
  return (
    typeof value === 'object' &&
    value !== null &&
    Object.isFrozen(value) &&
    Object.values(Object.getOwnPropertyDescriptors(value)).every(
      (property) => 'value' in property,
    )
  )
}

/**
 * True when the declaration, and every object the package reads in it, is
 * fixed. Only then can the plan read from it be cached.
 */
function deeplyFrozen(declaration: object, fields: object): boolean {
  if (!fixed(declaration) || !fixed(fields)) {
    return false
  }
  return Object.values(fields).every((field: unknown) => {
    if (!fixed(field)) {
      return false
    }
    const index: unknown = Reflect.get(field, 'index')
    const kind: unknown = Reflect.get(field, 'kind')
    return (
      (index === undefined || fixed(index)) &&
      (kind === undefined || fixed(kind))
    )
  })
}

/** Reads `declaration` and its plan, from the cache when it is frozen. */
function compile(declaration: unknown): Result<Compiled, RecipherError> {
  if (binding.isErr()) {
    return err(binding.error)
  }
  if (typeof declaration === 'object' && declaration !== null) {
    const cached = compiledDeclarations.get(declaration)
    if (cached !== undefined) {
      return cached
    }
  }
  let compiled: Result<Compiled, RecipherError>
  let frozen = false
  try {
    const read = readDeclaration(declaration)
    if (read.isErr()) {
      return err(read.error)
    }
    const { name, fields, order, sealed, passthrough, entries } = read.value
    frozen = deeplyFrozen(declaration as object, fields)
    compiled = readPlan(Object.fromEntries(entries), name).map((plan) => ({
      name,
      order,
      sealed,
      passthrough,
      entries,
      plan,
      fieldPlans: new Map(),
    }))
  } catch {
    // A getter on the declaration threw.
    return err(
      refusal(DECLARATION, 'reading the record declaration threw an exception'),
    )
  }
  if (frozen) {
    compiledDeclarations.set(declaration as object, compiled)
  }
  return compiled
}

/** The binding's plan of `plan`, a plan object of the record `name`. */
function readPlan(
  plan: object,
  name: string,
): Result<Native.RecordPlan, RecipherError> {
  if (binding.isErr()) {
    return err(binding.error)
  }
  return settled(binding.value.RecordPlan.read(plan)).mapErr((error) =>
    inRecord(error, name),
  )
}

/** The plan of the encrypted field `field` alone. */
function fieldPlan(
  compiled: Compiled,
  field: string,
): Result<Native.RecordPlan, RecipherError> {
  let plan = compiled.fieldPlans.get(field)
  if (plan === undefined) {
    plan = readPlan({ [field]: compiled.entries.get(field) }, compiled.name)
    compiled.fieldPlans.set(field, plan)
  }
  return plan
}

/** What `readDeclaration` finds in a declaration. */
interface Declaration {
  readonly name: string
  readonly fields: object
  readonly order: readonly string[]
  readonly sealed: ReadonlyMap<string, NullMode | undefined>
  readonly passthrough: ReadonlySet<string>
  readonly entries: ReadonlyMap<string, object>
}

/**
 * Field names that a plain object reads from its prototype, or that set
 * it. The value bridge refuses them too.
 */
const PROTOTYPE_NAMES: ReadonlySet<string> = new Set([
  '__proto__',
  'constructor',
  'prototype',
])

/**
 * Reads a declaration: its name, and each field's declaration. Checks only
 * what this module needs to read the declaration. stack-encrypt checks the
 * rest when the binding reads the plan.
 */
function readDeclaration(
  declaration: unknown,
): Result<Declaration, RecipherError> {
  if (
    typeof declaration !== 'object' ||
    declaration === null ||
    Reflect.get(declaration, 'type') !== 'record'
  ) {
    return err(
      refusal(
        DECLARATION,
        "a record declaration is an object made by `record(..)`, with `type: 'record'`",
      ),
    )
  }
  const name: unknown = Reflect.get(declaration, 'name')
  if (typeof name !== 'string') {
    return err(refusal(DECLARATION, "a record's name is a string"))
  }
  const fields: unknown = Reflect.get(declaration, 'fields')
  if (typeof fields !== 'object' || fields === null || Array.isArray(fields)) {
    return err(
      refusal(
        DECLARATION,
        "a record's fields are an object of field declarations",
        name,
      ),
    )
  }
  const order = Object.keys(fields)
  const sealed = new Map<string, NullMode | undefined>()
  const passthrough = new Set<string>()
  const entries = new Map<string, object>()
  for (const field of order) {
    if (PROTOTYPE_NAMES.has(field)) {
      return err(
        refusal(
          DECLARATION,
          'a field is not named `__proto__`, `constructor` or `prototype`',
          name,
          field,
        ),
      )
    }
    const declared: unknown = Reflect.get(fields, field)
    const type =
      typeof declared === 'object' && declared !== null
        ? Reflect.get(declared, 'type')
        : undefined
    if (type === 'passthrough') {
      passthrough.add(field)
      continue
    }
    if (type !== 'sealed') {
      return err(
        refusal(
          DECLARATION,
          'a field is declared with `encrypt(..)` or `passthrough()`',
          name,
          field,
        ),
      )
    }
    const entry = sealedEntry(declared as object, name, field)
    if (entry.isErr()) {
      return err(entry.error)
    }
    sealed.set(field, entry.value.null)
    entries.set(field, entry.value.entry)
  }
  return ok({ name, fields, order, sealed, passthrough, entries })
}

/** The plan entry of an encrypted field, and its null mode. */
function sealedEntry(
  declared: object,
  name: string,
  field: string,
): Result<{ entry: object; null: NullMode | undefined }, RecipherError> {
  const kind: unknown = Reflect.get(declared, 'kind')
  const kindName =
    typeof kind === 'object' && kind !== null
      ? Reflect.get(kind, 'name')
      : undefined
  if (typeof kindName !== 'string' || Reflect.get(kind as object, 'nullable')) {
    return err(
      refusal(
        DECLARATION,
        "a field's kind is one of `kinds`, and not `nullable(..)`",
        name,
        field,
      ),
    )
  }
  const index: unknown = Reflect.get(declared, 'index') ?? []
  if (!Array.isArray(index)) {
    return err(
      refusal(DECLARATION, "a field's indexes are an array", name, field),
    )
  }
  const outputs = ['c']
  for (const each of index) {
    const key = typeof each === 'string' ? INDEX_KEYS[each] : undefined
    if (key === undefined || !Object.hasOwn(INDEX_KEYS, each)) {
      return err(
        refusal(
          DECLARATION,
          "a field's index is 'equality', 'match', 'ore' or 'ope'",
          name,
          field,
        ),
      )
    }
    outputs.push(key)
  }
  const nullMode: unknown = Reflect.get(declared, 'null')
  const entry: Record<string, unknown> = {
    context: [name, field],
    outputs,
    type: kindName,
  }
  if (nullMode !== undefined) {
    entry.null = nullMode
  }
  return ok({ entry, null: nullMode as NullMode | undefined })
}

/** A record call's options, read. */
interface CallOptions {
  readonly compiled: Compiled
  /** The one encrypted field the call is for, when it names one. */
  readonly field: string | undefined
}

/**
 * True when `options` are a record call's: an object with its own `record`.
 * Anything else goes to the call for single values.
 */
export function isRecordCall(options: unknown): boolean {
  try {
    return (
      typeof options === 'object' &&
      options !== null &&
      Object.hasOwn(options, 'record')
    )
  } catch {
    return false
  }
}

/** Reads a record call's options: `{ record }` or `{ record, field }`. */
function readOptions(options: object): Result<CallOptions, RecipherError> {
  let keys: string[]
  let declaration: unknown
  let field: unknown
  try {
    keys = Object.keys(options)
    declaration = Reflect.get(options, 'record')
    field = Object.hasOwn(options, 'field')
      ? Reflect.get(options, 'field')
      : undefined
  } catch {
    return err(refusal(OPTIONS, 'reading the options threw an exception'))
  }
  if (keys.some((key) => key !== 'record' && key !== 'field')) {
    return err(
      refusal(
        OPTIONS,
        'the options of a record call are `{ record }` or `{ record, field }`',
      ),
    )
  }
  const compiled = compile(declaration)
  if (compiled.isErr()) {
    return err(compiled.error)
  }
  const { name, sealed, passthrough } = compiled.value
  if (field === undefined) {
    return ok({ compiled: compiled.value, field: undefined })
  }
  if (typeof field !== 'string' || !sealed.has(field)) {
    const message =
      typeof field === 'string' && passthrough.has(field)
        ? 'the field is passed through, so it has no ciphertext'
        : "the field is not one of the record's encrypted fields"
    return err(
      refusal(
        OPTIONS,
        message,
        name,
        typeof field === 'string' ? field : undefined,
      ),
    )
  }
  return ok({ compiled: compiled.value, field })
}

/** A row read for encryption. */
interface ReadRow {
  /** The encrypted fields the row has, for stack-encrypt. */
  readonly source: Record<string, unknown>
  /** The passthrough fields' values. */
  readonly passthrough: Record<string, unknown>
}

/** A new object with no prototype, so no key reaches `Object.prototype`. */
function bare(): Record<string, unknown> {
  return Object.create(null)
}

/** Reads a row of `compiled` for encryption. */
function readRow(
  compiled: Compiled,
  row: unknown,
): Result<ReadRow, RecipherError> {
  const { name, sealed, passthrough } = compiled
  if (typeof row !== 'object' || row === null || Array.isArray(row)) {
    return err(refusal(ROW, 'a row is an object of its fields', name))
  }
  try {
    const source = bare()
    const kept = bare()
    for (const key of Object.keys(row)) {
      if (!sealed.has(key) && !passthrough.has(key)) {
        return err(
          refusal(
            ROW,
            'the row has a field the record does not declare',
            name,
            key,
          ),
        )
      }
    }
    for (const field of sealed.keys()) {
      if (Object.hasOwn(row, field)) {
        source[field] = Reflect.get(row, field)
      }
    }
    for (const field of passthrough) {
      if (!Object.hasOwn(row, field)) {
        return err(
          refusal(ROW, 'the row has no value for the field', name, field),
        )
      }
      kept[field] = Reflect.get(row, field)
    }
    return ok({ source: { ...source }, passthrough: kept })
  } catch {
    return err(refusal(ROW, 'reading the row threw an exception', name))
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
      const stored = STORED_NAMES.get(key.value)
      if (stored === undefined) {
        return err(unsupportedShape())
      }
      const bytes = entries.nextValue(key.value === 'c' ? LEAF : TERM)
      if (bytes.isErr()) {
        return err(bytes.error)
      }
      field[stored] = bytes.value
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

/** Reads one row of a tree: each field's outputs, by field name. */
class RowOutputs extends DefaultVisitor<Map<string, TreeField>> {
  override map(
    entries: MapReader,
  ): Result<Map<string, TreeField>, RecipherError> {
    const row = new Map<string, TreeField>()
    for (;;) {
      const key = entries.nextKey()
      if (key === undefined) {
        return ok(row)
      }
      if (key.isErr()) {
        return err(key.error)
      }
      const field = entries.nextValue(new FieldOutputs())
      if (field.isErr()) {
        return err(field.error)
      }
      row.set(key.value, field.value)
    }
  }
}

/** Reads a batch's tree: one row for each element. */
class RowsOutputs extends DefaultVisitor<Map<string, TreeField>[]> {
  override sequence(
    elements: SequenceReader,
  ): Result<Map<string, TreeField>[], RecipherError> {
    const rows: Map<string, TreeField>[] = []
    for (;;) {
      const row = elements.next(new RowOutputs())
      if (row === undefined) {
        return ok(rows)
      }
      if (row.isErr()) {
        return err(row.error)
      }
      rows.push(row.value)
    }
  }
}

/** The rows of an encrypted tree, for one row or for a batch. */
function treeRows(
  tree: Uint8Array,
  many: boolean,
): Result<Map<string, TreeField>[], RecipherError> {
  return many
    ? decodeCipherText(tree, new RowsOutputs())
    : decodeCipherText(tree, new RowOutputs()).map((row) => [row])
}

/** A stored field from the tree, or `null` for a SQL null. */
function storedField(
  compiled: Compiled,
  row: Map<string, TreeField>,
  field: string,
): Result<TreeField | null, RecipherError> {
  const outputs = row.get(field)
  if (outputs !== undefined) {
    return ok(outputs)
  }
  return compiled.sealed.get(field) === 'sql'
    ? ok(null)
    : err(unsupportedShape())
}

/**
 * Encrypts a row of a record, an array of rows, or the values of one field,
 * for `keyset.encrypt` with a record's options. Every refusal is an `Err`.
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
  const rows: ReadRow[] = []
  for (const item of items) {
    if (field !== undefined) {
      const source = bare()
      source[field] = item
      rows.push({ source: { ...source }, passthrough: bare() })
      continue
    }
    const row = readRow(compiled, item)
    if (row.isErr()) {
      return err(row.error)
    }
    rows.push(row.value)
  }
  const sources = rows.map((row) => row.source)
  const outcome = await keyset.encryptRecord(
    many ? sources : sources[0],
    plan.value,
  )
  const tree = settled(outcome).mapErr((error) =>
    inRecord(error, compiled.name),
  )
  if (tree.isErr()) {
    return err(tree.error)
  }
  const fromTree = treeRows(tree.value, many)
  if (fromTree.isErr()) {
    return err(inRecord(fromTree.error, compiled.name))
  }
  if (fromTree.value.length !== items.length) {
    return err(inRecord(unsupportedShape(), compiled.name))
  }
  const stored: unknown[] = []
  for (const [i, treeRow] of fromTree.value.entries()) {
    if (field !== undefined) {
      const value = storedField(compiled, treeRow, field)
      if (value.isErr()) {
        return err(value.error)
      }
      stored.push(value.value)
      continue
    }
    const row: Record<string, unknown> = {}
    for (const name of compiled.order) {
      if (compiled.passthrough.has(name)) {
        row[name] = rows[i]?.passthrough[name]
        continue
      }
      const value = storedField(compiled, treeRow, name)
      if (value.isErr()) {
        return err(value.error)
      }
      row[name] = value.value
    }
    stored.push(row)
  }
  return ok(many ? stored : stored[0])
}

/** The tree node of one stored field, or `undefined` for a SQL null. */
function fieldNode(
  compiled: Compiled,
  field: string,
  value: unknown,
): Result<CipherTextNode | undefined, RecipherError> {
  if (value === null || value === undefined) {
    return compiled.sealed.get(field) === 'sql'
      ? ok(undefined)
      : err(
          refusal(
            STORED_ROW,
            'the stored row has no ciphertext for the field',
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
        STORED_ROW,
        'a stored field is an object with its `ciphertext`, a Uint8Array',
        compiled.name,
        field,
      ),
    )
  }
  return ok({ kind: 'map', entries: [['c', { kind: 'sealed', leaf }]] })
}

/** A stored row read for decryption. */
interface ReadStored {
  readonly node: CipherTextNode
  readonly passthrough: Record<string, unknown>
}

/** Reads a stored row of `compiled`, or a stored value of one field. */
function readStored(
  compiled: Compiled,
  stored: unknown,
  field: string | undefined,
): Result<ReadStored, RecipherError> {
  try {
    const entries: [string, CipherTextNode][] = []
    const kept = bare()
    if (field !== undefined) {
      const node = fieldNode(compiled, field, stored)
      if (node.isErr()) {
        return err(node.error)
      }
      if (node.value !== undefined) {
        entries.push([field, node.value])
      }
      return ok({ node: { kind: 'map', entries }, passthrough: kept })
    }
    if (
      typeof stored !== 'object' ||
      stored === null ||
      Array.isArray(stored)
    ) {
      return err(
        refusal(
          STORED_ROW,
          'a stored row is an object of its fields',
          compiled.name,
        ),
      )
    }
    for (const name of compiled.order) {
      const present = Object.hasOwn(stored, name)
      if (compiled.passthrough.has(name)) {
        if (!present) {
          return err(
            refusal(
              STORED_ROW,
              'the stored row has no value for the field',
              compiled.name,
              name,
            ),
          )
        }
        kept[name] = Reflect.get(stored, name)
        continue
      }
      const node = fieldNode(
        compiled,
        name,
        present ? Reflect.get(stored, name) : undefined,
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
        STORED_ROW,
        'reading the stored row threw an exception',
        compiled.name,
      ),
    )
  }
}

/** The key that Node's `util.inspect` and `console.log` call. */
const INSPECT = Symbol.for('nodejs.util.inspect.custom')

/**
 * Gives a decrypted row an `inspect` method that names its fields and hides
 * their values. So `console.log(row)` prints `users { email: [hidden] }`.
 * The method is not enumerable, so a copy, a spread, or `JSON.stringify`
 * of the row leaves it out, and shows the values.
 */
function hidden(row: object, compiled: Compiled): object {
  const shown = `${compiled.name} { ${compiled.order
    .map((name) => `${name}: [hidden]`)
    .join(', ')} }`
  Object.defineProperty(row, INSPECT, { value: () => shown })
  return row
}

/** A native handle that decrypts a record's tree: a cipher or a keyset. */
interface RecordOpener {
  decryptRecord(
    tree: unknown,
    plan: Native.RecordPlan,
  ): Promise<Outcome<unknown>>
}

/**
 * Decrypts a stored row of a record, an array of stored rows, or stored
 * values of one field, for `decrypt` with a record's options. Every refusal
 * is an `Err`. The promise does not reject.
 */
export async function decryptRecord(
  opener: RecordOpener,
  stored: unknown,
  options: object,
): Promise<Result<unknown, RecipherError>> {
  const read = readOptions(options)
  if (read.isErr()) {
    return err(read.error)
  }
  const { compiled, field } = read.value
  const many = Array.isArray(stored)
  const items: readonly unknown[] = many ? stored : [stored]
  if (items.length === 0) {
    return ok([])
  }
  const plan =
    field === undefined ? ok(compiled.plan) : fieldPlan(compiled, field)
  if (plan.isErr()) {
    return err(plan.error)
  }
  const rows: ReadStored[] = []
  for (const item of items) {
    const row = readStored(compiled, item, field)
    if (row.isErr()) {
      return err(row.error)
    }
    rows.push(row.value)
  }
  const nodes = rows.map((row) => row.node)
  const tree = encodeCipherText(
    many ? { kind: 'sequence', elements: nodes } : (nodes[0] as CipherTextNode),
  )
  if (tree.isErr()) {
    return err(tree.error)
  }
  const outcome = await opener.decryptRecord(tree.value, plan.value)
  const opened = settled(outcome).mapErr((error) =>
    inRecord(error, compiled.name),
  )
  if (opened.isErr()) {
    return err(opened.error)
  }
  const openedRows: readonly unknown[] = many
    ? Array.isArray(opened.value)
      ? opened.value
      : []
    : [opened.value]
  if (openedRows.length !== items.length) {
    return err(inRecord(unsupportedShape(), compiled.name))
  }
  const out: unknown[] = []
  for (const [i, openedRow] of openedRows.entries()) {
    if (typeof openedRow !== 'object' || openedRow === null) {
      return err(inRecord(unsupportedShape(), compiled.name))
    }
    /** A field's opened value, or `null` when the tree had no ciphertext. */
    const openedField = (name: string): unknown =>
      Object.hasOwn(openedRow, name) ? Reflect.get(openedRow, name) : null
    if (field !== undefined) {
      out.push(openedField(field))
      continue
    }
    const row: Record<string, unknown> = {}
    for (const name of compiled.order) {
      row[name] = compiled.passthrough.has(name)
        ? rows[i]?.passthrough[name]
        : openedField(name)
    }
    out.push(hidden(row, compiled))
  }
  return ok(many ? out : out[0])
}

/**
 * Checks `options.records` for `Cipher.create`, before it looks for
 * credentials. Options that are not `{ records }` are an `Err` with the code
 * `recipher_js::options`.
 */
export function checkCipherOptions(
  options: unknown,
): Result<void, RecipherError> {
  if (options === undefined) {
    return ok(undefined)
  }
  let records: unknown
  try {
    if (
      typeof options !== 'object' ||
      options === null ||
      Object.keys(options).some((key) => key !== 'records')
    ) {
      return err(
        refusal(OPTIONS, 'the options of `Cipher.create` are `{ records }`'),
      )
    }
    records = Reflect.get(options, 'records')
  } catch {
    return err(refusal(OPTIONS, 'reading the options threw an exception'))
  }
  return records === undefined
    ? ok(undefined)
    : checkDeclarations(records as readonly RecordDeclaration[])
}
