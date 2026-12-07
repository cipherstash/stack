/**
 * Plans: stack-encrypt's description of how to encrypt each field of a
 * record. This module turns a declaration into a plan object, and the
 * language adapter reads it with `RecordPlan.read`. stack-encrypt checks
 * the plan then.
 *
 * The package reads each frozen declaration once, at the first of these
 * events:
 *
 * - a cipher or a keyset uses the declaration;
 * - `Cipher.create({ records })` is called with the declaration;
 * - `checkDeclarations(..)` is called with the declaration.
 *
 * This module also reads the options of a record call.
 */
import type * as Native from '../../native'
import { binding } from '../binding'
import { RecipherError } from '../error'
import { settled } from '../native-result'
import { err, ok, type Result } from '../result'
import { readDeclaration } from './declaration'
import { DECLARATION, inRecord, OPTIONS, refusal } from './errors'
import type { NullMode, RecordDeclaration } from './types'

/** A declaration as this module reads it once, with its plans. */
export interface Compiled {
  readonly name: string
  /** Every field's name, in the declaration's order. */
  readonly order: readonly string[]
  /** Each encrypted field's null mode, by name. */
  readonly ciphertextFields: ReadonlyMap<string, NullMode | undefined>
  /** The passthrough fields' names. */
  readonly passthrough: ReadonlySet<string>
  /** Each encrypted field's entry in a plan, by name. */
  readonly entries: ReadonlyMap<string, object>
  /** The plan of a whole record. */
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
    const { name, fields, order, ciphertextFields, passthrough, entries } =
      read.value
    frozen = deeplyFrozen(declaration as object, fields)
    compiled = readPlan(Object.fromEntries(entries), name).map((plan) => ({
      name,
      order,
      ciphertextFields,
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

/** The language adapter's plan of `plan`, a plan object of the declaration `name`. */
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
export function fieldPlan(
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

/**
 * Checks declarations with stack-encrypt. The check needs no credentials,
 * and makes no network request. Use it in a test or a continuous
 * integration (CI) step.
 *
 * The `Err` is the first refusal. The error's `record` names the
 * declaration, and its `field` names the field, where there is one. When the language
 * adapter did not load, the `Err` says why.
 */
export function checkDeclarations(
  declarations: readonly RecordDeclaration[],
): Result<void, RecipherError> {
  if (!Array.isArray(declarations)) {
    return err(
      new RecipherError({
        code: OPTIONS,
        message: 'the declarations to check are an array',
      }),
    )
  }
  for (const declaration of declarations) {
    const compiled = compile(declaration)
    if (compiled.isErr()) {
      return err(compiled.error)
    }
  }
  return ok(undefined)
}

/** A record call's options, read. */
export interface CallOptions {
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
export function readOptions(
  options: object,
): Result<CallOptions, RecipherError> {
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
  const { name, ciphertextFields, passthrough } = compiled.value
  if (field === undefined) {
    return ok({ compiled: compiled.value, field: undefined })
  }
  if (typeof field !== 'string' || !ciphertextFields.has(field)) {
    const message =
      typeof field === 'string' && passthrough.has(field)
        ? 'the field is passed through, so it has no ciphertext'
        : "the field is not one of the declaration's encrypted fields"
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

/** A new object with no prototype, so no key reaches `Object.prototype`. */
export function bare(): Record<string, unknown> {
  return Object.create(null)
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
