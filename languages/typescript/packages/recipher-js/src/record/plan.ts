/**
 * Plans: stack-encrypt's description of how to encrypt each field of a
 * record. This module turns a declaration into a plan object, and the
 * adapter reads it with `RecordPlan.read`. stack-encrypt checks the plan
 * then.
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
import { adapter } from '../adapter'
import { RecipherError } from '../error'
import { settled } from '../native-result'
import { err, ok, type Result } from '../result'
import { type DeclaredField, readDeclaration } from './declaration'
import { DECLARATION, inRecord, OPTIONS, refusal } from './errors'
import type { FieldCall, RecordCall, RecordDeclaration } from './types'

/**
 * A declaration that stack-encrypt has checked, with its plan. Only this
 * module makes one. So a function that takes a `Checked` has a plan that
 * stack-encrypt accepted.
 */
class Checked {
  /** Stops any other object type-checking as a `Checked`. Never exists at run time. */
  declare private readonly checked: true

  constructor(
    /** The declaration's name. */
    readonly name: string,
    /** Each field, in the declaration's order. */
    readonly fields: readonly DeclaredField[],
    /** stack-encrypt's plan of the fields. */
    readonly plan: Native.RecordPlan,
  ) {}
}

export type { Checked }

/**
 * The checked form of each frozen declaration. A declaration that is not
 * frozen could change after it is read, so it is read again at each call.
 */
const checkedDeclarations = new WeakMap<
  object,
  Result<Checked, RecipherError>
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

/** Reads `declaration` and checks its plan, or takes both from the cache. */
function check(declaration: unknown): Result<Checked, RecipherError> {
  if (adapter.isErr()) {
    return err(adapter.error)
  }
  const native = adapter.value
  if (typeof declaration === 'object' && declaration !== null) {
    const cached = checkedDeclarations.get(declaration)
    if (cached !== undefined) {
      return cached
    }
  }
  let checked: Result<Checked, RecipherError>
  let frozen = false
  try {
    const read = readDeclaration(declaration)
    if (read.isErr()) {
      return err(read.error)
    }
    const { name, fields, declared, plan } = read.value
    frozen = deeplyFrozen(declaration as object, fields)
    checked = settled(native.RecordPlan.read(plan))
      .mapErr(inRecord(name))
      .map((plan) => new Checked(name, declared, plan))
  } catch {
    // A getter on the declaration threw.
    return err(
      refusal(DECLARATION, 'reading the record declaration threw an exception'),
    )
  }
  if (frozen) {
    checkedDeclarations.set(declaration as object, checked)
  }
  return checked
}

/** The one-field forms of each checked declaration, by the field's name. */
const alone = new WeakMap<
  Checked,
  Map<string, Result<Checked, RecipherError>>
>()

/**
 * The checked form of one field of `checked`, alone. A value of the field
 * is then a record of one field, under the same context as in its record.
 */
function fieldOf(
  checked: Checked,
  field: string,
): Result<Checked, RecipherError> {
  const made = alone.get(checked) ?? new Map()
  alone.set(checked, made)
  const cached = made.get(field)
  if (cached !== undefined) {
    return cached
  }
  const one = settled(checked.plan.field(field))
    .mapErr(inRecord(checked.name))
    .map(
      (plan) =>
        new Checked(
          checked.name,
          checked.fields.filter(({ name }) => name === field),
          plan,
        ),
    )
  made.set(field, one)
  return one
}

/**
 * Checks declarations with stack-encrypt. The check needs no credentials,
 * and makes no network request. Use it in a test or a continuous
 * integration (CI) step.
 *
 * The `Err` is the first refusal. The error's `record` names the
 * declaration, and its `field` names the field, where there is one. When the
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
    const compiled = check(declaration)
    if (compiled.isErr()) {
      return err(compiled.error)
    }
  }
  return ok(undefined)
}

/**
 * True when `options` are a record call's: an object with its own `record`.
 * Anything else goes to the call for single values.
 */
export function isRecordCall(
  options: unknown,
): options is RecordCall | FieldCall {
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

/** True when `options` are a record call's that names a field. */
export function isFieldCall(options: unknown): options is FieldCall {
  try {
    return (
      isRecordCall(options) &&
      Object.hasOwn(options, 'field') &&
      options.field !== undefined
    )
  } catch {
    return false
  }
}

/** A record call's options as they were given: the declaration and the field. */
function readOptions(
  options: RecordCall | FieldCall,
): Result<{ declaration: unknown; field: unknown }, RecipherError> {
  try {
    if (
      Object.keys(options).some((key) => key !== 'record' && key !== 'field')
    ) {
      return err(
        refusal(
          OPTIONS,
          'the options of a record call are `{ record }` or `{ record, field }`',
        ),
      )
    }
    return ok({ declaration: options.record, field: options.field })
  } catch {
    return err(refusal(OPTIONS, 'reading the options threw an exception'))
  }
}

/** Reads the options of a call for a whole record: `{ record }`. */
export function recordCall(
  options: RecordCall,
): Result<Checked, RecipherError> {
  return readOptions(options).andThen(({ declaration }) => check(declaration))
}

/** The one field that a field call names, and its checked form. */
export interface CheckedField {
  readonly field: string
  readonly checked: Checked
}

/**
 * Reads the options of a call for one field: `{ record, field }`. The
 * field is one of the declaration's encrypted fields.
 */
export function fieldCall(
  options: FieldCall,
): Result<CheckedField, RecipherError> {
  return readOptions(options).andThen(({ declaration, field }) =>
    check(declaration).andThen((checked) => {
      const declared =
        typeof field === 'string'
          ? checked.fields.find(({ name }) => name === field)
          : undefined
      if (typeof field !== 'string' || declared === undefined) {
        return err(
          refusal(
            OPTIONS,
            "the field is not one of the declaration's encrypted fields",
            checked.name,
            typeof field === 'string' ? field : undefined,
          ),
        )
      }
      if (declared.passthrough) {
        return err(
          refusal(
            OPTIONS,
            'the field is passed through, so it has no ciphertext',
            checked.name,
            field,
          ),
        )
      }
      return fieldOf(checked, field).map((one) => ({ field, checked: one }))
    }),
  )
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
