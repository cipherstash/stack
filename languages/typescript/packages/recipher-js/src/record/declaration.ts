/**
 * Record declarations: `record(..)`, and the field declarations
 * `ciphertext(..)` and `passthrough()`. A declaration is plain, frozen data.
 *
 * This module also reads a declaration into the entries of stack-encrypt's
 * plan. It checks only what it needs for that. The language adapter gives
 * the plan to stack-encrypt, and stack-encrypt checks the rest.
 */

import type { RecipherError } from '../error'
import type { Kind } from '../kinds'
import { err, ok, type Result } from '../result'
import { DECLARATION, refusal } from './errors'
import type {
  CiphertextDeclaration,
  CiphertextOptions,
  FieldDeclaration,
  Index,
  NullMode,
  PassthroughDeclaration,
  RecordDeclaration,
} from './types'

/**
 * Declares an encrypted field of the kind `kind`. The options name its
 * indexes and its null mode.
 */
export function ciphertext<
  K extends Kind,
  const I extends readonly Index[] = readonly [],
  N extends NullMode | undefined = undefined,
>(
  // A field says whether it takes a null with its null mode, not its kind,
  // so `nullable(..)` of a kind does not compile here.
  kind: K & { readonly nullable?: never },
  options: CiphertextOptions<I, N> = {},
  // `NoInfer`: TypeScript reads what a field declares from `options` only.
  // TypeScript never takes it from the type that the caller's code expects.
  // That type names every index and every null mode.
): CiphertextDeclaration<K, NoInfer<I>, NoInfer<N>> {
  const index = Object.freeze([...(options.index ?? [])])
  const field =
    options.null === undefined
      ? { type: 'ciphertext', kind, index }
      : { type: 'ciphertext', kind, index, null: options.null }
  // biome-ignore lint/plugin: an empty array is the default `I`, `readonly []`.
  return Object.freeze(field) as unknown as CiphertextDeclaration<K, I, N>
}

/** Declares a field that is kept as it is. See `PassthroughDeclaration`. */
export function passthrough<T>(): PassthroughDeclaration<T> {
  return Object.freeze({ type: 'passthrough' })
}

/**
 * Makes a record declaration named `name`, with `fields`. Each field's
 * context is its field path: the declaration's name, then the field's
 * name. A context is data that a ciphertext is bound to. The ciphertext
 * decrypts only under the same context.
 */
export function record<
  const Name extends string,
  const F extends { readonly [field: string]: FieldDeclaration },
>(name: Name, fields: F): RecordDeclaration<Name, F> {
  return Object.freeze({
    type: 'record',
    name,
    fields: Object.freeze({ ...fields }),
  })
}

/** The output key of each index in stack-encrypt's plan and tree. */
const INDEX_KEYS: Readonly<Record<string, string>> = Object.freeze({
  equality: 'eq',
  match: 'match',
  ore: 'ore',
  ope: 'ope',
})

/** What `readDeclaration` finds in a declaration. */
export interface Declaration {
  readonly name: string
  readonly fields: object
  readonly order: readonly string[]
  readonly ciphertextFields: ReadonlyMap<string, NullMode | undefined>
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
 * rest when the language adapter reads the plan.
 */
export function readDeclaration(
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
    return err(refusal(DECLARATION, "a declaration's name is a string"))
  }
  const fields: unknown = Reflect.get(declaration, 'fields')
  if (typeof fields !== 'object' || fields === null || Array.isArray(fields)) {
    return err(
      refusal(
        DECLARATION,
        "a declaration's fields are an object of field declarations",
        name,
      ),
    )
  }
  const order = Object.keys(fields)
  const ciphertextFields = new Map<string, NullMode | undefined>()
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
    if (type !== 'ciphertext') {
      return err(
        refusal(
          DECLARATION,
          'a field is declared with `ciphertext(..)` or `passthrough()`',
          name,
          field,
        ),
      )
    }
    const entry = ciphertextEntry(declared as object, name, field)
    if (entry.isErr()) {
      return err(entry.error)
    }
    ciphertextFields.set(field, entry.value.null)
    entries.set(field, entry.value.entry)
  }
  return ok({ name, fields, order, ciphertextFields, passthrough, entries })
}

/** The plan entry of an encrypted field, and its null mode. */
function ciphertextEntry(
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
