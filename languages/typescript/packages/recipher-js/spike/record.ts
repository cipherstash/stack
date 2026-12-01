// A spike, not for merging. A record declared as a value: one declaration
// gives the plan, the visitor, and the encrypted type. A developer writes
// no visitor.
import {
  type MapAccess,
  Refuse,
  sealedField,
  unsupported,
  type Visitor,
} from './transcode.ts'
import type { Declared, Kind, ReadAs } from '../src/kinds.ts'

/**
 * A query one type answers. Its visitor builds the query value `Q` from
 * the tree Stack Encrypt returns for the query, as a target's visitor
 * builds an encrypted value. A query can be one term or a large structure:
 * the visitor reads whatever shape the tree has.
 */
export interface QueryTarget<Q> {
  visitor(table: string, column: string): Visitor<Q>
}

/** The queries a type answers, each by its operator's name. */
export type Queries = Readonly<Record<string, QueryTarget<unknown>>>

/**
 * What one field is encrypted into. `T` is the encrypted type. `In` is the
 * plaintext a caller may pass, and `Out` is the plaintext a caller reads
 * back: for a 64-bit integer, `number | bigint` goes in and `bigint` comes
 * out. `Q` is the queries the type answers. An EQL type is a `Target`. So
 * is a custom type that a developer or a library writes.
 */
export interface Target<T, In = unknown, Q extends Queries = Queries, Out = In> {
  /** The kind of plaintext the field takes, as the plan names it. */
  readonly type: string
  /**
   * The outputs the plan asks for, such as `c` and `eq`. An index with
   * options is an object, such as `{ match: { k: 6 } }`.
   */
  readonly outputs: readonly unknown[]
  /** The visitor that builds `T` for this field of `table`. */
  visitor(table: string, column: string): Visitor<T>
  /** The sealed leaf of `value`, to hand back for decryption. */
  leaf(value: T): Uint8Array | undefined
  /** The queries this type answers. */
  readonly queries: Q
  /** Carries `In` and `Out` for the compiler. It is never set. */
  readonly plaintext?: { in: In; out: Out }
}

/**
 * A field encrypted into its sealed leaf, with no index and no query. The
 * kind is a value, such as `kinds.string`: the plan needs its name at run
 * time, and the compiler reads the plaintext types from it.
 */
export function sealed<K extends Kind>(
  kind: K,
): Target<Uint8Array, Declared<K>, Record<never, never>, ReadAs<K>> {
  return {
    type: kind.name,
    outputs: ['c'],
    visitor: () => sealedField,
    leaf: (value) => value,
    queries: {},
  }
}

/** The fields of a record, each by its name. */
export type Fields = Readonly<Record<string, Target<unknown>>>

// The fields of a declared record, or the fields themselves.
type FieldsOf<R> = R extends { readonly fields: infer F extends Fields }
  ? F
  : R extends Fields
    ? R
    : never

/**
 * The encrypted form of a record: each field as the type its target builds.
 * Takes the declared record: `Encrypted<typeof Profile>`.
 */
export type Encrypted<R> = {
  [K in keyof FieldsOf<R>]: FieldsOf<R>[K] extends Target<infer T, infer _I, infer _Q, infer _O>
    ? T
    : never
}

/** The plaintext a caller passes to encrypt a record. */
export type Plain<R> = {
  [K in keyof FieldsOf<R>]: FieldsOf<R>[K] extends Target<infer _T, infer In, infer _Q, infer _O>
    ? In
    : never
}

/** The plaintext a caller reads back from a decrypted record. */
export type Opened<R> = {
  [K in keyof FieldsOf<R>]: FieldsOf<R>[K] extends Target<infer _T, infer _I, infer _Q, infer Out>
    ? Out
    : never
}

/** A declared record. */
export interface RecordType<F extends Fields> {
  readonly table: string
  readonly fields: F
  /** The plan to send to Stack Encrypt. */
  readonly plan: Record<string, unknown>
  /** Builds the encrypted record from one record of a ciphertext tree. */
  readonly visitor: Visitor<Encrypted<F>>
}

class RecordVisitor<F extends Fields> extends Refuse<Encrypted<F>> {
  readonly #table: string
  readonly #fields: F

  constructor(table: string, fields: F) {
    super()
    this.#table = table
    this.#fields = fields
  }

  override map(entries: MapAccess): Encrypted<F> {
    const out: Record<string, unknown> = {}
    for (let name = entries.nextKey(); name !== undefined; name = entries.nextKey()) {
      const target = Object.hasOwn(this.#fields, name) ? this.#fields[name] : undefined
      if (target === undefined) return unsupported()
      out[name] = entries.nextValue(target.visitor(this.#table, name))
    }
    // Every declared field must be there.
    for (const name of Object.keys(this.#fields)) {
      if (!Object.hasOwn(out, name)) return unsupported()
    }
    return out as Encrypted<F>
  }
}

/**
 * Declares a record of `table`. The result carries the plan and the
 * visitor, and `Encrypted<F>` is the type of an encrypted record.
 */
export function record<F extends Fields>(table: string, fields: F): RecordBuilder<F>
/** Starts a record of `table` with no fields. Add each with `.field(..)`. */
export function record(table: string): RecordBuilder<Record<never, never>>
export function record(table: string, fields: Fields = {}): unknown {
  return declare(table, fields)
}

function declare(table: string, fields: Fields): unknown {
  const plan: Record<string, unknown> = {}
  for (const [name, target] of Object.entries(fields)) {
    plan[name] = {
      context: [table, name],
      outputs: [...target.outputs],
      type: target.type,
    }
  }
  return {
    table,
    fields,
    plan,
    visitor: new RecordVisitor(table, fields),
    field: (name: string, target: Target<unknown>) =>
      declare(table, { ...fields, [name]: target }),
  }
}

/**
 * A declared record that can take another field. Each `.field(..)` returns
 * a new record whose type has the field, so the compiler knows the record
 * at every step. A name that is already a field is refused by the compiler.
 */
export interface RecordBuilder<F extends Fields> extends RecordType<F> {
  field<N extends string, T extends Target<unknown>>(
    name: N extends keyof F ? never : N,
    target: T,
  ): RecordBuilder<F & Readonly<Record<N, T>>>
}
