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
 * What one field is encrypted into. `T` is the encrypted type, `In` is the
 * plaintext type, and `Q` is the queries the type answers. An EQL type is
 * a `Target`. So is a custom type that a developer or a library writes.
 */
export interface Target<T, In = unknown, Q extends Queries = Queries> {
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
  /** Carries `In` for the compiler. It is never set. */
  readonly plaintext?: In
}

/** A field encrypted into its sealed leaf, with no index and no query. */
export function sealed<In>(type: string): Target<Uint8Array, In, Record<never, never>> {
  return {
    type,
    outputs: ['c'],
    visitor: () => sealedField,
    leaf: (value) => value,
    queries: {},
  }
}

/** The fields of a record, each by its name. */
export type Fields = Readonly<Record<string, Target<unknown>>>

/** The encrypted form of a record: each field as the type its target builds. */
export type Encrypted<F extends Fields> = {
  [K in keyof F]: F[K] extends Target<infer T, infer _In, infer _Q> ? T : never
}

/** The plaintext form of a record: each field as the type its target takes. */
export type Plain<F extends Fields> = {
  [K in keyof F]: F[K] extends Target<infer _T, infer In, infer _Q> ? In : never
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
export function record<F extends Fields>(table: string, fields: F): RecordType<F> {
  const plan: Record<string, unknown> = {}
  for (const [name, target] of Object.entries(fields)) {
    plan[name] = {
      context: [table, name],
      outputs: [...target.outputs],
      type: target.type,
    }
  }
  return { table, fields, plan, visitor: new RecordVisitor(table, fields) }
}
