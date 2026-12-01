// A spike, not for merging. A record declared as a value: one declaration
// gives the plan, the visitor, and the encrypted type. A developer writes no
// visitor.
import {
  type MapAccess,
  Refuse,
  sealedField,
  unsupported,
  type Visitor,
} from './transcode.ts'

/**
 * What one field is encrypted into. It lists the outputs the plan asks Stack
 * Encrypt for, and gives the visitor that builds `T` from them. An EQL type
 * is a `Target`. So is a custom type that a developer or a library writes.
 */
export interface Target<T> {
  /** The kind of plaintext the field takes, as the plan names it. */
  readonly type: string
  /**
   * The outputs the plan asks for, such as `c` and `eq`. An index with
   * options is an object, such as `{ match: { k: 6 } }`.
   */
  readonly outputs: readonly unknown[]
  /** The visitor for this field of `table`. */
  visitor(table: string, column: string): Visitor<T>
}

/** A field encrypted into its sealed leaf, with no index. */
export function sealed(type: string): Target<Uint8Array> {
  return { type, outputs: ['c'], visitor: () => sealedField }
}

/** The fields of a record, each by its name. */
export type Fields = Readonly<Record<string, Target<unknown>>>

/** The encrypted form of a record: each field as the type its target builds. */
export type Encrypted<F extends Fields> = {
  [K in keyof F]: F[K] extends Target<infer T> ? T : never
}

/** A declared record. */
export interface RecordType<F extends Fields> {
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
  return { plan, visitor: new RecordVisitor(table, fields) }
}
