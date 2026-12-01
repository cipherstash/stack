// A spike, not for merging.
import { type TextEqQuery, textEqQuery } from './queries.ts'
import type { QueryTarget, Target } from './record.ts'
import {
  leaf,
  type MapAccess,
  Refuse,
  term,
  unsupported,
  type Visitor,
} from './transcode.ts'

/**
 * The EQL v4 `text_eq` value, defined in TypeScript. It stands for a type
 * that `eql-codegen` would write from the EQL catalog. Its JSON is the
 * value PostgreSQL stores in a `public.eql_v4_text_eq` column.
 *
 * Rust's `TextEq` builds itself from a ciphertext and an equality term.
 * This type does the same from the ciphertext tree, so Stack Encrypt needs
 * no knowledge of EQL to produce it.
 */
export interface TextEq {
  v: 4
  i: { t: string; c: string }
  c: string
  hm: string
}

// Marks an EQL `c` as a Stack Encrypt sealed leaf.
export const CIPHERTEXT_PREFIX = 'stack-encrypt:1:'

class TextEqVisitor extends Refuse<TextEq> {
  readonly #table: string
  readonly #column: string

  constructor(table: string, column: string) {
    super()
    this.#table = table
    this.#column = column
  }

  override map(entries: MapAccess): TextEq {
    let c: string | undefined
    let hm: string | undefined
    for (let key = entries.nextKey(); key !== undefined; key = entries.nextKey()) {
      if (key === 'c' && c === undefined) {
        c = CIPHERTEXT_PREFIX + Buffer.from(entries.nextValue(leaf)).toString('base64')
      } else if (key === 'eq' && hm === undefined) {
        hm = Buffer.from(entries.nextValue(term)).toString('hex')
      } else {
        // An output the type does not store.
        unsupported()
      }
    }
    if (c === undefined || hm === undefined) return unsupported()
    return { v: 4, i: { t: this.#table, c: this.#column }, c, hm }
  }
}

/**
 * Builds a `TextEq` for a column from one field of a ciphertext tree. The
 * field's plan asks for a ciphertext and an equality term, so the field is
 * a map with the keys `c` and `eq`. The column is not in the tree: the
 * caller knows it from the plan.
 */
export function textEqOf(table: string, column: string): Visitor<TextEq> {
  return new TextEqVisitor(table, column)
}

/**
 * The sealed leaf inside an EQL value's `c`: what the type hands back to
 * Stack Encrypt to decrypt. Returns `undefined` for a `c` from another
 * producer or version.
 */
export function leafOf(value: { c: string }): Uint8Array | undefined {
  if (!value.c.startsWith(CIPHERTEXT_PREFIX)) return undefined
  return new Uint8Array(Buffer.from(value.c.slice(CIPHERTEXT_PREFIX.length), 'base64'))
}

/**
 * `TextEq` as a field's target: the outputs it needs, its visitor, and the
 * query it answers. The name is the type's, so a record is declared as
 * `{ email: TextEq }`.
 */
export const TextEq: Target<TextEq, string, { eq: QueryTarget<TextEqQuery> }> = {
  type: 'string',
  outputs: ['c', 'eq'],
  visitor: textEqOf,
  leaf: leafOf,
  queries: { eq: { visitor: textEqQuery } },
}
