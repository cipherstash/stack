// A spike, not for merging. A query type builds itself from a tree, with a
// visitor, as an encrypted type does. For these two the tree is a map with
// one term. A query with a larger structure needs a visitor for that
// structure and nothing else.
import { filterOf } from './textmatch.ts'
import { type MapAccess, Refuse, term, unsupported, type Visitor } from './transcode.ts'

// Reads a map with the one key `key`, whose value `read` builds from.
export class OneTerm<Q> extends Refuse<Q> {
  readonly #key: string
  readonly #build: (term: Uint8Array) => Q

  constructor(key: string, build: (term: Uint8Array) => Q) {
    super()
    this.#key = key
    this.#build = build
  }

  override map(entries: MapAccess): Q {
    if (entries.nextKey() !== this.#key) return unsupported()
    const out = this.#build(entries.nextValue(term))
    if (entries.nextKey() !== undefined) return unsupported()
    return out
  }
}

/** The EQL v4 value that finds a `TextEq` by equality. */
export interface TextEqQuery {
  v: 4
  i: { t: string; c: string }
  hm: string
}

/** Builds the equality query value for a column. */
export function textEqQuery(table: string, column: string): Visitor<TextEqQuery> {
  return new OneTerm('eq', (term) => ({
    v: 4,
    i: { t: table, c: column },
    hm: Buffer.from(term).toString('hex'),
  }))
}

/** The EQL v4 value that finds a `TextMatch` by its text. */
export interface TextMatchQuery {
  v: 4
  i: { t: string; c: string }
  bf: number[]
}

/** Builds the match query value for a column. */
export function textMatchQuery(table: string, column: string): Visitor<TextMatchQuery> {
  return new OneTerm('match', (term) => ({
    v: 4,
    i: { t: table, c: column },
    bf: filterOf(term),
  }))
}
