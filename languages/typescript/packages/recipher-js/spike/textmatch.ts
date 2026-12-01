// A spike, not for merging.
import { type TextMatchQuery, textMatchQuery } from './queries.ts'
import type { QueryTarget, Target } from './record.ts'
import { CIPHERTEXT_PREFIX, leafOf } from './texteq.ts'
import {
  leaf,
  type MapAccess,
  Refuse,
  term,
  unsupported,
  type Visitor,
} from './transcode.ts'

/**
 * The EQL v4 `text_match` value, defined in TypeScript: a ciphertext and a
 * match filter. Its JSON is the value PostgreSQL stores in a
 * `public.eql_v4_text_match` column.
 *
 * Unlike `TextEq`'s equality term, the match term is decoded, not only
 * written in another encoding: EQL stores the filter as a list of numbers.
 */
export interface TextMatch {
  v: 4
  i: { t: string; c: string }
  c: string
  bf: number[]
}

// Reads a match term as EQL's filter. The term is the filter's set
// positions, each a little-endian `u16`, in ascending order. EQL stores each
// as a `smallint`, so a position above 32767 is refused. Text that cuts no
// token has an empty term and no filter, and is refused too.
export function filterOf(bytes: Uint8Array): number[] {
  if (bytes.length === 0 || bytes.length % 2 !== 0) unsupported()
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  const out: number[] = []
  for (let at = 0; at < bytes.length; at += 2) {
    const position = view.getUint16(at, true)
    if (position > 32767 || position <= (out.at(-1) ?? -1)) unsupported()
    out.push(position)
  }
  return out
}

class TextMatchVisitor extends Refuse<TextMatch> {
  readonly #table: string
  readonly #column: string

  constructor(table: string, column: string) {
    super()
    this.#table = table
    this.#column = column
  }

  override map(entries: MapAccess): TextMatch {
    let c: string | undefined
    let bf: number[] | undefined
    for (let key = entries.nextKey(); key !== undefined; key = entries.nextKey()) {
      if (key === 'c' && c === undefined) {
        c = CIPHERTEXT_PREFIX + Buffer.from(entries.nextValue(leaf)).toString('base64')
      } else if (key === 'match' && bf === undefined) {
        bf = filterOf(entries.nextValue(term))
      } else {
        unsupported()
      }
    }
    if (c === undefined || bf === undefined) return unsupported()
    return { v: 4, i: { t: this.#table, c: this.#column }, c, bf }
  }
}

/** Builds a `TextMatch` for a column from one field of a ciphertext tree. */
export function textMatchOf(table: string, column: string): Visitor<TextMatch> {
  return new TextMatchVisitor(table, column)
}

/**
 * `TextMatch` as a field's target. The match options are EQL's own. They
 * are not in the tree, so the type that reads the filter is the one that
 * asks for it: a filter built under other options matches nothing.
 */
export const TextMatch: Target<TextMatch, string, { matches: QueryTarget<TextMatchQuery> }> = {
  type: 'string',
  outputs: [
    'c',
    {
      match: {
        tokenizer: { ngram: 3 },
        downcase: true,
        short_words: true,
        k: 6,
        m: 2048,
      },
    },
  ],
  visitor: textMatchOf,
  leaf: leafOf,
  queries: { matches: { visitor: textMatchQuery } },
}
