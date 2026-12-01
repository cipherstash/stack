// A spike, not for merging. A query value is not built from a ciphertext
// tree. Stack Encrypt answers a query with one term's bytes, so these are
// plain functions, with no visitor.
import { filterOf } from './textmatch.ts'

/** The EQL v4 value that finds a `TextEq` by equality. */
export interface TextEqQuery {
  v: 4
  i: { t: string; c: string }
  hm: string
}

/** Builds the query value for a column from an equality term. */
export function textEqQueryOf(table: string, column: string, term: Uint8Array): TextEqQuery {
  return { v: 4, i: { t: table, c: column }, hm: Buffer.from(term).toString('hex') }
}

/** The EQL v4 value that finds a `TextMatch` by its text. */
export interface TextMatchQuery {
  v: 4
  i: { t: string; c: string }
  bf: number[]
}

/**
 * Builds the query value for a column from a match term. The term must be
 * derived under EQL's match options, as the stored filter was.
 */
export function textMatchQueryOf(
  table: string,
  column: string,
  term: Uint8Array,
): TextMatchQuery {
  return { v: 4, i: { t: table, c: column }, bf: filterOf(term) }
}
