// A spike, not for merging. A field type built step by step. Each step
// returns a type that records what the field has, so the compiler knows
// which steps are still allowed and which queries the field answers.
//
// This is for a field that is not an EQL type. An EQL type, such as
// `TextEq`, has fixed indexes and options, so it needs no builder.
import type { Declared, Kind, ReadAs } from '../src/kinds.ts'
import { OneTerm } from './queries.ts'
import type { QueryTarget, Target } from './record.ts'
import { leaf, type MapAccess, Refuse, term, unsupported, type Visitor } from './transcode.ts'

/** The options of a match index. Each is optional. */
export interface MatchOptions {
  tokenizer?: 'standard' | { ngram: number }
  downcase?: boolean
  short_words?: boolean
  k?: number
  m?: number
}

/** What a field has so far. */
interface State {
  eq?: true
  match?: true
}

/** The encrypted form of a field in state `S`. */
export type Indexed<S extends State> = { ciphertext: Uint8Array } & (S extends { eq: true }
  ? { equality: Uint8Array }
  : unknown) &
  (S extends { match: true } ? { match: Uint16Array } : unknown)

type None = Record<never, never>

type QueriesOf<S extends State> = (S extends { eq: true }
  ? { eq: QueryTarget<Uint8Array> }
  : None) &
  (S extends { match: true } ? { matches: QueryTarget<Uint16Array> } : None)

// A kind that has an equality term. A boolean and a JSON document have none.
type HasEquality<K extends Kind> = K['name'] extends 'bool' | 'json' ? false : true

/** The steps still allowed for a field of kind `K` in state `S`. */
type Steps<K extends Kind, S extends State> = (S extends { eq: true }
  ? unknown
  : HasEquality<K> extends true
    ? {
        /** Adds an equality index. The field then answers `eq`. */
        equality(): FieldBuilder<K, S & { eq: true }>
      }
    : unknown) &
  (S extends { match: true }
    ? unknown
    : K['name'] extends 'string'
      ? {
          /** Adds a match index. The field then answers `matches`. */
          match(options?: MatchOptions): FieldBuilder<K, S & { match: true }>
        }
      : unknown)

/** A field type, and the steps that can still be added to it. */
export type FieldBuilder<K extends Kind, S extends State> = Target<
  Indexed<S>,
  Declared<K>,
  QueriesOf<S>,
  ReadAs<K>
> &
  Steps<K, S>

function positions(bytes: Uint8Array): Uint16Array {
  if (bytes.length === 0 || bytes.length % 2 !== 0) unsupported()
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  return Uint16Array.from({ length: bytes.length / 2 }, (_, i) => view.getUint16(i * 2, true))
}

class IndexedVisitor extends Refuse<Record<string, unknown>> {
  readonly #wanted: ReadonlySet<string>
  constructor(wanted: ReadonlySet<string>) {
    super()
    this.#wanted = wanted
  }
  override map(entries: MapAccess): Record<string, unknown> {
    const out: Record<string, unknown> = {}
    for (let key = entries.nextKey(); key !== undefined; key = entries.nextKey()) {
      if (!this.#wanted.has(key) || key in out) return unsupported()
      if (key === 'c') out.ciphertext = entries.nextValue(leaf)
      else if (key === 'eq') out.equality = entries.nextValue(term)
      else out.match = positions(entries.nextValue(term))
    }
    if (Object.keys(out).length !== this.#wanted.size) return unsupported()
    return out
  }
}

function build(kind: Kind, state: State, options?: MatchOptions): unknown {
  const keys = new Set(['c', ...(state.eq ? ['eq'] : []), ...(state.match ? ['match'] : [])])
  const queries: Record<string, QueryTarget<unknown>> = {}
  if (state.eq) queries.eq = { visitor: () => new OneTerm('eq', (bytes) => bytes) }
  if (state.match) queries.matches = { visitor: () => new OneTerm('match', positions) }
  const visitor: Visitor<unknown> = new IndexedVisitor(keys)
  return {
    type: kind.name,
    outputs: [
      'c',
      ...(state.eq ? ['eq'] : []),
      ...(state.match ? [options ? { match: options } : 'match'] : []),
    ],
    visitor: () => visitor,
    leaf: (value: { ciphertext: Uint8Array }) => value.ciphertext,
    queries,
    equality: () => build(kind, { ...state, eq: true }, options),
    match: (matchOptions?: MatchOptions) => build(kind, { ...state, match: true }, matchOptions),
  }
}

/**
 * Starts a field of `kind` that is encrypted and has no index. Add an
 * index with `.equality()` or `.match(..)`.
 */
export function field<K extends Kind>(kind: K): FieldBuilder<K, Record<never, never>> {
  return build(kind, {}) as FieldBuilder<K, Record<never, never>>
}
