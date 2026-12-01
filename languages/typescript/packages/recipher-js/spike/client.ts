// A spike, not for merging. What a developer calls: a declared record bound
// to a keyset. Every method comes from the declaration, and so does every
// type.
import type {
  Encrypted,
  Fields,
  Opened,
  Plain,
  QueryTarget,
  RecordType,
  Target,
} from './record.ts'
import { type Decoded, decode, encode, type Node, seq, type Visitor } from './transcode.ts'

/** The three test-only calls of the native build. */
export interface SpikeKeyset {
  spikeEncryptRecords(plan: string, records: string): Promise<object>
  spikeDecryptRecords(plan: string, tree: Uint8Array): Promise<object>
  spikeQueryTree(
    plan: string,
    field: string,
    operator: string,
    input: string,
  ): Promise<object>
}

/** A result. The spike's failures are one word each. */
export type Outcome<T> = { ok: true; value: T } | { ok: false; failure: string }

/** The query methods of one field: one for each operator its type answers. */
export type FieldQueries<T> =
  T extends Target<infer _T, infer In, infer Q, infer _O>
    ? {
        [Op in keyof Q]: (
          input: In,
        ) => Promise<Outcome<Q[Op] extends QueryTarget<infer V> ? V : never>>
      }
    : never

/** A declared record, bound to a keyset. */
export interface Client<F extends Fields> {
  /** Encrypts records, with one key request for the batch. */
  encrypt(records: readonly Plain<F>[]): Promise<Outcome<Encrypted<F>[]>>
  /** Decrypts records, with one key request for the batch. */
  decrypt(records: readonly Encrypted<F>[]): Promise<Outcome<Opened<F>[]>>
  /** Builds a query value: `query.<field>.<operator>(input)`. */
  readonly query: { [K in keyof F]: FieldQueries<F[K]> }
}

// The native build resolves to the package's `Ok` or `Err`.
function native<T>(result: object): Outcome<T> {
  if ('value' in result) return { ok: true, value: result.value as T }
  return { ok: false, failure: 'refused' }
}

function read<T>(bytes: Outcome<Uint8Array>, visitor: Visitor<T>): Outcome<T> {
  if (!bytes.ok) return bytes
  const decoded: Decoded<T> = decode(bytes.value, visitor)
  return decoded
}

/** Binds a declared record to a keyset. */
export function client<F extends Fields>(type: RecordType<F>, keyset: SpikeKeyset): Client<F> {
  const plan = JSON.stringify(type.plan)
  const names = Object.keys(type.fields)

  const query: Record<string, Record<string, (input: unknown) => Promise<Outcome<unknown>>>> = {}
  for (const name of names) {
    const methods: (typeof query)[string] = {}
    for (const [operator, target] of Object.entries(type.fields[name]?.queries ?? {})) {
      methods[operator] = async (input) =>
        read(
          native(await keyset.spikeQueryTree(plan, name, operator, JSON.stringify(input))),
          target.visitor(type.table, name),
        )
    }
    query[name] = methods
  }

  return {
    async encrypt(records) {
      const tree = native<Uint8Array>(
        await keyset.spikeEncryptRecords(plan, JSON.stringify(records)),
      )
      return read(tree, seq(type.visitor))
    },
    async decrypt(records) {
      const rows: Node[] = []
      for (const row of records) {
        const fields: Record<string, Node> = {}
        for (const name of names) {
          const leaf = type.fields[name]?.leaf(row[name])
          if (leaf === undefined) return { ok: false, failure: 'unsupported_shape' }
          fields[name] = { map: { c: { leaf } } }
        }
        rows.push({ map: fields })
      }
      const opened = native<string>(
        await keyset.spikeDecryptRecords(plan, encode({ seq: rows })),
      )
      return opened.ok ? { ok: true, value: JSON.parse(opened.value) } : opened
    },
    query: query as Client<F>['query'],
  }
}
