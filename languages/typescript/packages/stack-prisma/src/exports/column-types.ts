/**
 * TypeScript contract factories for cipherstash-encrypted columns.
 *
 * ## v3: one factory per exposed domain
 *
 * Each factory matches one constructor in PSL (Prisma Schema Language). The
 * PSL constructors take no arguments and have names of the form
 * `cipherstash.<Stem><Suffix>()`, such as `cipherstash.TextSearch()`.
 * `../contract-authoring` registers them.
 *
 * Each factory returns the domain's concrete descriptor: a static codec id
 * and a static `{ castAs, capabilities }` typeParams block. The column's
 * `public.eql_v3_*` type follows from the codec. The PSL constructor lowers
 * to an identical descriptor. So a contract authored in PSL and one
 * authored in TypeScript emit byte-identical `contract.json`.
 *
 * A factory has no options, because the choice of factory fixes the
 * capability set. For example, `textSearch` and `text` are two capability
 * sets.
 */

// `stripDomainSchema` is adapter-seam surface (`adapter-kit`), same import
// route as the Drizzle and Supabase adapters; `types` and the column union
// stay on the public authoring entry.
import { stripDomainSchema } from '@cipherstash/stack/adapter-kit'
import type { AnyEncryptedV3Column } from '@cipherstash/stack/eql/v3'
import { types } from '@cipherstash/stack/eql/v3'
import { toV3CodecId, type V3CastAs } from '../v3/catalog'

// ---------------------------------------------------------------------------
// v3 factories (derived from the concrete stack columns)
// ---------------------------------------------------------------------------

/**
 * Per-column literal inference via the getters, NOT `EncryptedV3Column<infer D>`:
 * the stack's bundled `.d.ts` drops the private `definition` field's type, so
 * inferring through the class widens to the constraint. The getters' declared
 * return types survive d.ts bundling (see
 * `../extension-metadata/constants-v3.ts` for the full rationale).
 */
type EqlTypeFromGetter<C> = C extends { getEqlType(): infer T extends string }
  ? T
  : never
type CapabilitiesFromGetter<C> = C extends { getQueryCapabilities(): infer T }
  ? T
  : never

type StripPublic<T extends string> = T extends `public.${infer D}` ? D : never

/**
 * An authoring descriptor that keeps literal types, generic over the
 * concrete stack column `C`. `codecId` and `capabilities` have the domain's
 * literal types, not `string` and `unknown`. So the factories of two domains
 * are not assignable to each other. The typing is based on this rule
 * (design: "Type Discipline").
 *
 * `castAs` is the one field the stack widens (`build(): ColumnSchema`). The
 * widening does no harm, because `codecId` already distinguishes every
 * domain. The type-level tests in `test/v3/column-types.test-d.ts` check
 * these types.
 */
export interface V3ColumnDescriptor<C extends AnyEncryptedV3Column> {
  readonly codecId: `cipherstash/eql-v3/${StripPublic<EqlTypeFromGetter<C>>}@1`
  readonly typeParams: {
    readonly castAs: V3CastAs
    readonly capabilities: CapabilitiesFromGetter<C>
  }
}

/**
 * Build one authoring factory from a concrete stack `types.*` factory. VALUES
 * are read from the column (`getEqlType` / `getQueryCapabilities` / `build`) —
 * nothing is hardcoded — and the codec id goes through the catalog's
 * `toV3CodecId` (registry key VERBATIM, never a name transform), while the
 * literal TYPES flow from `C`. The factory set is a typed 1:1 mirror of the
 * exposed catalog domains, which is how "derive from the catalog" and
 * "distinct static type per domain" coexist: TypeScript cannot hand distinct
 * static types to values pulled from a runtime record, so each factory names
 * its stack factory. Drift is caught by the 1:1 runtime test in
 * `test/column-types.test.ts` (exposed factory set === catalog minus
 * `*_ord_ore`) and the catalog drift tests.
 */
function v3Authored<C extends AnyEncryptedV3Column>(
  make: (name: string) => C,
): () => V3ColumnDescriptor<C> {
  const probe = make('__probe__')
  const codecId = toV3CodecId(stripDomainSchema(probe.getEqlType()))
  // Narrowing assertion, mirrors ../v3/catalog.ts: `build()` widens
  // `cast_as` in the bundled d.ts; the value is the domain's literal.
  const castAs = probe.build().cast_as as V3CastAs
  const capabilities = probe.getQueryCapabilities()
  // A FRESH descriptor per invocation: descriptors flow into caller-owned
  // contract structures, so a shared instance would let one caller's
  // mutation alter every later contract (call-order-dependent output).
  return () =>
    ({
      codecId,
      typeParams: {
        castAs,
        capabilities: { ...capabilities },
      },
      // Narrowing assertion: runtime strings are the literals the getters
      // declare; `toV3CodecId` returns `string` by signature.
    }) as V3ColumnDescriptor<C>
}

// Each factory has a DISTINCT return type (V3ColumnDescriptor<EncryptedXColumn>);
// `bigIntOrd()` is not assignable to `text()` and vice-versa.
// Note the stack factory names: bigint is `types.Bigint*` (not `BigInt*`).
// text family
export const text = v3Authored(types.Text)
export const textEq = v3Authored(types.TextEq)
export const textOrd = v3Authored(types.TextOrd)
export const textMatch = v3Authored(types.TextMatch)
export const textSearch = v3Authored(types.TextSearch)
// integer
export const integer = v3Authored(types.Integer)
export const integerEq = v3Authored(types.IntegerEq)
export const integerOrd = v3Authored(types.IntegerOrd)
// smallint
export const smallint = v3Authored(types.Smallint)
export const smallintEq = v3Authored(types.SmallintEq)
export const smallintOrd = v3Authored(types.SmallintOrd)
// bigint
export const bigInt = v3Authored(types.Bigint)
export const bigIntEq = v3Authored(types.BigintEq)
export const bigIntOrd = v3Authored(types.BigintOrd)
// numeric
export const numeric = v3Authored(types.Numeric)
export const numericEq = v3Authored(types.NumericEq)
export const numericOrd = v3Authored(types.NumericOrd)
// real
export const real = v3Authored(types.Real)
export const realEq = v3Authored(types.RealEq)
export const realOrd = v3Authored(types.RealOrd)
// double
export const double = v3Authored(types.Double)
export const doubleEq = v3Authored(types.DoubleEq)
export const doubleOrd = v3Authored(types.DoubleOrd)
// date
export const date = v3Authored(types.Date)
export const dateEq = v3Authored(types.DateEq)
export const dateOrd = v3Authored(types.DateOrd)
// timestamp
export const timestamp = v3Authored(types.Timestamp)
export const timestampEq = v3Authored(types.TimestampEq)
export const timestampOrd = v3Authored(types.TimestampOrd)
// boolean (storage-only)
export const boolean = v3Authored(types.Boolean)
// json (encrypted JSONB, ste_vec containment)
export const json = v3Authored(types.Json)
