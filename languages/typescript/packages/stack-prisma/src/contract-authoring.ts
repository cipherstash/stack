/**
 * This module defines what the cipherstash extension adds to contract
 * authoring.
 *
 * ## v3: one concrete constructor per exposed domain
 *
 * Every exposed v3 domain gets exactly one constructor in PSL (Prisma
 * Schema Language), and the constructor takes no arguments. Authoring
 * does not expose the `*_ord_ore` variants, so the exposed domains are the
 * catalog without them. Each constructor is derived from one entry of
 * `EXPOSED_DOMAIN_ENTRIES`. For example, `cipherstash.TextSearch` gives:
 *
 *   - the codec `cipherstash/eql-v3/eql_v3_text_search@1`
 *   - a static `typeParams: { castAs, capabilities }`
 *
 * The column's SQL type, `public.eql_v3_text_search`, follows from the
 * codec's data type (see `./extension-metadata/data-types`).
 *
 * A constructor has no options, because the choice of constructor fixes the
 * capability set. The constructor name comes from the bare domain by a
 * fixed rule: remove the `eql_v3_` prefix, then write the rest in
 * PascalCase as `<Stem><Suffix>`. For example, `eql_v3_bigint_ord` becomes
 * `BigIntOrd`. The codec id keeps the registry key unchanged. No naming
 * rule is applied to it.
 *
 * ### Static typeParams
 *
 * `AuthoringStorageTypeTemplate.typeParams` is
 * `Record<string, AuthoringTemplateValue>`. `AuthoringTemplateValue` allows
 * plain literals, arrays, and nested plain objects, as well as
 * `AuthoringArgRef` nodes. `resolveAuthoringTemplateValue` walks every
 * level of an object and returns each leaf unchanged, unless the leaf is
 * `{ kind: 'arg' }`. So the static `{ castAs, capabilities }` block below
 * lowers to itself. No `{ kind: 'literal' }` wrapper exists or is needed.
 *
 * The same descriptors lower a PSL field-type expression and the matching
 * TypeScript factory (see `./exports/column-types`). Both lower to an
 * identical `ColumnTypeDescriptor`. So a contract authored in PSL and one
 * authored in TypeScript emit byte-identical `contract.json`.
 */

import type { QueryCapabilities } from '@cipherstash/stack/eql/v3'
import type {
  AuthoringTypeConstructorDescriptor,
  AuthoringTypeNamespace,
} from '@prisma/orm-framework/components/authoring'
import { EXPOSED_DOMAIN_ENTRIES, type V3DomainMeta } from './v3/catalog'

// The stem of a bare domain maps to a JS-friendly display label; the suffix
// after the first `_` names the capability tier. `bigint` deliberately renders
// as `BigInt` (capital I) while `smallint` stays `Smallint` — this table is the
// single source for both PSL (`TextSearch`) and TS (`textSearch`) names.
const STEM_LABEL: Record<string, string> = {
  text: 'Text',
  integer: 'Integer',
  smallint: 'Smallint',
  bigint: 'BigInt',
  numeric: 'Numeric',
  real: 'Real',
  double: 'Double',
  date: 'Date',
  timestamp: 'Timestamp',
  boolean: 'Boolean',
  json: 'Json',
}
const SUFFIX_LABEL: Record<string, string> = {
  '': '',
  eq: 'Eq',
  ord: 'Ord',
  match: 'Match',
  search: 'Search',
}

const EQL_V3_DOMAIN_PREFIX = 'eql_v3_'

function coreName(bareDomain: string): string {
  // Every GA domain is `eql_v3_`-prefixed; a bare domain without it means the
  // registry drifted under us — fail loudly rather than emit a wrong name.
  if (!bareDomain.startsWith(EQL_V3_DOMAIN_PREFIX)) {
    throw new Error(
      `contract-authoring: exposed domain "${bareDomain}" lacks the "${EQL_V3_DOMAIN_PREFIX}" prefix — registry drift.`,
    )
  }
  const core = bareDomain.slice(EQL_V3_DOMAIN_PREFIX.length)
  // EQL names the searchable JSON storage domain `json_search`, while the
  // public Stack/Prisma factory remains the capability-complete `Json` type.
  // Preserve that stable authoring API across the SQL-domain rename.
  if (core === 'json_search') return 'Json'
  const i = core.indexOf('_')
  const stem = i === -1 ? core : core.slice(0, i)
  const suffix = i === -1 ? '' : core.slice(i + 1)
  const stemLabel = STEM_LABEL[stem]
  const suffixLabel = SUFFIX_LABEL[suffix]
  if (stemLabel === undefined || suffixLabel === undefined) {
    throw new Error(
      `contract-authoring: cannot name exposed domain "${bareDomain}" — extend STEM_LABEL/SUFFIX_LABEL.`,
    )
  }
  return `${stemLabel}${suffixLabel}`
}

/**
 * `eql_v3_text_search` → `TextSearch`, `eql_v3_bigint_ord` → `BigIntOrd`.
 *
 * The `cipherstash.` PSL namespace already disambiguates, so the constructor
 * names drop the `Encrypted` prefix to line up with the stack / Drizzle
 * `types.*` catalog (`types.TextSearch`, `types.BigintOrd`, …). The runtime
 * envelope classes (`EncryptedString`, `EncryptedBoolean`, …) are a separate
 * surface and keep their names.
 */
export function v3PascalName(bareDomain: string): string {
  return coreName(bareDomain)
}
/**
 * `eql_v3_text_search` → `textSearch`, `eql_v3_bigint_ord` → `bigIntOrd`.
 *
 * Kept in lockstep with {@link v3PascalName} — the camelCase TS-authoring
 * factory name is the PSL constructor name with a lowercased first letter
 * (a property test enforces the two agree modulo first-letter case).
 */
export function v3CamelName(bareDomain: string): string {
  const core = coreName(bareDomain)
  return `${core.charAt(0).toLowerCase()}${core.slice(1)}`
}

/**
 * Re-shape the catalog's `QueryCapabilities` as an `AuthoringTemplateValue`
 * object. Explicit construction (rather than passing the catalog object
 * through) keeps the optional `searchableJson` slot out of the template when
 * the domain doesn't carry it, so non-JSON domains lower to exactly the three
 * boolean flags.
 */
function capabilitiesTemplate(
  capabilities: QueryCapabilities,
): Record<string, boolean> {
  return {
    equality: capabilities.equality,
    orderAndRange: capabilities.orderAndRange,
    freeTextSearch: capabilities.freeTextSearch,
    ...(capabilities.searchableJson !== undefined
      ? { searchableJson: capabilities.searchableJson }
      : {}),
  }
}

function v3Constructor(
  codecId: string,
  meta: V3DomainMeta,
): AuthoringTypeConstructorDescriptor {
  return {
    kind: 'typeConstructor',
    args: [],
    output: {
      codecId,
      // Static, not `{ kind: 'arg' }`: there are no options — the constructor
      // IS the capability set (see "Static typeParams" in the header).
      typeParams: {
        castAs: meta.castAs,
        capabilities: capabilitiesTemplate(meta.capabilities),
      },
    },
  }
}

const v3Constructors: Record<string, AuthoringTypeConstructorDescriptor> =
  Object.fromEntries(
    EXPOSED_DOMAIN_ENTRIES.map(
      ([codecId, meta]) =>
        [v3PascalName(meta.bareDomain), v3Constructor(codecId, meta)] as const,
    ),
  )

// Dynamic construction loses the literal object type the old
// `as const satisfies` gave this file; the explicit `AuthoringTypeNamespace`
// annotation keeps the shape checked, and the 1:1 test in
// `test/authoring.test.ts` enforces the derived constructor set at runtime.
export const cipherstashAuthoringTypes: AuthoringTypeNamespace = {
  cipherstash: {
    ...v3Constructors,
  },
}
