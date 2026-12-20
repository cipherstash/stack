/**
 * One-call setup for `@cipherstash/stack-prisma` against the
 * `@cipherstash/stack` client for EQL (Encrypt Query Language) v3.
 * `@cipherstash/stack-prisma` supports only EQL v3, so this is the only
 * `cipherstashFromStack` entry point.
 *
 *   const cipherstash = await cipherstashFromStack({ contractJson })
 *
 *   const db = postgres({
 *     contract: contractFromJson<Contract>(contractJson),
 *     extensions: cipherstash.extensions,
 *     middleware:  cipherstash.middleware,
 *   })
 *
 * A v3 client handles only v3. This release does not support v2 and v3
 * columns in one client. So this function is the wrong entry point for a
 * contract that has a v2 cipherstash codec id. The function throws for such
 * a contract, and does not silently ignore the column.
 *
 * A caller can pass a `schemasV3` array to override the derived schemas.
 * The array can add tables that the contract does not model. For a table
 * the contract does declare, each column must have exactly the same domain
 * as in the contract. For example, `integer_ord` and `integer_ord_ore` are
 * different domains, although both are `cast_as: number`.
 *
 * A difference throws at setup. Otherwise ZeroKMS could create query terms
 * that the installed domain's `CHECK` rejects.
 */

import type { AnyV3Table } from '@cipherstash/stack/eql/v3'
import type { ClientConfig } from '@cipherstash/stack/types'
import { Encryption, type EncryptionClient } from '@cipherstash/stack/v3'
import type {
  SqlMiddleware,
  SqlRuntimeExtensionDescriptor,
} from '@prisma/orm-family-sql/runtime'

import { isCipherstashV3CodecId } from '../extension-metadata/constants-v3'
import { bulkEncryptMiddlewareV3 } from '../v3/bulk-encrypt-v3'
import {
  deriveStackSchemasV3,
  type V3ContractShape,
  v3ContractColumnEntries,
} from '../v3/derive-schemas-v3'
import { assertV3SchemasAgree } from '../v3/from-stack-v3-validate'
import { createCipherstashV3RuntimeDescriptor } from '../v3/runtime-v3'
import { createCipherstashV3Sdk } from '../v3/sdk-adapter-v3'

export interface CipherstashFromStackV3Options {
  /** The contract.json artefact emitted by `prisma contract emit`. */
  readonly contractJson: V3ContractShape

  /**
   * Optional schema override. Use this to add tables the contract does
   * not model. For tables the contract **does** declare, the override
   * must match on column names and EXACT `public.eql_v3_*` domain
   * identity — divergence throws at setup.
   */
  readonly schemasV3?: ReadonlyArray<AnyV3Table>

  /**
   * Pass-through to `Encryption({ config })` (keyset overrides, logging, …).
   *
   * `ClientConfig` no longer carries an `eqlVersion` field — `@cipherstash/stack`
   * always authors EQL v3 — so there is no v2 escape hatch to reach from here.
   * `Encryption()` throws on the mere PRESENCE of the key
   * (`` `config.eqlVersion` has been removed ``), whatever its value — an
   * explicit `undefined` excepted, since the type admits that one and cannot
   * reject it — and whatever the schema set, so a config object carrying a
   * leftover `eqlVersion` fails at setup rather than silently selecting a wire
   * format.
   */
  readonly encryptionConfig?: ClientConfig
}

export interface CipherstashFromStackV3Result {
  /** Ready to spread into `postgres({ extensions })`. */
  readonly extensions: ReadonlyArray<SqlRuntimeExtensionDescriptor<'postgres'>>
  /** Ready to spread into `postgres({ middleware })`. */
  readonly middleware: ReadonlyArray<SqlMiddleware>
  /**
   * The initialised v3 `EncryptionClient` for direct SDK access
   * outside the ORM path (`encryptModel`, `encryptQuery`, …).
   */
  readonly encryptionClient: EncryptionClient<readonly AnyV3Table[]>
}

export async function cipherstashFromStack(
  opts: CipherstashFromStackV3Options,
): Promise<CipherstashFromStackV3Result> {
  const foreignIds = collectNonV3CipherstashCodecIds(opts.contractJson)
  if (foreignIds.length > 0) {
    throw new Error(
      `cipherstashFromStack: contract.json contains non-v3 cipherstash codec ids [${foreignIds.join(', ')}]. ` +
        '`@cipherstash/stack-prisma` is EQL v3 only — author columns with the v3 ' +
        '`cipherstash.*()` constructors and re-emit the contract (`prisma contract emit`).',
    )
  }

  const derived = deriveStackSchemasV3(opts.contractJson)
  if (derived.length === 0) {
    throw new Error(
      'cipherstashFromStack: no v3 cipherstash columns found in contract.json. ' +
        'Declare at least one v3 `cipherstash.*()` column (e.g. `cipherstash.TextSearch()`) in prisma/schema.prisma ' +
        'and re-emit the contract (`prisma contract emit`).',
    )
  }

  const schemas = resolveV3Schemas(derived, opts.schemasV3)

  const encryptionClient = await Encryption({
    schemas,
    ...(opts.encryptionConfig !== undefined
      ? { config: opts.encryptionConfig }
      : {}),
  })

  const sdk = createCipherstashV3Sdk(encryptionClient, schemas)

  return {
    extensions: [createCipherstashV3RuntimeDescriptor({ sdk })],
    middleware: [bulkEncryptMiddlewareV3(sdk)],
    encryptionClient,
  }
}

/**
 * Every `cipherstash/*` codec id in the contract that is NOT a member
 * of the pinned v3 set — i.e. v2 (or unknown-generation) cipherstash
 * columns, which make the contract the wrong input for the v3 entry
 * point.
 */
function collectNonV3CipherstashCodecIds(
  contractJson: V3ContractShape,
): string[] {
  const ids = new Set<string>()
  for (const { codecId } of v3ContractColumnEntries(contractJson)) {
    if (
      typeof codecId === 'string' &&
      codecId.startsWith('cipherstash/') &&
      !isCipherstashV3CodecId(codecId)
    ) {
      ids.add(codecId)
    }
  }
  return [...ids].sort()
}

/**
 * Validate contract-declared tables against their overrides (exact
 * domain identity) and append override-only tables — same merge
 * semantics as the v2 `resolveSchemas`.
 */
function resolveV3Schemas(
  derived: ReadonlyArray<AnyV3Table>,
  override: ReadonlyArray<AnyV3Table> | undefined,
): ReadonlyArray<AnyV3Table> {
  if (override === undefined || override.length === 0) return derived

  const derivedByName = new Map(derived.map((t) => [t.tableName, t]))
  const overrideByName = new Map(override.map((t) => [t.tableName, t]))

  for (const [tableName, derivedTable] of derivedByName) {
    const overrideTable = overrideByName.get(tableName)
    if (overrideTable === undefined) continue
    assertV3SchemasAgree(derivedTable, overrideTable)
  }

  return [
    ...derived,
    ...override.filter((t) => !derivedByName.has(t.tableName)),
  ]
}
