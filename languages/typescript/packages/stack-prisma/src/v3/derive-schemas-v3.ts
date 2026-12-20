/**
 * Derive `@cipherstash/stack/eql/v3` schemas from a Prisma contract.
 *
 * `contract.json` already declares every encrypted column the framework
 * works with. For each column it gives three things:
 *
 *   - the physical table name, after `@map(...)` is applied
 *   - the physical column name
 *   - the v3 codec id (`cipherstash/eql-v3/eql_v3_*@1`)
 *
 * `deriveStackSchemasV3` reads the `storage.namespaces.<ns>.entries.table`
 * envelope. The function returns one v3 `EncryptedTable` for each table
 * that has at least one column with a v3 codec. The result is ready to pass
 * to `Encryption({ schemas })`.
 *
 * The codec id selects the concrete column factory, through the catalog's
 * `V3_FACTORY_BY_CODEC_ID`. That map is a one-to-one pairing of codec ids
 * and `public.*` domains. `typeParams` flags never select the factory,
 * because a v3 domain's capabilities belong to the domain. An author cannot
 * set them for each column.
 *
 * The derived column keeps its concrete class (`EncryptedTextSearchColumn`,
 * `EncryptedIntegerOrdColumn`, …). So the exact domain is still available
 * to override validation (`assertV3SchemasAgree`).
 */

import {
  type AnyEncryptedV3Column,
  type AnyV3Table,
  encryptedTable,
} from '@cipherstash/stack/eql/v3'

import { isCipherstashV3CodecId } from '../extension-metadata/constants-v3'
import { V3_FACTORY_BY_CODEC_ID } from './catalog'

interface V3ColumnView {
  readonly codecId?: string | null
  readonly typeParams?: unknown
}

interface V3TableView {
  readonly columns?: Readonly<Record<string, V3ColumnView>>
}

/**
 * The part of `contract.json` that this derivation reads: the
 * `storage.namespaces.<ns>.entries.table` envelope. The shape is declared
 * here instead of importing the framework type. That way the derivation
 * imports nothing from `@prisma/orm-*`. A caller can also pass it a raw
 * JSON-typed import.
 */
export interface V3ContractShape {
  readonly storage?: {
    readonly namespaces?: Readonly<
      Record<
        string,
        {
          readonly entries?: {
            readonly table?: Readonly<Record<string, V3TableView>>
          }
        }
      >
    >
  }
}

function contractTables(
  contractJson: V3ContractShape,
): Record<string, V3TableView> {
  const namespaces = contractJson.storage?.namespaces
  if (!namespaces) return {}
  const tables: Record<string, V3TableView> = {}
  for (const namespace of Object.values(namespaces)) {
    Object.assign(tables, namespace.entries?.table)
  }
  return tables
}

/** One contract column, flattened out of the namespace envelope. */
export interface V3ContractColumnEntry {
  readonly tableName: string
  readonly columnName: string
  readonly codecId: string | undefined
}

/**
 * Flatten every contract column across all namespaces/tables. Shared by
 * {@link deriveStackSchemasV3} and `cipherstashFromStack`'s
 * v2-codec-id scan (a v3 client is v3-only; foreign cipherstash codec
 * ids are a hard error there).
 */
export function v3ContractColumnEntries(
  contractJson: V3ContractShape,
): V3ContractColumnEntry[] {
  const entries: V3ContractColumnEntry[] = []
  for (const [tableName, table] of Object.entries(
    contractTables(contractJson),
  )) {
    for (const [columnName, column] of Object.entries(table.columns ?? {})) {
      entries.push({
        tableName,
        columnName,
        codecId: column.codecId ?? undefined,
      })
    }
  }
  return entries
}

/**
 * Derive an array of v3 `EncryptedTable` builders from a Prisma contract.
 * Returns an empty array when the contract has no v3 cipherstash columns.
 * `Encryption({ schemas })` requires a non-empty array, so callers must
 * still pass it at least one table.
 */
export function deriveStackSchemasV3(
  contractJson: V3ContractShape,
): ReadonlyArray<AnyV3Table> {
  const result: AnyV3Table[] = []

  for (const [tableName, table] of Object.entries(
    contractTables(contractJson),
  )) {
    const columns: Record<string, AnyEncryptedV3Column> = {}
    for (const [columnName, column] of Object.entries(table.columns ?? {})) {
      const codecId = column.codecId
      if (codecId == null || !isCipherstashV3CodecId(codecId)) continue

      const factory = V3_FACTORY_BY_CODEC_ID.get(codecId)
      if (!factory) {
        throw new Error(
          `deriveStackSchemasV3: column "${tableName}"."${columnName}" has v3 codec id "${codecId}" ` +
            'but it maps to no eql/v3 factory. ' +
            'Re-emit the contract with a current @cipherstash/stack-prisma.',
        )
      }
      columns[columnName] = factory(columnName)
    }

    if (Object.keys(columns).length === 0) continue
    result.push(encryptedTable(tableName, columns))
  }

  return result
}
