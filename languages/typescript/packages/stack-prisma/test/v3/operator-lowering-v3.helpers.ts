/**
 * Shared helpers for the `operator-lowering-v3*.test.ts` files.
 *
 *   - **Runtime pack**: the runtime descriptor this package publishes,
 *     `createCipherstashV3RuntimeDescriptor`, not a stand-in.
 *   - **Contract columns**: each v3 column has the data type of its
 *     codec and the `{ castAs, capabilities }` `typeParams` block that
 *     v3 authoring emits. Both come from the catalog, so the fixture
 *     cannot differ from the general availability (GA) domain registry.
 */

import type { SqlOperationEntry } from '@prisma/orm-family-sql/operations'
import {
  type AnyExpression,
  ColumnRef,
  type LoweredParam,
  type OrderByItem,
  ProjectionItem,
  SelectAst,
  TableSource,
} from '@prisma/orm-family-sql/relational-core/ast'
import {
  createExecutionContext,
  createSqlExecutionStack,
  type SqlRuntimeExtensionDescriptor,
} from '@prisma/orm-family-sql/runtime'
import postgresRuntimeAdapter from '@prisma/orm-target-postgres/adapter/runtime'
import postgresRuntimeTarget, {
  PostgresContractSerializer,
} from '@prisma/orm-target-postgres/target/runtime'
import type { PostgresContract } from '@prisma/orm-target-postgres/target/types'
import { vi } from 'vitest'
import type { CipherstashSdk } from '../../src/execution/sdk'
import { v3DataTypeForCodecId } from '../../src/extension-metadata/data-types'
import { V3_DOMAIN_META_BY_CODEC_ID } from '../../src/v3/catalog'
import { cipherstashV3QueryOperations } from '../../src/v3/operators-v3'
import { createCipherstashV3RuntimeDescriptor } from '../../src/v3/runtime-v3'

// Minimal SDK stub. Operator lowering doesn't talk to the SDK — the codec
// captures it lazily for the read-side decrypt path — but the codec
// descriptors require one.
export function emptySdk(): CipherstashSdk {
  return {
    decrypt: vi.fn(),
    bulkEncrypt: vi.fn(),
    bulkDecrypt: vi.fn(),
  }
}

export const TABLE = 'user'

// GA codec ids (registry key VERBATIM — never strip the `eql_v3_` prefix).
export const TEXT_SEARCH_CODEC_ID = 'cipherstash/eql-v3/eql_v3_text_search@1'
export const TEXT_EQ_CODEC_ID = 'cipherstash/eql-v3/eql_v3_text_eq@1'
export const TEXT_STORAGE_CODEC_ID = 'cipherstash/eql-v3/eql_v3_text@1'
export const INTEGER_ORD_CODEC_ID = 'cipherstash/eql-v3/eql_v3_integer_ord@1'
export const BIGINT_ORD_ORE_CODEC_ID =
  'cipherstash/eql-v3/eql_v3_bigint_ord_ore@1'
export const DATE_ORD_CODEC_ID = 'cipherstash/eql-v3/eql_v3_date_ord@1'
export const BOOLEAN_CODEC_ID = 'cipherstash/eql-v3/eql_v3_boolean@1'
export const JSON_CODEC_ID = 'cipherstash/eql-v3/eql_v3_json_search@1'

/** Validate a contract the way the Postgres client does when it loads one. */
export function validatePostgresContract(contract: unknown): PostgresContract {
  return new PostgresContractSerializer().deserializeContract<PostgresContract>(
    contract,
  )
}

/**
 * Build a contract column entry for a v3 codec id. `dataType` and the
 * `{ castAs, capabilities }` `typeParams` block come from the catalog,
 * so the fixture always matches the GA registry.
 */
function v3Column(codecId: string) {
  const meta = V3_DOMAIN_META_BY_CODEC_ID.get(codecId)
  if (!meta) {
    throw new Error(`operator-lowering-v3 helpers: unknown codec id ${codecId}`)
  }
  return {
    codecId,
    dataType: v3DataTypeForCodecId(codecId).id,
    nullable: true,
    typeParams: { castAs: meta.castAs, capabilities: meta.capabilities },
  }
}

export const contractV3 = validatePostgresContract({
  formatVersion: 1,
  target: 'postgres',
  targetFamily: 'sql',
  profileHash: 'cipherstash-operator-lowering-v3-test',
  roots: {},
  requiredCapabilities: [],
  extensions: {},
  meta: {},
  storage: {
    storageHash: 'cipherstash-operator-lowering-v3-test-storage',
    namespaces: {
      __unbound__: {
        id: '__unbound__',
        entries: {
          table: {
            [TABLE]: {
              columns: {
                id: {
                  codecId: 'pg/text@1',
                  dataType: 'pg/text',
                  nullable: false,
                },
                // One column per capability family so every operator can
                // be exercised against a domain that supports it (and a
                // domain that doesn't, for the gating tests).
                email: v3Column(TEXT_SEARCH_CODEC_ID), // match + ope + unique
                nickname: v3Column(TEXT_EQ_CODEC_ID), // unique only
                note: v3Column(TEXT_STORAGE_CODEC_ID), // storage-only
                score: v3Column(INTEGER_ORD_CODEC_ID), // ope (OPE ordering)
                balance: v3Column(BIGINT_ORD_ORE_CODEC_ID), // ore (block-ORE)
                birthday: v3Column(DATE_ORD_CODEC_ID), // ope
                active: v3Column(BOOLEAN_CODEC_ID), // storage-only
                payload: v3Column(JSON_CODEC_ID), // ste_vec
              },
              uniques: [],
              indexes: [],
              foreignKeys: [],
            },
          },
        },
      },
    },
  },
  domain: { namespaces: { __unbound__: { models: {} } } },
})

/** The v3 runtime extension descriptor, under its own extension id. */
export function v3RuntimeDescriptor(
  sdk: CipherstashSdk = emptySdk(),
): SqlRuntimeExtensionDescriptor<'postgres'> {
  return createCipherstashV3RuntimeDescriptor({ sdk })
}

export function makeV3Adapter(
  extensionPacks: ReadonlyArray<SqlRuntimeExtensionDescriptor<'postgres'>> = [
    v3RuntimeDescriptor(),
  ],
) {
  return postgresRuntimeAdapter.create({
    target: postgresRuntimeTarget,
    adapter: postgresRuntimeAdapter,
    driver: undefined,
    extensions: [...extensionPacks],
  })
}

/**
 * Assemble a full SQL execution context (contract + stack) — the step
 * that builds the flat `OperationRegistry` from every contributor's
 * `queryOperations()`. This is where a duplicate method name across
 * extension packs would throw (`adapter.lower` alone never touches the
 * registry), so the decision-1b registration pins drive this path.
 */
export function assembleV3ExecutionContext(
  extensionPacks: ReadonlyArray<SqlRuntimeExtensionDescriptor<'postgres'>> = [
    v3RuntimeDescriptor(),
  ],
) {
  return createExecutionContext({
    contract: contractV3,
    stack: createSqlExecutionStack({
      target: postgresRuntimeTarget,
      adapter: postgresRuntimeAdapter,
      extensions: [...extensionPacks],
    }),
  })
}

/**
 * The operation names that a context registered. Prisma 8.0.0-rc.28
 * lists them through `entries()`. Later releases list them through
 * `byName`. This package supports both.
 */
export function registeredOperationNames(context: {
  readonly queryOperations: object
}): string[] {
  const operations = context.queryOperations as {
    entries?(): Readonly<Record<string, unknown>>
    readonly byName?: ReadonlyMap<string, unknown>
  }
  return operations.byName !== undefined
    ? [...operations.byName.keys()]
    : Object.keys(operations.entries?.() ?? {})
}

const cipherstashV3OperatorsByMethod = cipherstashV3QueryOperations()

export function getOperator(method: string): SqlOperationEntry {
  const op = cipherstashV3OperatorsByMethod[method]
  if (!op) {
    throw new Error(
      `cipherstash v3 operator descriptor for method "${method}" not found`,
    )
  }
  return op
}

/**
 * Invoke an operator's `impl` and return the produced AST node. Same
 * cast rationale as the v2 helper: `op.impl` is typed
 * `(...args: never[]) => QueryOperationReturn` to block accidental
 * direct invocation; the practical shape is
 * `(self, ...args) => Expression<...>`.
 */
export function callOperator(
  op: SqlOperationEntry,
  ...args: unknown[]
): AnyExpression {
  const impl = op.impl as unknown as (...args: unknown[]) => {
    buildAst(): AnyExpression
  }
  return impl(...args).buildAst()
}

/**
 * Build the same `Expression`-like shape the ORM model accessor
 * synthesises for a column field: `buildAst()` returning the underlying
 * `ColumnRef` plus the column's return-type metadata carrying the v3
 * codec id.
 */
export function columnAccessorV3(
  table: string,
  column: string,
  codecId: string,
) {
  const ref = ColumnRef.of(table, column)
  return {
    returnType: { codecId, nullable: true },
    buildAst: () => ref,
  }
}

export function selectWithWhere(whereExpr: AnyExpression) {
  return SelectAst.from(TableSource.named(TABLE))
    .withProjection([ProjectionItem.of('id', ColumnRef.of(TABLE, 'id'))])
    .withWhere(whereExpr)
}

export function selectWithOrderBy(items: ReadonlyArray<OrderByItem>) {
  return SelectAst.from(TableSource.named(TABLE))
    .withProjection([ProjectionItem.of('id', ColumnRef.of(TABLE, 'id'))])
    .withOrderBy(items)
}

/**
 * Unwrap the value carried by a lowered `literal` param (structured
 * `LoweredParam` entries since 0.9 — same helper as the v2 file).
 */
export function literalParamValue(param: LoweredParam): unknown {
  if (param.kind !== 'literal') {
    throw new Error(
      `expected a literal lowered param, got kind '${param.kind}'`,
    )
  }
  return param.value
}
