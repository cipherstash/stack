/**
 * The Postgres data types this extension owns: one per EQL v3 storage
 * domain, derived from the catalog (never hand-listed).
 *
 * A contract column stores the id of its data type, and everything that
 * writes or recognises the column's SQL type reads the declaration here.
 *
 * ## The texts
 *
 * Every v3 domain is created in `public`, and Prisma meets its name in two
 * spellings:
 *
 *   - `public.eql_v3_text_search`: what migrations and parameter casts
 *     write, so the name resolves whatever the session's `search_path` is.
 *     Prisma from rc.29 also reports an introspected column's type this way,
 *     even when `public` is off the search path, so a second, unmarked entry
 *     recognises it. (A text marked only `written` recognises nothing.)
 *   - `eql_v3_text_search`: what Postgres prints while `public` is on the
 *     search path, and the only spelling rc.28 reports.
 *
 * ## No value has a stored form
 *
 * A data type also reads the values a contract stores for its columns:
 * literal defaults and enum members. An encrypted column can have neither.
 * A plaintext literal would put the value in `contract.json` and in the
 * database in the clear, and a ciphertext can only be made at run time with
 * the workspace's keys. So `read` refuses every value, and its error does
 * not repeat the value it was given.
 *
 * Envelope-free and SDK-free, like the rest of `extension-metadata/`: the
 * control plane loads this module.
 */

import {
  type SqlDataType,
  sqlDataType,
} from '@prisma/orm-family-sql/contract/data-type'
import { structuredError } from '@prisma/orm-framework/utils/structured-error'
import { V3_DOMAIN_META_BY_CODEC_ID, type V3DomainMeta } from '../v3/catalog'

/**
 * `eql_v3_text_search` → `cipherstash/eql-v3-text-search`. A data type id
 * allows lower-case letters, digits and hyphens only, so the domain's
 * underscores become hyphens.
 */
export function toV3DataTypeId(bareDomain: string): string {
  return `cipherstash/${bareDomain.replaceAll('_', '-')}`
}

function makeV3DataType(meta: V3DomainMeta): SqlDataType {
  const id = toV3DataTypeId(meta.bareDomain)
  return sqlDataType(id, {
    texts: [
      { text: meta.nativeType, written: true },
      { text: meta.nativeType },
      { text: meta.bareDomain, catalog: true },
    ],
    read: () => {
      throw structuredError(
        'RUNTIME.DECODE_FAILED',
        `${id}: a contract cannot store a value for an encrypted column.`,
        {
          why: 'A literal default or enum member is stored in plaintext, and an encrypted value can only be made at run time with the workspace keys.',
          fix: 'Remove the default or enum from the encrypted column, and set the value when you create the row.',
          meta: { dataType: id },
        },
      )
    },
  })
}

const dataTypeByCodecId: ReadonlyMap<string, SqlDataType> = new Map(
  [...V3_DOMAIN_META_BY_CODEC_ID.entries()].map(
    ([codecId, meta]) => [codecId, makeV3DataType(meta)] as const,
  ),
)

/** All 40 data types, in catalog order: the `dataTypes` of the pack
 * metadata and of the runtime descriptor. */
export const cipherstashV3DataTypes: readonly SqlDataType[] = [
  ...dataTypeByCodecId.values(),
]

/** The data type the codec `codecId` converts values of. */
export function v3DataTypeForCodecId(codecId: string): SqlDataType {
  const type = dataTypeByCodecId.get(codecId)
  if (type === undefined) {
    throw new Error(
      `cipherstash: no data type for codec id "${codecId}"; it names no EQL v3 domain in the catalog.`,
    )
  }
  return type
}
