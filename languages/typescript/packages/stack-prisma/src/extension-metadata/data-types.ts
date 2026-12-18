/**
 * The Postgres data types this extension owns: one per EQL v3 storage
 * domain, derived from the catalog (never hand-listed).
 *
 * A contract column stores the id of its data type, and everything that
 * writes or recognises the column's SQL type reads the declaration here.
 *
 * ## The name
 *
 * Every v3 type is a Postgres DOMAIN, created in `public`. Prisma reads a
 * column's reported type by kind first: a domain, enum, composite or range
 * is matched only by a data type that claims the whole kind, and the texts a
 * data type lists are never consulted for it. One extension cannot claim
 * every domain in a database, so each type here is named by its catalog text
 * instead (`nameIsCatalogText`, Prisma's ADR 273): `render` gives the name,
 * a migration writes it as given, and the schema check compares it with the
 * text the database reports, exactly.
 *
 * That text is the bare domain name, `eql_v3_text_search`, with no schema:
 *
 *   - It is what Postgres prints for a domain while `public` is on the
 *     `search_path`, and the only text Prisma 8.0.0-rc.28, the oldest
 *     release this package supports, compares with.
 *     `public.eql_v3_text_search` would never match there. Checked on
 *     8.0.0-rc.29 too: the bare name matches there as well.
 *   - It is also what the Prisma Next 0.17 releases of this package wrote
 *     in `CREATE TABLE`, so a migration planned then and one planned now
 *     agree.
 *
 * So `public` must be on the `search_path` of the connection Prisma migrates
 * and checks with, as it is by default and on Supabase. Prisma 8.0.0-rc.29
 * and later also report the name with its schema and match a text that names
 * one whatever the `search_path`. Once this package's floor is such a
 * release, `render` can return `public.<name>` and drop the requirement; the
 * name is not stored in a contract, so that changes no hash.
 *
 * Prisma sends a parameter of such a type without a cast, and Postgres
 * parses it with the column's own input function. The query operators bind
 * their operands as text and write the `eql_v3.query_*` cast themselves
 * (`../v3/operators-v3`).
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
    nameIsCatalogText: true,
    render: () => meta.bareDomain,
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
