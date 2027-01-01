/**
 * Tests the argument-less `cipherstash.<Domain>()` constructors, from a
 * `schema.prisma` to the emitted `contract.json`.
 *
 * The tests run the code path of `prisma contract emit`: Prisma's published
 * control client and `defineConfig`. The assertions are therefore about
 * what a user finds in the file, not about the descriptor template metadata.
 *
 * The tests fix this behaviour:
 *
 *   - A constructor emits its domain's codec id, its data type, and static
 *     `{ castAs, capabilities }` params.
 *   - `?` makes the column nullable.
 *   - The emit rejects a constructor that is given arguments.
 */

import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  defineConfig,
  postgres15,
  postgresDriver,
} from '@prisma/orm-postgres/config'
import { createPostgresControlClient } from '@prisma/orm-postgres/control'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import cipherstash from '../src/exports/control'

let dir: string

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), 'cipherstash-psl-'))
})

afterEach(async () => {
  await rm(dir, { recursive: true, force: true })
})

async function emit(schema: string) {
  const path = join(dir, 'schema.prisma')
  // Prisma 8 reads a schema file only when it opts in with this directive.
  await writeFile(path, `// use prisma-8\n\n${schema}`)
  const { contract } = defineConfig({
    contract: {
      path,
      // Prisma 8.0.1 refuses a contract that names no capabilities.
      requiredCapabilities: [...postgres15, ...postgresDriver],
    },
    output: dir,
    extensions: [cipherstash],
  })
  if (contract?.output === undefined || contract.typesModule === undefined) {
    throw new Error('the Postgres config names no contract source')
  }
  return createPostgresControlClient({ extensions: [cipherstash] }).emit({
    contractConfig: {
      source: contract.source,
      output: contract.output,
      typesModule: contract.typesModule,
    },
  })
}

/** The one model's column, as `contract.json` stores it. */
async function emitColumn(field: string): Promise<Record<string, unknown>> {
  const result = await emit(`model User {
  id Int @id
  value ${field}
}
`)
  if (!result.ok) throw new Error(JSON.stringify(result.failure, null, 2))
  const contract = JSON.parse(result.value.contractJson) as {
    storage: {
      namespaces: {
        public: {
          entries: {
            table: Record<
              string,
              { columns: Record<string, Record<string, unknown>> }
            >
          }
        }
      }
    }
  }
  const column =
    contract.storage.namespaces.public.entries.table['User']?.columns['value']
  if (column === undefined) throw new Error('no User.value column was emitted')
  return column
}

describe('PSL interpretation: v3 argument-less constructors (static typeParams)', () => {
  it('lowers cipherstash.TextSearch() to the static v3 descriptor', async () => {
    expect(await emitColumn('cipherstash.TextSearch()')).toEqual({
      codecId: 'cipherstash/eql-v3/eql_v3_text_search@1',
      dataType: 'cipherstash/eql-v3-text-search',
      typeParams: {
        castAs: 'string',
        capabilities: {
          equality: true,
          orderAndRange: true,
          freeTextSearch: true,
        },
      },
      nullable: false,
    })
  })

  it('lowers cipherstash.Boolean() to the storage-only v3 descriptor', async () => {
    expect(await emitColumn('cipherstash.Boolean()')).toEqual({
      codecId: 'cipherstash/eql-v3/eql_v3_boolean@1',
      dataType: 'cipherstash/eql-v3-boolean',
      typeParams: {
        castAs: 'boolean',
        capabilities: {
          equality: false,
          orderAndRange: false,
          freeTextSearch: false,
        },
      },
      nullable: false,
    })
  })

  it('lowers cipherstash.Json() with searchableJson-only capabilities', async () => {
    expect(await emitColumn('cipherstash.Json()')).toEqual({
      codecId: 'cipherstash/eql-v3/eql_v3_json_search@1',
      dataType: 'cipherstash/eql-v3-json-search',
      typeParams: {
        castAs: 'json',
        capabilities: {
          equality: false,
          orderAndRange: false,
          freeTextSearch: false,
          searchableJson: true,
        },
      },
      nullable: false,
    })
  })

  it('a ? makes the column nullable', async () => {
    expect(await emitColumn('cipherstash.TextEq()?')).toMatchObject({
      dataType: 'cipherstash/eql-v3-text-eq',
      nullable: true,
    })
  })

  it('rejects options on a v3 constructor (they take no arguments)', async () => {
    const result = await emit(`model User {
  id Int @id
  email cipherstash.TextSearch({ equality: false })
}
`)
    expect(result.ok).toBe(false)
  })

  it('rejects a literal default on an encrypted column, without repeating it', async () => {
    const result = await emit(`model User {
  id Int @id
  email cipherstash.TextSearch() @default("alice@example.com")
}
`)
    expect(result.ok).toBe(false)
    expect(JSON.stringify(result)).not.toContain('alice@example.com')
  })
})
