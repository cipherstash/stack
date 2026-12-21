#!/usr/bin/env -S node
import {
  col,
  Migration,
  MigrationCLI,
  primaryKey,
} from '@prisma/orm-postgres/migration'
import type { Contract as End } from '../../snapshots/64cf20e941582d1e4d2c0a1daf22af2f14e4a8d2ad1fae1132e74d2883df083b/contract'
import endContract from '../../snapshots/64cf20e941582d1e4d2c0a1daf22af2f14e4a8d2ad1fae1132e74d2883df083b/contract.json' with {
  type: 'json',
}

export default class M extends Migration<never, End> {
  override readonly endContractJson = endContract

  override get operations() {
    return [
      this.createSchema({ schema: 'public' }),
      this.createTable({
        schema: 'public',
        table: 'users',
        columns: [
          col('accountid', 'eql_v3_bigint_ord', {
            notNull: true,
            codecRef: {
              codecId: 'cipherstash/eql-v3/eql_v3_bigint_ord@1',
              typeParams: {
                capabilities: {
                  equality: true,
                  freeTextSearch: false,
                  orderAndRange: true,
                },
                castAs: 'bigint',
              },
            },
          }),
          col('birthday', 'eql_v3_date_ord', {
            notNull: true,
            codecRef: {
              codecId: 'cipherstash/eql-v3/eql_v3_date_ord@1',
              typeParams: {
                capabilities: {
                  equality: true,
                  freeTextSearch: false,
                  orderAndRange: true,
                },
                castAs: 'date',
              },
            },
          }),
          col('email', 'eql_v3_text_search', {
            notNull: true,
            codecRef: {
              codecId: 'cipherstash/eql-v3/eql_v3_text_search@1',
              typeParams: {
                capabilities: {
                  equality: true,
                  freeTextSearch: true,
                  orderAndRange: true,
                },
                castAs: 'string',
              },
            },
          }),
          col('emailverified', 'eql_v3_boolean', {
            notNull: true,
            codecRef: {
              codecId: 'cipherstash/eql-v3/eql_v3_boolean@1',
              typeParams: {
                capabilities: {
                  equality: false,
                  freeTextSearch: false,
                  orderAndRange: false,
                },
                castAs: 'boolean',
              },
            },
          }),
          col('id', 'text', {
            notNull: true,
            codecRef: { codecId: 'pg/text@1' },
          }),
          col('preferences', 'eql_v3_json_search', {
            notNull: true,
            codecRef: {
              codecId: 'cipherstash/eql-v3/eql_v3_json_search@1',
              typeParams: {
                capabilities: {
                  equality: false,
                  freeTextSearch: false,
                  orderAndRange: false,
                  searchableJson: true,
                },
                castAs: 'json',
              },
            },
          }),
          col('salary', 'eql_v3_double_ord', {
            notNull: true,
            codecRef: {
              codecId: 'cipherstash/eql-v3/eql_v3_double_ord@1',
              typeParams: {
                capabilities: {
                  equality: true,
                  freeTextSearch: false,
                  orderAndRange: true,
                },
                castAs: 'number',
              },
            },
          }),
        ],
        constraints: [primaryKey(['id'])],
      }),
    ]
  }
}

MigrationCLI.run(import.meta.url, M)
