/**
 * The data types the extension registers. There is one for each domain of
 * EQL (Encrypt Query Language) v3. The name of each is the text Postgres
 * reports for the domain. Each refuses every value a contract could store
 * for an encrypted column.
 */

import {
  nameIsCatalogText,
  renderSqlCatalogText,
  renderSqlTypeName,
  resolveReportedSqlType,
} from '@prisma/orm-family-sql/contract/data-type'
import {
  type ReportedSqlType,
  sqlColumnTypesEqual,
} from '@prisma/orm-family-sql/schema-ir/types'
import { describe, expect, it } from 'vitest'
import { cipherstashV3CodecDescriptors } from '../../src/extension-metadata/codec-metadata'
import {
  cipherstashV3DataTypes,
  toV3DataTypeId,
  v3DataTypeForCodecId,
} from '../../src/extension-metadata/data-types'
import { cipherstashPackMeta } from '../../src/extension-metadata/descriptor-meta'
import { V3_DOMAIN_META_BY_CODEC_ID } from '../../src/v3/catalog'
import { createCipherstashV3RuntimeDescriptor } from '../../src/v3/runtime-v3'
import { emptySdk } from './operator-lowering-v3.helpers'

describe('EQL v3 data types', () => {
  it('declares one data type per catalog domain, with distinct ids', () => {
    const ids = cipherstashV3DataTypes.map((type) => type.id)
    expect(new Set(ids).size).toBe(V3_DOMAIN_META_BY_CODEC_ID.size)
    expect(ids).toEqual(
      [...V3_DOMAIN_META_BY_CODEC_ID.values()].map((meta) =>
        toV3DataTypeId(meta.bareDomain),
      ),
    )
    expect(ids).toContain('cipherstash/eql-v3-text-search')
  })

  it('names each type by its catalog text, the bare domain', () => {
    for (const [codecId, meta] of V3_DOMAIN_META_BY_CODEC_ID) {
      const type = v3DataTypeForCodecId(codecId)
      expect(nameIsCatalogText(type)).toBe(true)
      expect(renderSqlTypeName(type, {})).toBe(meta.bareDomain)
      expect(renderSqlCatalogText(type, {})).toBe(meta.bareDomain)
      expect(meta.nativeType).toBe(`public.${meta.bareDomain}`)
    }
  })

  it('matches the column Postgres reports for a domain', () => {
    // `reported` is what introspection gives for a column of the domain
    // while `public` is on the search path. Because of `kind: 'domain'`, a
    // list of texts cannot match these types. Prisma resolves a type that
    // has a kind only through a data type that claims the whole kind. No
    // type here claims one. The schema check compares catalog texts instead.
    for (const [codecId, meta] of V3_DOMAIN_META_BY_CODEC_ID) {
      const type = v3DataTypeForCodecId(codecId)
      const reported: ReportedSqlType = {
        text: meta.bareDomain,
        kind: 'domain',
        schema: 'public',
        name: meta.bareDomain,
      }
      expect(
        resolveReportedSqlType(reported, cipherstashV3DataTypes),
      ).toBeUndefined()
      const inContract = {
        storedType: type,
        storedTypeParams: {},
        many: false,
        catalogText: renderSqlCatalogText(type, {}),
      }
      expect(
        sqlColumnTypesEqual(inContract, {
          many: false,
          reportedType: reported,
        }),
      ).toBe(true)
      expect(
        sqlColumnTypesEqual(inContract, {
          many: false,
          reportedType: { ...reported, text: 'jsonb', kind: undefined },
        }),
      ).toBe(false)
    }
  })

  it('both planes register the same types, and every codec names one', () => {
    const runtime = createCipherstashV3RuntimeDescriptor({ sdk: emptySdk() })
    expect(cipherstashPackMeta.dataTypes).toBe(cipherstashV3DataTypes)
    expect(runtime.dataTypes).toBe(cipherstashV3DataTypes)
    const ids = new Set(cipherstashV3DataTypes.map((type) => type.id))
    for (const descriptor of cipherstashV3CodecDescriptors) {
      expect(ids.has(descriptor.dataType)).toBe(true)
    }
  })

  it('refuses a stored value without repeating it', () => {
    const type = v3DataTypeForCodecId('cipherstash/eql-v3/eql_v3_text_eq@1')
    expect(() => type.fromContract('alice@example.com', {})).toThrow(
      /^cipherstash\/eql-v3-text-eq: a contract cannot store a value for an encrypted column\.$/,
    )
  })
})
