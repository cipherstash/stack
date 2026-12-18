/**
 * The data types the extension registers: one per EQL v3 domain, naming it
 * in both spellings Prisma needs, and refusing every value a contract could
 * store for an encrypted column.
 */

import {
  renderSqlTypeName,
  resolveReportedSqlType,
} from '@prisma/orm-family-sql/contract/data-type'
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

  it('writes the qualified domain, and recognises it and the bare one', () => {
    for (const [codecId, meta] of V3_DOMAIN_META_BY_CODEC_ID) {
      const type = v3DataTypeForCodecId(codecId)
      expect(renderSqlTypeName(type, {})).toBe(meta.nativeType)
      const { schema, name } = { schema: 'public', name: meta.bareDomain }
      // On the search path, off it, and as rc.28 reports it (no
      // `qualifiedText`).
      for (const reported of [
        { text: name, qualifiedText: `public.${name}` },
        { text: `public.${name}`, qualifiedText: `public.${name}` },
        { text: name },
      ]) {
        expect(
          resolveReportedSqlType(
            { ...reported, kind: undefined, schema, name },
            cipherstashV3DataTypes,
          )?.dataType.id,
        ).toBe(type.id)
      }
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
