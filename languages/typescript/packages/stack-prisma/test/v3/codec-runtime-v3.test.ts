/**
 * Behavioural tests for the v3 cell codec and the runtime descriptor of
 * each domain.
 *
 * The tests check:
 *   - There is one descriptor for each catalog domain, keyed by the
 *     general availability (GA) codec id, `cipherstash/eql-v3/eql_v3_*@1`.
 *     The descriptor's data type is the concrete `public.eql_v3_*`
 *     domain, not the shared v2 `eql_v2_encrypted` composite.
 *   - The traits come from the domain's query capabilities
 *     (`v3TraitsForCapabilities`). The traits include
 *     `cipherstash:searchable-json` for the json domain.
 *   - The rendered envelope depends on `castAs`: `EncryptedNumber` for
 *     number domains, `EncryptedBigInt` for bigint, and `EncryptedJson`
 *     for json.
 *   - `toWire` and `fromWire` use the plain JSONB wire format of v3, never
 *     the v2 composite literal.
 */

import { renderSqlTypeName } from '@prisma/orm-family-sql/contract/data-type'
import type { SqlCodecCallContext } from '@prisma/orm-family-sql/relational-core/ast'
import type { CodecInstanceContext } from '@prisma/orm-framework/components/codec'
import { PostgresCodecDescriptor } from '@prisma/orm-target-postgres/target/codec-descriptor'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { EncryptedBigInt } from '../../src/execution/envelope-bigint'
import { EncryptedJson } from '../../src/execution/envelope-json'
import { EncryptedString } from '../../src/execution/envelope-string'
import type { CipherstashSdk } from '../../src/execution/sdk'
import { v3DataTypeForCodecId } from '../../src/extension-metadata/data-types'
import { bulkEncryptMiddlewareV3 } from '../../src/v3/bulk-encrypt-v3'
import { V3_CODEC_IDS, V3_DOMAIN_META_BY_CODEC_ID } from '../../src/v3/catalog'
import { createV3CodecDescriptors } from '../../src/v3/codec-runtime-v3'
import { EncryptedNumber } from '../../src/v3/envelope-number'

const emptySdk = (): CipherstashSdk => ({
  decrypt: vi.fn(),
  bulkEncrypt: vi.fn(),
  bulkDecrypt: vi.fn(),
})

const instanceCtx = {} as CodecInstanceContext

function codecFor(
  descriptors: ReturnType<typeof createV3CodecDescriptors>,
  codecId: string,
) {
  const descriptor = descriptors.find((d) => d.codecId === codecId)
  if (!descriptor) throw new Error(`no descriptor for ${codecId}`)
  return descriptor.factory({
    castAs: 'string',
    capabilities: {},
  })(instanceCtx)
}

describe('createV3CodecDescriptors — descriptor metadata', () => {
  it('emits one descriptor per catalog domain, keyed by the GA codec id set', () => {
    const ds = createV3CodecDescriptors(emptySdk())
    expect(ds.map((d) => d.codecId).sort()).toEqual([...V3_CODEC_IDS].sort())
  })

  it("data type = the domain's own, written as the concrete eql_v3_* domain", () => {
    const ds = createV3CodecDescriptors(emptySdk())
    for (const d of ds) {
      expect(d).toBeInstanceOf(PostgresCodecDescriptor)
      expect(d.isParameterized).toBe(true)
      const type = v3DataTypeForCodecId(d.codecId)
      expect(d.dataType).toBe(type.id)
      expect(renderSqlTypeName(type, {})).toBe(
        V3_DOMAIN_META_BY_CODEC_ID.get(d.codecId)?.bareDomain,
      )
    }
  })

  it('storage-only eql_v3_boolean declares no traits; eql_v3_text_search declares all three', () => {
    const ds = createV3CodecDescriptors(emptySdk())
    expect(
      ds.find((d) => d.codecId === 'cipherstash/eql-v3/eql_v3_boolean@1')
        ?.traits,
    ).toEqual([])
    expect(
      [
        ...(ds.find(
          (d) => d.codecId === 'cipherstash/eql-v3/eql_v3_text_search@1',
        )?.traits ?? []),
      ].sort(),
    ).toEqual([
      'cipherstash:equality',
      'cipherstash:free-text-search',
      'cipherstash:order-and-range',
    ])
  })

  it('eql_v3_json_search declares only the searchable-json trait', () => {
    const ds = createV3CodecDescriptors(emptySdk())
    expect(
      ds.find((d) => d.codecId === 'cipherstash/eql-v3/eql_v3_json_search@1')
        ?.traits,
    ).toEqual(['cipherstash:searchable-json'])
  })

  it('renderOutputType maps castAs to the envelope class name', () => {
    const ds = createV3CodecDescriptors(emptySdk())
    // `render` calls the method detached, as Prisma's emitter does. The
    // emitter stores the method from the descriptor and invokes it with no
    // `this`.
    const render = (codecId: string) => {
      const renderOutputType = ds.find(
        (d) => d.codecId === codecId,
      )?.renderOutputType
      return renderOutputType?.({ castAs: 'string', capabilities: {} })
    }
    expect(render('cipherstash/eql-v3/eql_v3_text_search@1')).toBe(
      'EncryptedString',
    )
    expect(render('cipherstash/eql-v3/eql_v3_integer_ord@1')).toBe(
      'EncryptedNumber',
    )
    expect(render('cipherstash/eql-v3/eql_v3_bigint_ord@1')).toBe(
      'EncryptedBigInt',
    )
    expect(render('cipherstash/eql-v3/eql_v3_date_eq@1')).toBe('EncryptedDate')
    expect(render('cipherstash/eql-v3/eql_v3_timestamp_ord@1')).toBe(
      'EncryptedDate',
    )
    expect(render('cipherstash/eql-v3/eql_v3_boolean@1')).toBe(
      'EncryptedBoolean',
    )
    expect(render('cipherstash/eql-v3/eql_v3_json_search@1')).toBe(
      'EncryptedJson',
    )
  })
})

describe('CipherstashV3CellCodec — toWire (plain JSONB)', () => {
  const callCtx = {} as SqlCodecCallContext

  it("serialises an envelope's ciphertext to plain JSONB text", async () => {
    const codec = codecFor(
      createV3CodecDescriptors(emptySdk()),
      'cipherstash/eql-v3/eql_v3_text_eq@1',
    )
    const envelope = EncryptedString.fromInternal({
      ciphertext: { c: 'abc' },
      table: 'users',
      column: 'email',
      sdk: emptySdk(),
    })
    const encoded = await codec.toWire(envelope, callCtx)
    expect(encoded).toBe('{"c":"abc"}')
  })

  it('never emits the v2 composite literal shape', async () => {
    const codec = codecFor(
      createV3CodecDescriptors(emptySdk()),
      'cipherstash/eql-v3/eql_v3_text_eq@1',
    )
    const envelope = EncryptedString.fromInternal({
      ciphertext: { c: 'with "quotes"' },
      table: 'users',
      column: 'email',
      sdk: emptySdk(),
    })
    const encoded = await codec.toWire(envelope, callCtx)
    // Plain JSON text — not the v2 composite literal `("...")` with its
    // doubled-quote escaping.
    expect(encoded).toBe(JSON.stringify({ c: 'with "quotes"' }))
    expect(encoded as string).not.toMatch(/^\(/)
  })

  it('passes the JSONB string the middleware left through unchanged', async () => {
    const codec = codecFor(
      createV3CodecDescriptors(emptySdk()),
      'cipherstash/eql-v3/eql_v3_text_eq@1',
    )
    expect(await codec.toWire('{"c":"enc"}', callCtx)).toBe('{"c":"enc"}')
  })

  it('throws when an unencrypted envelope arrives although the middleware exists', async () => {
    const sdk = emptySdk()
    // The middleware runs in `beforeEncode`, before `toWire`, and replaces
    // the envelope with a string. An envelope with no ciphertext here means
    // the middleware did not run for this statement. Either it was left out
    // of `postgres({ middleware })`, or the caller encodes without
    // middleware, as `planContentHash` does. Returning the envelope would
    // send its `toJSON` placeholder.
    bulkEncryptMiddlewareV3(sdk)
    const codec = codecFor(
      createV3CodecDescriptors(sdk),
      'cipherstash/eql-v3/eql_v3_text_eq@1',
    )
    const preEncrypt = EncryptedString.from('plaintext')

    const error = await codec.toWire(preEncrypt, callCtx).then(
      () => undefined,
      (thrown: unknown) => thrown,
    )

    expect(error).toMatchObject({
      code: 'RUNTIME.ENCODE_FAILED',
      details: {
        codecId: 'cipherstash/eql-v3/eql_v3_text_eq@1',
        reason: 'cipherstash-bulk-encrypt-middleware-did-not-run',
      },
    })
    const message = String((error as Error).message)
    expect(message).toContain('middleware: cipherstash.middleware')
    expect(message).toContain('planContentHash')
    expect(message).not.toContain('plaintext')
  })

  it('throws a wiring diagnostic when the sdk has no bulk-encrypt middleware registered', async () => {
    // No `bulkEncryptMiddlewareV3(sdk)` for this sdk: the two-pass write
    // can never complete, so fail at the codec boundary rather than
    // letting the envelope reach the driver as an opaque serialise error.
    const codec = codecFor(
      createV3CodecDescriptors(emptySdk()),
      'cipherstash/eql-v3/eql_v3_text_eq@1',
    )
    await expect(
      codec.toWire(EncryptedString.from('plaintext'), callCtx),
    ).rejects.toThrow(/bulkEncryptMiddlewareV3\(sdk\)/)
  })

  it('does not fire the wiring diagnostic for an already-encrypted envelope', async () => {
    // An envelope carrying ciphertext needs no second pass, so an
    // unregistered sdk is not a misconfig on this path.
    const codec = codecFor(
      createV3CodecDescriptors(emptySdk()),
      'cipherstash/eql-v3/eql_v3_text_eq@1',
    )
    const encrypted = EncryptedString.fromInternal({
      ciphertext: { c: 'abc' },
      table: 'users',
      column: 'email',
      sdk: emptySdk(),
    })
    expect(await codec.toWire(encrypted, callCtx)).toBe(
      JSON.stringify({ c: 'abc' }),
    )
  })
})

describe('CipherstashV3CellCodec — fromWire', () => {
  const routedCtx = (table: string, name: string) =>
    ({ column: { table, name } }) as SqlCodecCallContext

  // The routing-disagreement diagnostic uses console.warn; silence it here and
  // assert on it where relevant so it neither pollutes output nor goes untested.
  let warnSpy: ReturnType<typeof vi.spyOn>
  beforeEach(() => {
    warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {})
  })
  afterEach(() => {
    warnSpy.mockRestore()
  })

  it('parses JSONB text and constructs the per-castAs envelope with routing context', async () => {
    const sdk = emptySdk()
    const codec = codecFor(
      createV3CodecDescriptors(sdk),
      'cipherstash/eql-v3/eql_v3_text_eq@1',
    )
    const decoded = await codec.fromWire(
      '{"c":"abc"}',
      routedCtx('users', 'email'),
    )
    expect(decoded).toBeInstanceOf(EncryptedString)
    const handle = (decoded as EncryptedString).expose()
    expect(handle.ciphertext).toEqual({ c: 'abc' })
    expect(handle.table).toBe('users')
    expect(handle.column).toBe('email')
    expect(handle.sdk).toBe(sdk)
  })

  it('passes driver-pre-parsed objects through without re-parsing', async () => {
    const codec = codecFor(
      createV3CodecDescriptors(emptySdk()),
      'cipherstash/eql-v3/eql_v3_integer_ord@1',
    )
    const decoded = await codec.fromWire({ c: 'abc' }, routedCtx('m', 'v'))
    expect(decoded).toBeInstanceOf(EncryptedNumber)
    expect((decoded as EncryptedNumber).expose().ciphertext).toEqual({
      c: 'abc',
    })
  })

  it('constructs EncryptedBigInt for bigint domains and EncryptedJson for the json domain', async () => {
    const ds = createV3CodecDescriptors(emptySdk())
    const bigintDecoded = await codecFor(
      ds,
      'cipherstash/eql-v3/eql_v3_bigint_eq@1',
    ).fromWire('{"c":"x"}', routedCtx('t', 'c'))
    expect(bigintDecoded).toBeInstanceOf(EncryptedBigInt)
    const jsonDecoded = await codecFor(
      ds,
      'cipherstash/eql-v3/eql_v3_json_search@1',
    ).fromWire('{"c":"x"}', routedCtx('t', 'c'))
    expect(jsonDecoded).toBeInstanceOf(EncryptedJson)
  })

  it('routes from the payload’s own `i` identifier when no column context exists', async () => {
    // The aggregate / computed-projection case: the SQL runtime resolves
    // no `SqlColumnRef`, but an EQL v3 payload is self-describing. ZeroKMS
    // commits the cell key to `i`, so this is the authoritative source.
    const sdk = emptySdk()
    const codec = codecFor(
      createV3CodecDescriptors(sdk),
      'cipherstash/eql-v3/eql_v3_text_eq@1',
    )
    const decoded = await codec.fromWire(
      '{"i":{"t":"users","c":"email"},"c":"abc"}',
      {} as SqlCodecCallContext,
    )
    expect(decoded).toBeInstanceOf(EncryptedString)
    const handle = (decoded as EncryptedString).expose()
    expect(handle.table).toBe('users')
    expect(handle.column).toBe('email')
    expect(handle.sdk).toBe(sdk)
  })

  it('prefers the payload identifier over the query’s column context', async () => {
    // Key commitment makes the payload authoritative: the identifier is
    // what the cell key is bound to, so a value that disagrees with where
    // the query found it must still route by its own identity.
    const codec = codecFor(
      createV3CodecDescriptors(emptySdk()),
      'cipherstash/eql-v3/eql_v3_text_eq@1',
    )
    const decoded = await codec.fromWire(
      '{"i":{"t":"users","c":"email"},"c":"abc"}',
      routedCtx('other_table', 'other_column'),
    )
    const handle = (decoded as EncryptedString).expose()
    expect(handle.table).toBe('users')
    expect(handle.column).toBe('email')
  })

  it('warns once per distinct mismatch when the identifier disagrees with the projected column', async () => {
    const codec = codecFor(
      createV3CodecDescriptors(emptySdk()),
      'cipherstash/eql-v3/eql_v3_text_eq@1',
    )
    // Same mismatch twice → one warning (deduped, off the hot path).
    await codec.fromWire(
      '{"i":{"t":"users","c":"email"},"c":"a"}',
      routedCtx('notes', 'body'),
    )
    await codec.fromWire(
      '{"i":{"t":"users","c":"email"},"c":"b"}',
      routedCtx('notes', 'body'),
    )
    expect(warnSpy).toHaveBeenCalledTimes(1)
    expect(warnSpy.mock.calls[0]?.[0]).toContain('users.email')
    expect(warnSpy.mock.calls[0]?.[0]).toContain('notes.body')

    // A different mismatch warns again.
    await codec.fromWire(
      '{"i":{"t":"users","c":"ssn"},"c":"c"}',
      routedCtx('notes', 'body'),
    )
    expect(warnSpy).toHaveBeenCalledTimes(2)
  })

  it('does not warn when the identifier agrees with the projected column', async () => {
    const codec = codecFor(
      createV3CodecDescriptors(emptySdk()),
      'cipherstash/eql-v3/eql_v3_text_eq@1',
    )
    await codec.fromWire(
      '{"i":{"t":"users","c":"email"},"c":"a"}',
      routedCtx('users', 'email'),
    )
    // …nor when there is no column context to disagree with (aggregates).
    await codec.fromWire(
      '{"i":{"t":"users","c":"email"},"c":"b"}',
      {} as SqlCodecCallContext,
    )
    expect(warnSpy).not.toHaveBeenCalled()
  })

  it('throws when the payload carries no identifier and there is no column context', async () => {
    const codec = codecFor(
      createV3CodecDescriptors(emptySdk()),
      'cipherstash/eql-v3/eql_v3_text_eq@1',
    )
    await expect(
      codec.fromWire('{"c":"abc"}', {} as SqlCodecCallContext),
    ).rejects.toThrow(/routing key/)
  })
})

describe('CipherstashV3CellCodec — relation includes', () => {
  it('builds a fully-routed envelope from a parsed payload document', async () => {
    // On the relation `include()` path, the cell arrives already parsed,
    // inside the parent row's JSON, with no column context. The payload's
    // `i` supplies the routing key. The codec already closes over the SDK.
    const sdk = emptySdk()
    const codec = codecFor(
      createV3CodecDescriptors(sdk),
      'cipherstash/eql-v3/eql_v3_text_eq@1',
    )
    const payload = { i: { t: 'users', c: 'email' }, c: 'abc' }
    const decoded = await codec.fromWire(payload, {} as SqlCodecCallContext)
    expect(decoded).toBeInstanceOf(EncryptedString)
    const handle = (decoded as EncryptedString).expose()
    expect(handle.ciphertext).toEqual(payload)
    expect(handle.table).toBe('users')
    expect(handle.column).toBe('email')
    expect(handle.sdk).toBe(sdk)
  })
})

describe('CipherstashV3CellCodec — values stored in a contract', () => {
  it('refuses a literal default without repeating its plaintext', () => {
    const ds = createV3CodecDescriptors(emptySdk())
    const codec = codecFor(ds, 'cipherstash/eql-v3/eql_v3_text_eq@1')
    let error: unknown
    try {
      codec.toDataTypeValue(EncryptedString.from('alice@example.com'))
    } catch (caught) {
      error = caught
    }
    expect(error).toMatchObject({ code: 'RUNTIME.DECODE_FAILED' })
    expect(String(error)).toContain('cannot store a value')
    expect(JSON.stringify(error) + String(error)).not.toContain('alice')
  })
})
