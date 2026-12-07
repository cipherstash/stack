/**
 * The loader, against fake native builds: none of these tests needs the
 * adapter.
 */
import { describe, expect, it } from 'vitest'
import { ADAPTER_INTERFACE, load } from '../../src/adapter'
import { RecipherError } from '../../src/error'
import { Err, Ok } from '../../src/result'

/** A fake native build that exports every name the loader checks. */
function fakeBuild(overrides: Record<string, unknown> = {}) {
  return {
    Cipher: class {},
    Keyset: class {},
    Ciphertext: class {},
    RecordPlan: class {},
    Json: class {},
    adapterInterface: () => ADAPTER_INTERFACE,
    passthroughFrame: () => ({ ok: true, value: new Uint8Array(0) }),
    passthroughValue: () => ({ ok: true, value: null }),
    createTesting: () => Promise.resolve('cipher'),
    installWrapperFrom: () => true,
    wrapperFrom: () => ({ ok: true, value: 'made' }),
    json: () => ({}),
    RcDate: class {},
    RcTimestamp: class {},
    RcDecimal: class {},
    RcUuid: class {},
    ...overrides,
  }
}

const requiring = (exported: unknown) => () => exported

describe('load', () => {
  it('loads a build that implements this adapter interface', () => {
    expect(load(requiring(fakeBuild()), '/x/recipher.node').isOk()).toBe(true)
  })

  it('is an Err, not a throw, when the build does not load', () => {
    const loaded = load(() => {
      throw new Error('ENOENT: no such file')
    }, '/x/recipher.node')
    expect(loaded.err()?.code).toBe('recipher_js::load')
    expect(loaded.err()?.message).toContain('build:debug')
    expect(loaded.err()?.message).not.toContain('ENOENT')
  })

  it('is an Err when the build lacks an export', () => {
    for (const name of [
      'Cipher',
      'Keyset',
      'Ciphertext',
      'RecordPlan',
      'Json',
      'adapterInterface',
      'passthroughFrame',
      'passthroughValue',
      'createTesting',
      'installWrapperFrom',
      'wrapperFrom',
      'json',
      'RcDate',
      'RcTimestamp',
      'RcDecimal',
      'RcUuid',
    ]) {
      const loaded = load(
        requiring(fakeBuild({ [name]: undefined })),
        '/x/recipher.node',
      )
      expect(loaded.err()?.code, name).toBe('recipher_js::load')
    }
    expect(load(requiring(null), '/x').err()?.code).toBe('recipher_js::load')
  })

  it('is an Err when the build implements another interface', () => {
    const loaded = load(
      requiring(fakeBuild({ adapterInterface: () => ADAPTER_INTERFACE + 1 })),
      '/x/recipher.node',
    )
    expect(loaded.err()?.code).toBe('recipher_js::adapter_interface')
    const throwing = load(
      requiring(
        fakeBuild({
          adapterInterface: () => {
            throw new Error('x')
          },
        }),
      ),
      '/x/recipher.node',
    )
    expect(throwing.err()?.code).toBe('recipher_js::adapter_interface')
  })
})

describe('installWrapperFrom', () => {
  it('gives the build a factory that turns its native result into a Result', () => {
    const given: unknown[] = []
    const failed = {
      ok: false,
      error: { code: 'ERR_INVALID_DATE', message: 'not a date' },
    }
    const loaded = load(
      requiring(
        fakeBuild({
          installWrapperFrom: (factory: unknown) => given.push(factory),
          wrapperFrom: (name: string, text: unknown) =>
            text === 'bad' ? failed : { ok: true, value: `${name}(${text})` },
        }),
      ),
      '/x/recipher.node',
    )
    expect(loaded.isOk()).toBe(true)
    expect(given).toHaveLength(1)
    const factory = given[0] as (name: string, text: unknown) => unknown
    const made = factory('RcDate', '2026-12-07') as Ok<unknown, unknown>
    expect(made).toBeInstanceOf(Ok)
    expect(made.value).toBe('RcDate(2026-12-07)')
    const refused = factory('RcDate', 'bad') as Err<unknown, RecipherError>
    expect(refused).toBeInstanceOf(Err)
    expect(refused.error).toBeInstanceOf(RecipherError)
    expect(refused.error.code).toBe('ERR_INVALID_DATE')
  })

  it('is an Err, not a throw, when the build refuses it', () => {
    const loaded = load(
      requiring(
        fakeBuild({
          installWrapperFrom: () => {
            throw new TypeError('no')
          },
        }),
      ),
      '/x/recipher.node',
    )
    expect(loaded.err()?.code).toBe('recipher_js::load')
  })

  it('freezes the classes of a build that loaded', () => {
    const build = fakeBuild()
    load(requiring(build), '/x/recipher.node')
    for (const cls of [
      build.Cipher,
      build.Keyset,
      build.Ciphertext,
      build.RecordPlan,
      build.Json,
    ]) {
      expect(Object.isFrozen(cls)).toBe(true)
      expect(Object.isFrozen(cls.prototype)).toBe(true)
    }
  })
})
