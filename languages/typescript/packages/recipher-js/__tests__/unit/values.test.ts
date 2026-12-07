/**
 * The stand-in wrapper classes. The stand-ins replace the language adapter's
 * classes when the language adapter did not load. None of these tests needs the
 * language adapter.
 */
import { describe, expect, it } from 'vitest'
import { sdkError } from '../../src/error'
import { standInWrapper } from '../../src/values'

const NAMES = ['RcDate', 'RcTimestamp', 'RcDecimal', 'RcUuid'] as const
const LOAD_ERROR = sdkError(
  'recipher_js::load',
  'the language adapter did not load',
)

describe('a stand-in wrapper class', () => {
  it('has the name of the class it stands in for', () => {
    for (const name of NAMES) {
      expect(standInWrapper(name, LOAD_ERROR).name).toBe(name)
    }
  })

  it('returns the load error from from(..), for any argument', () => {
    const RcDate = standInWrapper<object>('RcDate', LOAD_ERROR)
    expect(RcDate.from('2026-11-23').err()).toBe(LOAD_ERROR)
    // @ts-expect-error: `from` takes a string.
    expect(RcDate.from(20261123).err()).toBe(LOAD_ERROR)
  })

  it('throws a TypeError that names from(..) for new', () => {
    const RcDate = standInWrapper<object>('RcDate', LOAD_ERROR)
    const cls = RcDate as unknown as new (text: unknown) => object
    for (const argument of ['2026-11-23', 20261123, undefined]) {
      expect(() => new cls(argument)).toThrow(
        new TypeError(
          'RcDate has no public constructor. Make one with RcDate.from(text), which returns a Result.',
        ),
      )
    }
  })

  it('is frozen, with a frozen prototype, and has no instance', () => {
    const RcUuid = standInWrapper<object>('RcUuid', LOAD_ERROR)
    expect(Object.isFrozen(RcUuid)).toBe(true)
    expect(Object.isFrozen(RcUuid.prototype)).toBe(true)
    expect({
      value: '123e4567-e89b-12d3-a456-426614174000',
    }).not.toBeInstanceOf(RcUuid)
  })
})
