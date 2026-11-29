import { inspect } from 'node:util'
import { describe, expect, it } from 'vitest'
import {
  Cipher,
  Ciphertext,
  json,
  Keyset,
  kinds,
  nullable,
  RcDate,
  RcDecimal,
  RcTimestamp,
  RcUuid,
  RecipherError,
} from '../../src/index'
import { testCipher } from '../../src/testing'
import { standInWrapper } from '../../src/values'

async function cipher(): Promise<Cipher> {
  return (await testCipher()).unwrap()
}

/** Encrypt one value, read it back from its stored bytes, and decrypt it. */
async function roundTrip(value: Parameters<typeof encryptOne>[1]) {
  const c = await cipher()
  const sealed = await encryptOne(c, value)
  const stored = Ciphertext.fromBytes(sealed.toBytes()).unwrap()
  return (await c.decrypt(stored)).unwrap()
}

async function encryptOne(
  c: Cipher,
  value:
    | string
    | boolean
    | number
    | bigint
    | Uint8Array
    | Date
    | RcDate
    | RcTimestamp
    | RcDecimal
    | RcUuid,
) {
  return (await c.defaultKeyset().encrypt(value)).unwrap()
}

describe('every value in the mapping round-trips', () => {
  it('text, booleans and numbers', async () => {
    expect(await roundTrip('text')).toBe('text')
    expect(await roundTrip(true)).toBe(true)
    expect(await roundTrip(false)).toBe(false)
    expect(await roundTrip(1.5)).toBe(1.5)
    expect(await roundTrip(-0.25)).toBe(-0.25)
    // A number is a float: 5 stays the number 5, never the integer 5n.
    expect(await roundTrip(5)).toBe(5)
  })

  it('integers, as bigints, at every width', async () => {
    for (const n of [
      0n,
      -1n,
      127n,
      -128n,
      2n ** 31n,
      2n ** 63n - 1n,
      -(2n ** 63n),
      2n ** 64n - 1n,
      2n ** 127n - 1n,
      -(2n ** 127n),
    ]) {
      expect(await roundTrip(n)).toBe(n)
    }
  })

  it('bytes, from a Uint8Array or a Buffer', async () => {
    const bytes = new Uint8Array([0, 1, 254, 255])
    expect(Buffer.from((await roundTrip(bytes)) as Uint8Array)).toEqual(
      Buffer.from(bytes),
    )
    const buffer = Buffer.from('a file')
    expect(Buffer.from((await roundTrip(buffer)) as Uint8Array)).toEqual(buffer)
  })

  it('a Date, to the millisecond', async () => {
    const date = new Date('2026-11-23T01:02:03.456Z')
    const opened = await roundTrip(date)
    expect(opened).toBeInstanceOf(Date)
    expect((opened as Date).getTime()).toBe(date.getTime())
  })

  it('the wrapper classes', async () => {
    const day = await roundTrip(RcDate.from('2026-11-23').unwrap())
    expect(day).toBeInstanceOf(RcDate)
    expect((day as RcDate).value).toBe('2026-11-23')

    const fine = await roundTrip(
      RcTimestamp.from('2026-11-23T01:02:03.000000001Z').unwrap(),
    )
    expect(fine).toBeInstanceOf(RcTimestamp)
    expect((fine as RcTimestamp).value).toBe('2026-11-23T01:02:03.000000001Z')

    // A timestamp of whole milliseconds decrypts as a Date.
    const whole = await roundTrip(
      RcTimestamp.from('2026-11-23T01:02:03.000Z').unwrap(),
    )
    expect(whole).toBeInstanceOf(Date)

    const price = await roundTrip(RcDecimal.from('1.50').unwrap())
    expect(price).toBeInstanceOf(RcDecimal)
    expect((price as RcDecimal).value).toBe('1.50')
  })

  it('a UUID, as an RcUuid', async () => {
    const id = await roundTrip(
      RcUuid.from('123e4567-e89b-12d3-a456-426614174000').unwrap(),
    )
    expect(id).toBeInstanceOf(RcUuid)
    expect((id as RcUuid).value).toBe('123e4567-e89b-12d3-a456-426614174000')
  })

  it('a UUID built in uppercase, which decrypts as lowercase', async () => {
    const id = await roundTrip(
      RcUuid.from('123E4567-E89B-12D3-A456-426614174ABC').unwrap(),
    )
    expect(id).toBeInstanceOf(RcUuid)
    expect((id as RcUuid).value).toBe('123e4567-e89b-12d3-a456-426614174abc')
  })
})

describe('a wrapper class', () => {
  const classes = { RcDate, RcTimestamp, RcDecimal, RcUuid }
  const texts = {
    RcDate: '2026-11-23',
    RcTimestamp: '2026-11-23T01:02:03.000000001Z',
    RcDecimal: '1.50',
    RcUuid: '123e4567-e89b-12d3-a456-426614174000',
  }
  const invalid = {
    RcDate: ['2023-02-29', 'ERR_INVALID_DATE'],
    RcTimestamp: ['2016-12-31T23:59:60Z', 'ERR_INVALID_TIMESTAMP'],
    RcDecimal: ['1e5', 'ERR_INVALID_DECIMAL'],
    RcUuid: ['not-a-uuid', 'ERR_INVALID_UUID'],
  } as const
  const names = ['RcDate', 'RcTimestamp', 'RcDecimal', 'RcUuid'] as const

  it('makes an instance with from(text), which returns a Result', () => {
    for (const name of names) {
      const made = classes[name].from(texts[name])
      expect(made.isOk(), name).toBe(true)
      const instance = made.unwrap()
      expect(instance).toBeInstanceOf(classes[name])
      expect(Object.getOwnPropertyDescriptor(instance, 'value')).toEqual({
        value: texts[name],
        writable: false,
        enumerable: true,
        configurable: false,
      })
      expect(Object.keys(instance)).toEqual(['value'])
      expect(String(instance)).toBe(texts[name])
      expect(JSON.stringify(instance)).toBe(JSON.stringify(texts[name]))
      expect(inspect(instance)).toBe(`${name}(${texts[name]})`)
      expect(Object.isFrozen(instance)).toBe(true)
      expect(Object.isFrozen(classes[name])).toBe(true)
      expect(Object.isFrozen(classes[name].prototype)).toBe(true)
    }
  })

  it('refuses text that encrypt would refuse, with an Err and no throw', () => {
    for (const name of names) {
      const [text, code] = invalid[name]
      const refused = classes[name].from(text)
      expect(refused.err()?.code, name).toBe(code)
      expect(refused.err()?.message).not.toContain(text)
      for (const notText of [20261123, undefined, null, {}, [text], 1n]) {
        // @ts-expect-error: `from` takes a string.
        expect(classes[name].from(notText).err()?.code, name).toBe(code)
      }
    }
    expect(RcDecimal.from('NaN').err()?.code).toBe('ERR_NON_FINITE_DECIMAL')
    expect(RcDate.from('\uD800').err()?.code).toBe(
      'recipher_js::unpaired_surrogate',
    )
  })

  it('works taken off its class', () => {
    const days = ['2026-11-23', '2026-11-24'].map(RcDate.from)
    expect(days.map((day) => day.unwrap().value)).toEqual([
      '2026-11-23',
      '2026-11-24',
    ])
  })

  it('throws a TypeError that names from(..) for new, for any argument', () => {
    for (const name of names) {
      const cls = classes[name] as unknown as new (text: unknown) => object
      for (const argument of [texts[name], 20261123]) {
        expect(() => new cls(argument)).toThrow(
          new TypeError(
            `${name} has no public constructor. Make one with ${name}.from(text), which returns a Result.`,
          ),
        )
      }
    }
  })

  it('is like the native classes, which throw for new too', () => {
    for (const cls of [Cipher, Keyset, Ciphertext]) {
      const native = cls as unknown as new () => object
      expect(() => new native()).toThrow()
    }
  })

  it('has a stand-in whose from is the load error, and whose new throws the same', () => {
    const loadError = new RecipherError({
      code: 'recipher_js::load',
      message: 'the native build did not load',
    })
    for (const name of names) {
      const standIn = standInWrapper(name, loadError)
      expect(standIn.name).toBe(name)
      expect(standIn.from(texts[name]).err()).toBe(loadError)
      const cls = classes[name] as unknown as new (text: unknown) => object
      const stand = standIn as unknown as new (text: unknown) => object
      let thrown: unknown
      try {
        new cls(texts[name])
      } catch (error) {
        thrown = error
      }
      expect(() => new stand(texts[name])).toThrow(thrown as Error)
      expect(Object.isFrozen(standIn)).toBe(true)
      expect(Object.isFrozen(standIn.prototype)).toBe(true)
    }
  })
})

describe('an array of values', () => {
  it('is an array of ciphertexts in, an array of values out, in order', async () => {
    const c = await cipher()
    const keyset = c.defaultKeyset()
    const sealed = (await keyset.encrypt(['first', 'second', 'third'])).unwrap()
    expect(sealed).toHaveLength(3)
    expect((await c.decrypt(sealed)).unwrap()).toEqual([
      'first',
      'second',
      'third',
    ])
    expect((await keyset.decrypt(sealed)).unwrap()).toEqual([
      'first',
      'second',
      'third',
    ])
  })

  it('opens each element on its own', async () => {
    const c = await cipher()
    const sealed = (await c.defaultKeyset().encrypt([1n, 2n, 3n])).unwrap()
    const second = sealed[1]
    expect(second).toBeDefined()
    if (second !== undefined) {
      expect((await c.decrypt(second)).unwrap()).toBe(2n)
    }
  })

  it('may mix types', async () => {
    const c = await cipher()
    const sealed = (
      await c.defaultKeyset().encrypt(['a', 1n, true, 1.5] as const)
    ).unwrap()
    expect((await c.decrypt(sealed)).unwrap()).toEqual(['a', 1n, true, 1.5])
  })

  it('is empty in, empty out', async () => {
    const c = await cipher()
    const sealed = (await c.defaultKeyset().encrypt([] as string[])).unwrap()
    expect(sealed).toEqual([])
    expect((await c.decrypt(sealed)).unwrap()).toEqual([])
  })

  it('is refused when it has a hole, to encrypt or to decrypt', async () => {
    const c = await cipher()
    const keyset = c.defaultKeyset()
    // biome-ignore lint/suspicious/noSparseArray: a hole is the case.
    const holed = await keyset.encrypt(['a', , 'b'] as string[])
    expect(holed.err()?.code).toBe('recipher_js::sparse_array')
    const empty = await keyset.encrypt(new Array<string>(3))
    expect(empty.err()?.code).toBe('recipher_js::sparse_array')

    const sealed = (await keyset.encrypt('a')).unwrap()
    // biome-ignore lint/suspicious/noSparseArray: a hole is the case.
    const opened = await c.decrypt([sealed, , sealed] as (typeof sealed)[])
    expect(opened.err()?.code).toBe('recipher_js::sparse_array')
  })

  it('never reads a hole through a polluted Array.prototype', async () => {
    const c = await cipher()
    const keyset = c.defaultKeyset()
    const other = (await keyset.encrypt('not passed')).unwrap()
    const sealed = (await keyset.encrypt('a')).unwrap()
    try {
      Object.defineProperty(Array.prototype, '1', {
        value: 'injected',
        configurable: true,
      })
      // biome-ignore lint/suspicious/noSparseArray: a hole is the case.
      const holed = await keyset.encrypt(['a', , 'b'] as string[])
      expect(holed.err()?.code).toBe('recipher_js::sparse_array')

      // A ciphertext the caller never passed is not decrypted.
      Object.defineProperty(Array.prototype, '1', {
        value: other,
        configurable: true,
      })
      // biome-ignore lint/suspicious/noSparseArray: a hole is the case.
      const opened = await c.decrypt([sealed, , sealed] as (typeof sealed)[])
      expect(opened.err()?.code).toBe('recipher_js::sparse_array')
    } finally {
      Reflect.deleteProperty(Array.prototype, '1')
    }
  })

  it('is refused whole when one element is refused', async () => {
    const keyset = (await cipher()).defaultKeyset()
    // @ts-expect-error: an array inside an array is not a value.
    const result = await keyset.encrypt(['fine', ['nested']])
    expect(result.err()?.code).toBe('recipher_js::not_a_scalar')
  })
})

describe('a JSON document', () => {
  it('round-trips as one ciphertext', async () => {
    const c = await cipher()
    const card = {
      number: '4111 1111 1111 1111',
      expiry: { month: 4, year: 2031 },
      tags: ['a', 'b'],
      active: true,
      note: null,
    }
    const sealed = (await c.defaultKeyset().encrypt(json(card))).unwrap()
    expect((await c.decrypt(sealed)).unwrap()).toEqual(card)
  })

  it('keeps an integer outside the safe range as a bigint', async () => {
    const c = await cipher()
    const document = { big: 18446744073709551615n, small: 5n }
    const sealed = (await c.defaultKeyset().encrypt(json(document))).unwrap()
    // The safe integer comes back as a number. The big one comes back as a
    // bigint.
    expect((await c.decrypt(sealed)).unwrap()).toEqual({
      big: 18446744073709551615n,
      small: 5,
    })
  })

  /** The JSON text a document is stored as: what another SDK reads. */
  async function storedText(document: Parameters<typeof json>[0]) {
    const c = await cipher()
    const sealed = (await c.defaultKeyset().encrypt(json(document))).unwrap()
    // With no kind named, the stored bytes decrypt as their text.
    const untyped = Ciphertext.fromBytes(sealed.toBytes()).unwrap()
    return (await c.decrypt(untyped)).unwrap()
  }

  /** The code and message of the `Err` that encrypting `document` gives. */
  async function refusal(document: unknown) {
    const keyset = (await cipher()).defaultKeyset()
    const result = await keyset.encrypt(json(document as never))
    expect(result.isErr()).toBe(true)
    return { code: result.err()?.code, message: result.err()?.message ?? '' }
  }

  it('stores a whole number as an integer, at every size', async () => {
    // For an integer field, a reader in Go or Rust accepts `5000000000`, and
    // refuses `5000000000.0`.
    expect(await storedText({ n: 5000000000 })).toBe('{"n":5000000000}')
    const now = Date.now()
    expect(await storedText({ t: now })).toBe(`{"t":${now}}`)
    expect(
      await storedText([
        5,
        -5,
        4294967296,
        -5000000000,
        Number.MAX_SAFE_INTEGER,
        Number.MIN_SAFE_INTEGER,
        -0,
      ]),
    ).toBe('[5,-5,4294967296,-5000000000,9007199254740991,-9007199254740991,0]')
  })

  it('stores any other number as a float', async () => {
    const text = await storedText([1.5, 2 ** 64, -(2 ** 64), 1e20, -1e20])
    expect(JSON.parse(text as string)).toEqual([
      1.5,
      2 ** 64,
      -(2 ** 64),
      1e20,
      -1e20,
    ])
    // Each has a fraction or an exponent, so no reader reads an integer.
    for (const number of (text as string).slice(1, -1).split(',')) {
      expect(number).toMatch(/[.e]/)
    }
  })

  it('stores a bigint as its digits, within 64 bits', async () => {
    expect(
      await storedText([
        5n,
        2n ** 53n,
        -(2n ** 63n),
        2n ** 63n,
        2n ** 64n - 1n,
      ]),
    ).toBe(
      '[5,9007199254740992,-9223372036854775808,9223372036854775808,18446744073709551615]',
    )
  })

  it('stores the members of an object sorted by key', async () => {
    expect(await storedText({ b: 1, a: 2, c: { z: 1, y: 2 } })).toBe(
      '{"a":2,"b":1,"c":{"y":2,"z":1}}',
    )
    const c = await cipher()
    const sealed = (
      await c.defaultKeyset().encrypt(json({ b: 1, a: 2 }))
    ).unwrap()
    const opened = (await c.decrypt(sealed)).unwrap()
    expect(Object.keys(opened as object)).toEqual(['a', 'b'])
  })

  it('opens an integer as a number in the safe range, and as a bigint outside it', async () => {
    const c = await cipher()
    const document = {
      safe: 9007199254740991n,
      negative: -9007199254740991n,
      edge: 2n ** 53n,
      least: -(2n ** 63n),
      most: 2n ** 64n - 1n,
      float: 1.5,
      whole: 5000000000,
      nested: [{ deep: 2n ** 60n, small: 7n }],
    }
    const sealed = (await c.defaultKeyset().encrypt(json(document))).unwrap()
    expect((await c.decrypt(sealed)).unwrap()).toStrictEqual({
      edge: 9007199254740992n,
      float: 1.5,
      least: -9223372036854775808n,
      most: 18446744073709551615n,
      negative: -9007199254740991,
      nested: [{ deep: 1152921504606846976n, small: 7 }],
      safe: 9007199254740991,
      whole: 5000000000,
    })
  })

  it('opens a document another SDK wrote, whatever its numbers', async () => {
    const c = await cipher()
    const keyset = c.defaultKeyset()
    // Encrypted as the engine encrypts a document: as its JSON text.
    const sealed = (
      await keyset.encrypt(
        '{"float":5.0,"big":1e20,"id":18446744073709551615,"n":-3}',
      )
    ).unwrap()
    const stored = Ciphertext.fromBytes(sealed.toBytes(), kinds.json).unwrap()
    expect((await c.decrypt(stored)).unwrap()).toStrictEqual({
      big: 1e20,
      float: 5,
      id: 18446744073709551615n,
      n: -3,
    })
  })

  it('refuses a whole number from 2^53 up to 2^64, and asks for a bigint', async () => {
    for (const unsafe of [
      2 ** 53,
      2 ** 60,
      2 ** 64 - 2048,
      -(2 ** 53),
      -(2 ** 63),
    ]) {
      const refused = await refusal({ n: unsafe })
      expect(refused.code).toBe('recipher_js::not_json')
      expect(refused.message).toContain('bigint')
      // The message contains no part of the value.
      expect(refused.message).not.toMatch(/\d{6}/)
    }
  })

  it('refuses a whole number below -2^63 and above -2^64, and asks for no bigint', async () => {
    // -2^63 - 1 is not a `number`: it rounds to -2^63. The first `number`
    // below -2^63 is -2^63 - 2048, and the last above -2^64 is
    // -2^64 + 2048.
    for (const number of [-(2 ** 63) - 2048, -1e19, -(2 ** 64) + 2048]) {
      const refused = await refusal({ n: number })
      expect(refused.code).toBe('recipher_js::not_json')
      expect(refused.message).toContain('no exact form')
      expect(refused.message).not.toContain('Pass a `bigint`')
      expect(refused.message).not.toMatch(/\d{6}/)
    }
    // -2^63 is the least `bigint` a document can contain.
    const c = await cipher()
    const sealed = (
      await c.defaultKeyset().encrypt(json({ n: -(2n ** 63n) }))
    ).unwrap()
    expect((await c.decrypt(sealed)).unwrap()).toStrictEqual({
      n: -(2n ** 63n),
    })
  })

  it('refuses a number that is not finite', async () => {
    for (const number of [Number.NaN, Infinity, -Infinity]) {
      const refused = await refusal([number])
      expect(refused.code).toBe('recipher_js::not_json')
      expect(refused.message).toContain('not finite')
    }
  })

  it('refuses a bigint outside 64 bits, at every size', async () => {
    for (const wide of [2n ** 64n, -(2n ** 63n) - 1n, 2n ** 200n]) {
      const refused = await refusal({ id: wide })
      expect(refused.code).toBe('recipher_js::not_json')
      expect(refused.message).toContain('64-bit')
      expect(refused.message).not.toMatch(/\d{6}/)
    }
  })

  it('refuses a value with no JSON form', async () => {
    const keyset = (await cipher()).defaultKeyset()
    // @ts-expect-error: bytes are not JSON.
    const result = await keyset.encrypt(json({ b: new Uint8Array([1]) }))
    expect(result.err()?.code).toBe('recipher_js::not_json')
    for (const value of [
      undefined,
      Buffer.from('4111 1111'),
      new Uint16Array(2),
      new Date('2031-04-01T00:00:00Z'),
      RcDate.from('2031-04-01').unwrap(),
      RcTimestamp.from('2031-04-01T00:00:00.000000001Z').unwrap(),
      RcDecimal.from('4111.1111').unwrap(),
      RcUuid.from('123e4567-e89b-12d3-a456-426614174000').unwrap(),
    ]) {
      for (const document of [value, [value], { member: value }]) {
        const refused = await refusal(document)
        expect(refused.code).toBe('recipher_js::not_json')
        expect(refused.message).not.toMatch(/4111|2031|123e4567/)
      }
    }
  })

  it('refuses a function and a symbol', async () => {
    for (const value of [() => 1, Symbol('s')]) {
      expect((await refusal({ member: value })).code).toBe(
        'recipher_js::not_a_value',
      )
    }
  })

  it('reads a document by the rules for any value', async () => {
    const cases: [unknown, string][] = [
      [new Map([['k', 1]]), 'recipher_js::not_plain'],
      [new (class Card {})(), 'recipher_js::not_plain'],
      // biome-ignore lint/suspicious/noSparseArray: a hole is the case.
      [[1, , 3], 'recipher_js::sparse_array'],
      [{ text: '\uD800' }, 'recipher_js::unpaired_surrogate'],
      [JSON.parse('{"__proto__":1}'), 'recipher_js::reserved_key'],
    ]
    for (const [document, code] of cases) {
      expect((await refusal(document)).code).toBe(code)
    }
    const cycle: unknown[] = []
    cycle.push(cycle)
    expect((await refusal(cycle)).code).toBe('recipher_js::too_deep')
  })

  it('encrypts one Json more than once', async () => {
    const c = await cipher()
    const keyset = c.defaultKeyset()
    const wrapped = json({ id: 2n ** 64n - 1n })
    const sealed = (await keyset.encrypt([wrapped, wrapped])).unwrap()
    expect((await c.decrypt(sealed)).unwrap()).toEqual([
      { id: 18446744073709551615n },
      { id: 18446744073709551615n },
    ])
    expect(
      (await c.decrypt((await keyset.encrypt(wrapped)).unwrap())).unwrap(),
    ).toEqual({ id: 18446744073709551615n })
  })

  it('builds a decrypted document from own properties, past a polluted prototype', async () => {
    const c = await cipher()
    const sealed = (
      await c
        .defaultKeyset()
        .encrypt(json({ leak: 'secret', list: ['secret'] }))
    ).unwrap()
    let captured = 'untouched'
    const capture = {
      set(value: string) {
        captured = value
      },
      configurable: true,
    }
    Object.defineProperty(Object.prototype, 'leak', capture)
    Object.defineProperty(Array.prototype, '0', capture)
    try {
      const opened = (await c.decrypt(sealed)).unwrap() as {
        leak: string
        list: string[]
      }
      expect(captured).toBe('untouched')
      expect(Object.hasOwn(opened, 'leak')).toBe(true)
      expect(opened.list[0]).toBe('secret')
    } finally {
      Reflect.deleteProperty(Object.prototype, 'leak')
      Reflect.deleteProperty(Array.prototype, '0')
    }
  })

  it('read back from stored bytes with kinds.json, opens as the document', async () => {
    const c = await cipher()
    const document = { id: 18446744073709551615n, name: 'Ada' }
    const sealed = (await c.defaultKeyset().encrypt(json(document))).unwrap()
    const stored = Ciphertext.fromBytes(sealed.toBytes(), kinds.json).unwrap()
    expect((await c.decrypt(stored)).unwrap()).toEqual(document)
    // With no kind named, the bytes say only that the value is text.
    const untyped = Ciphertext.fromBytes(sealed.toBytes()).unwrap()
    expect((await c.decrypt(untyped)).unwrap()).toBe(
      '{"id":18446744073709551615,"name":"Ada"}',
    )
  })

  it('nests 127 levels deep and refuses 128 as a value, not as damage', async () => {
    const keyset = (await cipher()).defaultKeyset()
    const nested = (depth: number) => {
      let value: unknown[] = []
      for (let level = 1; level < depth; level++) {
        value = [value]
      }
      return value
    }
    // biome-ignore lint/suspicious/noExplicitAny: a nested array of any depth.
    expect((await keyset.encrypt(json(nested(127) as any))).isOk()).toBe(true)
    // biome-ignore lint/suspicious/noExplicitAny: a nested array of any depth.
    const deep = await keyset.encrypt(json(nested(128) as any))
    expect(deep.err()?.code).toBe('recipher_js::too_deep')
    expect(deep.err()?.message).toContain('127 levels')
  })

  it('writes a large float as a float, so a document read back encrypts again', async () => {
    const c = await cipher()
    for (const document of [
      { x: 1e20 },
      { x: Number.MAX_VALUE },
      JSON.parse('{"x":6.02e23}'),
    ]) {
      const sealed = (await c.defaultKeyset().encrypt(json(document))).unwrap()
      const opened = (await c.decrypt(sealed)).unwrap()
      expect(opened).toEqual(document)
      expect(
        (await c.defaultKeyset().encrypt(json(opened as never))).isOk(),
      ).toBe(true)
    }
  })

  it('refuses a reserved property name, naming the rule, both ways', async () => {
    const c = await cipher()
    const keyset = c.defaultKeyset()
    for (const text of [
      '{"constructor":1}',
      '{"prototype":1}',
      '{"__proto__":{"inherited":1}}',
    ]) {
      const refused = await keyset.encrypt(json(JSON.parse(text)))
      expect(refused.err()?.code).toBe('recipher_js::reserved_key')
      // A document another SDK wrote, encrypted as the engine encrypts one:
      // as its JSON text.
      const sealed = (await keyset.encrypt(text)).unwrap()
      const stored = Ciphertext.fromBytes(sealed.toBytes(), kinds.json).unwrap()
      const opened = await c.decrypt(stored)
      expect(opened.err()?.code).toBe('recipher_js::reserved_key')
    }
  })

  it('reads the document when json(..) is called', async () => {
    const c = await cipher()
    const document = { a: 1 }
    const wrapped = json(document)
    document.a = 2
    const sealed = (await c.defaultKeyset().encrypt(wrapped)).unwrap()
    expect((await c.decrypt(sealed)).unwrap()).toEqual({ a: 1 })
    expect(String(wrapped)).toBe('Json(***)')
  })
})

describe('a ciphertext read back with a kind', () => {
  it('opens as the kind, at any integer width that holds the value', async () => {
    const c = await cipher()
    const sealed = (await c.defaultKeyset().encrypt(42n)).unwrap()
    const stored = Ciphertext.fromBytes(sealed.toBytes(), kinds.int64).unwrap()
    // A kind from `kinds` is not nullable, so the type allows no null.
    const opened: bigint = (await c.decrypt(stored)).unwrap()
    expect(opened).toBe(42n)
    // `nullable(..)` of the kind reads a value the same way.
    const maybe = Ciphertext.fromBytes(
      sealed.toBytes(),
      nullable(kinds.int64),
    ).unwrap()
    expect((await c.decrypt(maybe)).unwrap()).toBe(42n)
  })

  it('opens a UUID with kinds.uuid, and refuses its text', async () => {
    const c = await cipher()
    const keyset = c.defaultKeyset()
    const text = '123e4567-e89b-12d3-a456-426614174000'
    const sealed = (await keyset.encrypt(RcUuid.from(text).unwrap())).unwrap()
    const stored = Ciphertext.fromBytes(sealed.toBytes(), kinds.uuid).unwrap()
    const opened: RcUuid = (await c.decrypt(stored)).unwrap()
    expect(opened.value).toBe(text)

    // The same UUID as a string is text, not a UUID.
    const asText = (await keyset.encrypt(text)).unwrap()
    const refused = await c.decrypt(
      Ciphertext.fromBytes(asText.toBytes(), kinds.uuid).unwrap(),
    )
    expect(refused.err()?.code).toBe('recipher_js::opened_type')
  })

  it('refuses a value sealed as another type', async () => {
    const c = await cipher()
    const sealed = (await c.defaultKeyset().encrypt('text')).unwrap()
    const stored = Ciphertext.fromBytes(sealed.toBytes(), kinds.int64).unwrap()
    const opened = await c.decrypt(stored)
    expect(opened.err()?.code).toBe('recipher_js::opened_type')
  })

  it('refuses something that is not a kind', () => {
    const bytes = new Uint8Array(4)
    // A kind is plain data, so this compiles. The addon checks the name.
    const result = Ciphertext.fromBytes(bytes, { name: 'nothing' })
    expect(result.err()?.code).toBe('recipher_js::not_a_kind')
  })

  // Rust's `encrypt_tree(None::<i64>, ())` and
  // `encrypt_tree(None::<String>, ())`, with the test cipher's default
  // seed. `encrypt` makes no ciphertext of a null.
  const storedNulls = {
    int64:
      '0100000000000000000000000000000000dc75c7b191eb522525c852ef1493f7e1200072783bd959e42d8eaeb83ab721201403719fc0dbe09abdba81844e94f13db74e02befb4a4b5a8db027a9d9fca71b4c03103795dad9c1104f0284aad4363edd919cccb147379f',
    string:
      '0100000000000000000000000000000000e1773ad44d8f0dbe1b2d800b2b033b4820006601100222817a44acb38f4ef4eb433c161e89354e533cac263ef2a228e1eb9d02d6843cafa43e606546e44008c19c1e48acf3fe69a1d1f249c92fa4019a',
  }

  it('reads a stored null as null with nullable(..), of any width', async () => {
    const c = await cipher()
    for (const [bytes, kind] of [
      [storedNulls.int64, nullable(kinds.int64)],
      [storedNulls.string, nullable(kinds.string)],
      [storedNulls.int64, nullable(kinds.boolean)],
    ] as const) {
      const stored = Ciphertext.fromBytes(Buffer.from(bytes, 'hex'), kind)
      const opened: bigint | string | boolean | null = (
        await c.decrypt(stored.unwrap())
      ).unwrap()
      expect(opened, kind.name).toBeNull()
    }
  })

  it('refuses a stored null with a kind that is not nullable', async () => {
    const c = await cipher()
    for (const [bytes, kind] of [
      [storedNulls.int64, kinds.int64],
      [storedNulls.string, kinds.string],
    ] as const) {
      const stored = Ciphertext.fromBytes(Buffer.from(bytes, 'hex'), kind)
      const opened = await c.decrypt(stored.unwrap())
      expect(opened.err()?.code, kind.name).toBe('recipher_js::opened_null')
      expect(opened.err()?.help).toContain('nullable(kinds.int64)')
    }
    // With no kind, a stored null decrypts as null, as any value decrypts
    // as the type it was stored as.
    const untyped = Ciphertext.fromBytes(Buffer.from(storedNulls.int64, 'hex'))
    expect((await c.decrypt(untyped.unwrap())).unwrap()).toBeNull()
  })

  it('is frozen from nullable(..), as each of `kinds` is', () => {
    const kind = nullable(kinds.int64)
    expect(kind).toEqual({ name: 'int64', nullable: true })
    expect(Object.isFrozen(kind)).toBe(true)
    expect(nullable(kind)).toEqual(kind)
  })

  it('refuses a nullable kind that nullable(..) did not write', () => {
    const bytes = new Uint8Array(4)
    for (const kind of [
      { name: 'int64', nullable: false },
      { name: 'int64', nullable: null },
      { name: 'int64', nullable: 'yes' },
      { name: 'int64', nullable: true, extra: 1 },
      { name: 'int64', nulable: true },
      { nullable: true },
    ]) {
      // @ts-expect-error: a kind is one of `kinds`, or `nullable(..)` of one.
      const result = Ciphertext.fromBytes(bytes, kind)
      expect(result.err()?.code, JSON.stringify(kind)).toBe(
        'recipher_js::not_a_kind',
      )
    }
  })

  it('nullable(..) of something that is not a kind is refused, without a throw', async () => {
    const bytes = new Uint8Array(4)
    const throwing = {
      get name(): string {
        throw new Error('no name')
      },
    }
    for (const notAKind of [null, undefined, 'int64', 5, throwing]) {
      // @ts-expect-error: `nullable` takes a kind.
      const kind = nullable(notAKind)
      expect(Ciphertext.fromBytes(bytes, kind).err()?.code).toBe(
        'recipher_js::not_a_kind',
      )
      const keyset = (await cipher()).defaultKeyset()
      const result = await keyset.encrypt(34, { kind })
      expect(result.err()?.code).toBe('recipher_js::not_a_kind')
    }
  })

  it('takes each of `kinds`, and no other name the engine has', async () => {
    const c = await cipher()
    const bytes = (await c.defaultKeyset().encrypt('text')).unwrap().toBytes()
    for (const kind of Object.values(kinds)) {
      expect(Ciphertext.fromBytes(bytes, kind).isOk(), kind.name).toBe(true)
      const maybe = Ciphertext.fromBytes(bytes, nullable(kind))
      expect(maybe.isOk(), kind.name).toBe(true)
    }
    // The engine has these names too. No ciphertext decrypts as one, so
    // the package has no kind for it.
    const named = new Set<string>(Object.values(kinds).map((kind) => kind.name))
    for (const name of ['uuid', 'array', 'object']) {
      if (named.has(name)) continue
      const result = Ciphertext.fromBytes(bytes, { name })
      expect(result.err()?.code, name).toBe('recipher_js::not_a_kind')
    }
    expect(named.has('array') || named.has('object')).toBe(false)
  })
})

describe('a declared kind', () => {
  it('stores a whole number as the integer kind, and decrypts as a bigint', async () => {
    const c = await cipher()
    const sealed = (
      await c.defaultKeyset().encrypt(34, { kind: kinds.uint64 })
    ).unwrap()
    expect((await c.decrypt(sealed)).unwrap()).toBe(34n)
    // The stored bytes are those of an integer, so an integer kind reads
    // them back. A crate test checks that the integer is a uint64.
    const stored = Ciphertext.fromBytes(sealed.toBytes(), kinds.uint64).unwrap()
    expect((await c.decrypt(stored)).unwrap()).toBe(34n)
  })

  it('refuses a whole number outside the safe range for every integer kind, and asks for a bigint', async () => {
    const keyset = (await cipher()).defaultKeyset()
    const integers = [
      kinds.int8,
      kinds.int16,
      kinds.int32,
      kinds.int64,
      kinds.int128,
      kinds.uint8,
      kinds.uint16,
      kinds.uint32,
      kinds.uint64,
      kinds.uint128,
    ]
    // 2^53 and the numbers past it, on both sides of zero. Such a number
    // may not keep the digits that were written: 12345678901234567890 is
    // stored as 12345678901234567168.
    const unsafe = [
      2 ** 53,
      -(2 ** 53),
      // biome-ignore lint/correctness/noPrecisionLoss: the number has lost digits, as a caller's can.
      12345678901234567890,
      -1e20,
      1e30,
      Number.MAX_VALUE,
    ]
    for (const kind of integers) {
      for (const number of unsafe) {
        const result = await keyset.encrypt(number, { kind })
        const error = result.err()
        expect(error?.code, `${kind.name} ${number}`).toBe(
          'recipher_js::unsafe_integer',
        )
        expect(error?.help).toContain('bigint')
        expect(error?.message).not.toContain(String(number))
      }
    }
    // In an array, the whole array is refused.
    const many = await keyset.encrypt([1, 2 ** 60], { kind: kinds.int64 })
    expect(many.err()?.code).toBe('recipher_js::unsafe_integer')
  })

  it('takes a whole number at the edge of the safe range, and a large float as a float', async () => {
    const c = await cipher()
    const edge = (
      await c
        .defaultKeyset()
        .encrypt([Number.MAX_SAFE_INTEGER, Number.MIN_SAFE_INTEGER], {
          kind: kinds.int64,
        })
    ).unwrap()
    expect((await c.decrypt(edge)).unwrap()).toEqual([
      9007199254740991n,
      -9007199254740991n,
    ])
    const float = (
      await c.defaultKeyset().encrypt(2 ** 60, { kind: kinds.float64 })
    ).unwrap()
    expect((await c.decrypt(float)).unwrap()).toBe(2 ** 60)
  })

  it('applies to each value of an array', async () => {
    const c = await cipher()
    const sealed = (
      await c.defaultKeyset().encrypt([1, 2n, 3], { kind: kinds.int32 })
    ).unwrap()
    expect((await c.decrypt(sealed)).unwrap()).toEqual([1n, 2n, 3n])
  })

  it('takes a value of its own type unchanged', async () => {
    const c = await cipher()
    const sealed = (
      await c.defaultKeyset().encrypt('Ada', { kind: kinds.string })
    ).unwrap()
    expect((await c.decrypt(sealed)).unwrap()).toBe('Ada')
    const document = (
      await c.defaultKeyset().encrypt(json({ a: 1 }), { kind: kinds.json })
    ).unwrap()
    expect((await c.decrypt(document)).unwrap()).toEqual({ a: 1 })
  })

  it('refuses a value that does not convert exactly, without the value', async () => {
    const keyset = (await cipher()).defaultKeyset()
    const result = await keyset.encrypt(34.5, { kind: kinds.uint64 })
    expect(result.isErr()).toBe(true)
    expect(result.err()?.code).toMatch(/^stack_encrypt::/)
    expect(result.err()?.message).not.toContain('34.5')
    // The help is about the conversion, not about what one value holds.
    expect(result.err()?.help).toContain('declared kind')
    expect(result.err()?.help).not.toContain('separately')
  })

  it('refuses a null of a nullable fixed-width kind until #2023', async () => {
    // Issue #2023 changes the engine to encrypt a null declared as
    // `nullable(..)` of a fixed-width kind as a padded typed null, as a
    // record field with `"null": "sealed"` stores one. Until that change
    // merges, the engine refuses it. When it merges, this test fails:
    // change it to check that the null encrypts and decrypts as null.
    const keyset = (await cipher()).defaultKeyset()
    for (const kind of [
      nullable(kinds.int64),
      nullable(kinds.boolean),
      nullable(kinds.timestamp),
      nullable(kinds.decimal),
      nullable(kinds.uuid),
    ]) {
      const result = await keyset.encrypt(null, { kind })
      expect(result.err()?.code, kind.name).toBe('recipher_js::null_value')
      // The help does not suggest the call that was just refused.
      expect(result.err()?.help).toContain('database `NULL`')
      expect(result.err()?.help).toContain('once the engine')
      expect(result.err()?.help).not.toContain('nullable(')
    }
  })

  it('refuses a null of a plain fixed-width kind, and suggests nullable(..)', async () => {
    const keyset = (await cipher()).defaultKeyset()
    for (const kind of [kinds.int64, kinds.boolean, kinds.timestamp]) {
      // @ts-expect-error: a plain kind takes no null.
      const result = await keyset.encrypt(null, { kind })
      expect(result.err()?.code, kind.name).toBe('recipher_js::null_value')
      expect(result.err()?.help).toContain('nullable(kinds.int64)')
    }
  })

  it('encrypts a value with a nullable kind as the plain kind would', async () => {
    const c = await cipher()
    const sealed = (
      await c
        .defaultKeyset()
        .encrypt([34, 35n], { kind: nullable(kinds.uint64) })
    ).unwrap()
    expect((await c.decrypt(sealed)).unwrap()).toEqual([34n, 35n])
    // The stored bytes are those of the plain kind.
    const bytes = sealed.map((ciphertext) => ciphertext.toBytes())
    const plain = Ciphertext.fromBytes(
      bytes[0] ?? new Uint8Array(),
      kinds.uint64,
    )
    expect((await c.decrypt(plain.unwrap())).unwrap()).toBe(34n)
    const text = (
      await c.defaultKeyset().encrypt('Ada', { kind: nullable(kinds.string) })
    ).unwrap()
    expect((await c.decrypt(text)).unwrap()).toBe('Ada')
  })

  it('is refused for json when the value is not a json(..)', async () => {
    const keyset = (await cipher()).defaultKeyset()
    // @ts-expect-error: only a `json(..)` value has the kind `json`.
    const text = await keyset.encrypt('{"a":1}', { kind: kinds.json })
    expect(text.err()?.code).toBe('recipher_js::json_kind')
    // @ts-expect-error: a `json(..)` value has the kind `json`.
    const document = await keyset.encrypt(json({ a: 1 }), {
      kind: kinds.string,
    })
    expect(document.err()?.code).toBe('recipher_js::json_kind')
  })

  it('refuses options other than one kind from kinds', async () => {
    const keyset = (await cipher()).defaultKeyset()
    for (const options of [
      kinds.uint64,
      'uint64',
      { kind: kinds.uint64, context: 'users' },
      {},
      null,
    ]) {
      // @ts-expect-error: the options are `{ kind }`.
      const result = await keyset.encrypt(34, options)
      expect(result.err()?.code).toBe('recipher_js::options')
    }
    // The type checker takes any `{ name }` as a kind, so this check is
    // made when the call runs.
    const unknown = await keyset.encrypt(34, { kind: { name: 'text' } })
    expect(unknown.err()?.code).toBe('recipher_js::not_a_kind')
  })
})

describe('refusals', () => {
  it('UUID text that is not hyphenated hex, as an Err', async () => {
    const keyset = (await cipher()).defaultKeyset()
    for (const text of [
      // One digit short.
      '123e4567-e89b-12d3-a456-42661417400',
      // In braces.
      '{123e4567-e89b-12d3-a456-426614174000}',
      // A digit that is not hex.
      '123e4567-e89b-12d3-a456-42661417400g',
    ]) {
      // `from` refuses the text, so no `RcUuid` holds it.
      const made = RcUuid.from(text)
      expect(made.err()?.code, text).toBe('ERR_INVALID_UUID')
      expect(made.err()?.message, text).not.toContain(text)
      // An object made without the constructor still passes `instanceof`,
      // so `encrypt` checks the text again.
      const forged: RcUuid = Object.create(RcUuid.prototype)
      Object.defineProperty(forged, 'value', { value: text, enumerable: true })
      const pending = keyset.encrypt(forged)
      // A synchronous throw would fail the line above. This line fails if
      // `encrypt` returns a settled `Result` instead of a promise. `await`
      // passes a value that is not a promise through unchanged, so the
      // assertions below would still pass.
      expect(pending, text).toBeInstanceOf(Promise)
      const result = await pending
      expect(result.isErr(), text).toBe(true)
      expect(result.err()?.code, text).toBe('ERR_INVALID_UUID')
      expect(result.err()?.message, text).not.toContain(text)
    }
  })

  it('a bigint outside 128 bits, with the code ERR_INTEGER_RANGE', async () => {
    const keyset = (await cipher()).defaultKeyset()
    const result = await keyset.encrypt(2n ** 128n)
    expect(result.isErr()).toBe(true)
    expect(result.err()?.code).toBe('ERR_INTEGER_RANGE')
    expect(result.err()?.message).not.toContain(String(2n ** 128n))
  })

  it('a plain object, which needs json(..)', async () => {
    const keyset = (await cipher()).defaultKeyset()
    // @ts-expect-error: a plain object is not a value.
    const result = await keyset.encrypt({ name: 'Ada' })
    expect(result.err()?.code).toBe('recipher_js::plain_object')
  })

  it('a map, a set and a class instance', async () => {
    const keyset = (await cipher()).defaultKeyset()
    for (const value of [new Map(), new Set(), new (class Thing {})()]) {
      // @ts-expect-error: none of them is a value.
      const result = await keyset.encrypt(value)
      expect(result.err()?.code).toBe('recipher_js::not_plain')
    }
  })

  it('a typed array other than a Uint8Array, at the top or in an array', async () => {
    const keyset = (await cipher()).defaultKeyset()
    // @ts-expect-error: only a Uint8Array is bytes.
    const one = await keyset.encrypt(new Uint16Array(2))
    expect(one.err()?.code).toBe('recipher_js::not_bytes')
    // @ts-expect-error: only a Uint8Array is bytes.
    const many = await keyset.encrypt(['x', new Uint16Array(2)])
    expect(many.err()?.code).toBe('recipher_js::not_bytes')
  })

  it('undefined', async () => {
    const keyset = (await cipher()).defaultKeyset()
    // @ts-expect-error: undefined is not a value.
    const result = await keyset.encrypt(undefined)
    expect(result.err()?.code).toBe('recipher_js::undefined')
    // A lone `null` is refused too, so the help does not suggest one.
    expect(result.err()?.help).toContain('database `NULL`')
    expect(result.err()?.help).not.toContain('`null`')
  })

  it('null with no declared kind, alone or in an array', async () => {
    const keyset = (await cipher()).defaultKeyset()
    for (const result of [
      // @ts-expect-error: a lone null is not a value.
      await keyset.encrypt(null),
      // @ts-expect-error: a lone null is not a value.
      await keyset.encrypt(['fine', null]),
    ]) {
      expect(result.err()?.code).toBe('recipher_js::null_value')
      expect(result.err()?.help).toContain('database `NULL`')
      expect(result.err()?.help).toContain('nullable(kinds.int64)')
    }
  })

  it('null declared as a variable-width kind', async () => {
    const keyset = (await cipher()).defaultKeyset()
    for (const kind of [
      kinds.string,
      kinds.bytes,
      nullable(kinds.string),
      nullable(kinds.bytes),
      nullable(kinds.json),
    ]) {
      // @ts-expect-error: a null of a variable-width kind is not a value.
      const result = await keyset.encrypt(null, { kind })
      expect(result.err()?.code).toBe('recipher_js::null_value')
      // A kind never helps a null of a variable-width type.
      expect(result.err()?.help).toBe(
        'Store a value that is not there as a database `NULL`.',
      )
    }
  })

  it('a string with an unpaired surrogate', async () => {
    const keyset = (await cipher()).defaultKeyset()
    const result = await keyset.encrypt('\uD800')
    expect(result.err()?.code).toBe('recipher_js::unpaired_surrogate')
  })

  it('a getter that throws, without its message', async () => {
    const keyset = (await cipher()).defaultKeyset()
    const document = {
      get secret(): string {
        throw new Error('card 4111 is invalid')
      },
    }
    const result = await keyset.encrypt(json(document))
    expect(result.err()?.code).toBe('recipher_js::threw')
    expect(result.err()?.message).not.toContain('4111')
  })
})
