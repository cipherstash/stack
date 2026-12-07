/**
 * The `Cipher`, `Keyset`, and `Ciphertext` classes, over a fake
 * adapter: none of these tests needs the native build.
 */
import { afterEach, describe, expect, it, vi } from 'vitest'
import { RecipherError } from '../../src/error'
import { Err, err, Ok, ok } from '../../src/result'

type Classes = typeof import('../../src/cipher')

const FAILED = {
  ok: false,
  error: { code: 'stack_encrypt::refused', message: 'refused', fields: {} },
} as const

/** A fake adapter that records each call's arguments. */
function fakeAdapter() {
  const calls: { name: string; args: unknown[] }[] = []
  const record =
    (name: string, result: (args: unknown[]) => unknown) =>
    (...args: unknown[]) => {
      calls.push({ name, args })
      return result(args)
    }
  class NativeKeyset {
    encrypt = record('encrypt', ([value]) =>
      Promise.resolve(value === 'bad' ? FAILED : { ok: true, value: 'sealed' }),
    )
    decrypt = record('keyset.decrypt', () =>
      Promise.resolve({ ok: true, value: 'opened' }),
    )
  }
  class NativeCipher {
    defaultKeyset = () => new NativeKeyset()
    decrypt = record('cipher.decrypt', () => Promise.resolve(FAILED))
  }
  class NativeCiphertext {}
  const adapter = {
    Cipher: {
      create: record('create', () =>
        Promise.resolve({ ok: true, value: new NativeCipher() }),
      ),
    },
    Ciphertext: Object.assign(NativeCiphertext, {
      fromBytes: record('fromBytes', () => ({
        ok: true,
        value: new NativeCiphertext(),
      })),
    }),
    createTesting: record('createTesting', () => Promise.resolve(FAILED)),
  }
  return { adapter, calls, NativeCiphertext }
}

/** The classes over `loaded`, imported fresh. */
async function classesOver(loaded: unknown): Promise<Classes> {
  vi.resetModules()
  vi.doMock('../../src/adapter', () => ({ adapter: loaded }))
  return import('../../src/cipher')
}

afterEach(() => {
  vi.doUnmock('../../src/adapter')
})

describe('the classes over an adapter', () => {
  it('make a cipher, and a keyset from it, from the native results', async () => {
    const { adapter } = fakeAdapter()
    const { Cipher } = await classesOver(ok(adapter))
    const made = await Cipher.create()
    expect(made).toBeInstanceOf(Ok)
    const cipher = made.unwrap()
    expect(String(cipher)).toBe('Cipher')
    expect(String(cipher.defaultKeyset())).toBe('Keyset')
  })

  it('turn a failed native result into an Err of a RecipherError', async () => {
    const { adapter } = fakeAdapter()
    const { Cipher } = await classesOver(ok(adapter))
    const cipher = (await Cipher.create()).unwrap()
    const opened = await cipher.decrypt([])
    expect(opened).toBeInstanceOf(Err)
    const error = opened.err()
    expect(error).toBeInstanceOf(RecipherError)
    expect(error?.code).toBe('stack_encrypt::refused')
    const refused = await cipher.defaultKeyset().encrypt('bad')
    expect(refused.err()?.code).toBe('stack_encrypt::refused')
  })

  it('pass on only the arguments the caller gave', async () => {
    const { adapter, calls } = fakeAdapter()
    const { Cipher, Ciphertext } = await classesOver(ok(adapter))
    const keyset = (await Cipher.create()).unwrap().defaultKeyset()
    await keyset.encrypt('a')
    await keyset.encrypt('a', { kind: 'string' } as never)
    Ciphertext.fromBytes(new Uint8Array(1))
    const args = (name: string) =>
      calls.filter((call) => call.name === name).map((call) => call.args)
    expect(args('encrypt')).toEqual([['a'], ['a', { kind: 'string' }]])
    expect(args('fromBytes')).toEqual([[new Uint8Array(1)]])
  })

  it('recognise the adapter ciphertext, and nothing else', async () => {
    const { adapter, NativeCiphertext } = fakeAdapter()
    const { Ciphertext } = await classesOver(ok(adapter))
    const read = Ciphertext.fromBytes(new Uint8Array(1)).unwrap()
    expect(read).toBeInstanceOf(NativeCiphertext)
    expect(read instanceof Ciphertext).toBe(true)
    expect({} instanceof Ciphertext).toBe(false)
  })

  it('leave no constructor to call', async () => {
    const { adapter } = fakeAdapter()
    const module = await classesOver(ok(adapter))
    const { Cipher, Ciphertext } = module
    expect(typeof Cipher).toBe('object')
    expect('Keyset' in module).toBe(false)
    const cipher = (await Cipher.create()).unwrap()
    // The class's prototype has no `constructor`, so the one an instance
    // finds is `Object`'s.
    expect(cipher.constructor).toBe(Object)
    expect(cipher.defaultKeyset().constructor).toBe(Object)
    const construct = () =>
      Reflect.construct(Ciphertext as unknown as new () => object, [])
    expect(construct).toThrow(/Ciphertext.fromBytes/)
    expect(typeof Ciphertext).toBe('function')
  })

  it('throw a TypeError for a method taken off its object', async () => {
    const { adapter } = fakeAdapter()
    const { Cipher } = await classesOver(ok(adapter))
    const cipher = (await Cipher.create()).unwrap()
    const keyset = cipher.defaultKeyset()
    const { decrypt } = cipher
    const { encrypt } = keyset
    expect(() => decrypt([])).toThrow(TypeError)
    expect(() => encrypt('a')).toThrow(TypeError)
    expect(() => Reflect.apply(decrypt, {}, [[]])).toThrow(TypeError)
  })

  it('are frozen, as are their instances', async () => {
    const { adapter } = fakeAdapter()
    const { Cipher, Ciphertext } = await classesOver(ok(adapter))
    const cipher = (await Cipher.create()).unwrap()
    const keyset = cipher.defaultKeyset()
    for (const value of [
      Cipher,
      Object.getPrototypeOf(cipher),
      Object.getPrototypeOf(keyset),
      Ciphertext,
      cipher,
      keyset,
    ]) {
      expect(Object.isFrozen(value)).toBe(true)
    }
  })
})

describe('the classes when the adapter did not load', () => {
  const error = new RecipherError({
    code: 'recipher_js::load',
    message: 'did not load',
  })

  it('resolve every call to the load error', async () => {
    const { Cipher, Ciphertext, createTesting } = await classesOver(err(error))
    expect((await Cipher.create()).err()).toBe(error)
    expect(Ciphertext.fromBytes(new Uint8Array(4)).err()).toBe(error)
    expect((await createTesting(new Uint8Array(32))).err()).toBe(error)
  })

  it('recognise no value as one of theirs', async () => {
    const { Ciphertext } = await classesOver(err(error))
    expect({} instanceof Ciphertext).toBe(false)
  })
})
