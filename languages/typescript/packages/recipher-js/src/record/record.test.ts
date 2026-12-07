/**
 * The record calls over a fake adapter. The tests check each
 * declaration's plan and the records sent to the adapter. They
 * also check the encrypted records made from its trees. None of these tests
 * needs the native build.
 * `record.adapter.test.ts` runs the same calls on stack-encrypt.
 */
import { inspect } from 'node:util'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { RecipherError } from '../error'
import { kinds, nullable } from '../kinds'
import { err, ok } from '../result'
import {
  type CipherTextNode,
  decodeCipherText,
  encodeCipherText,
} from '../tree'
import { andThen, mapOf, passthrough, sealed, sequenceOf } from '../visitors'

type Cipher = typeof import('../cipher')
type RecordModule = typeof import('./index')

/** A plan entry, as the package writes it for the adapter. */
interface Entry {
  context: string[]
  outputs: string[]
  type?: string
  null?: string
}

/** A fake frame: the place of its value in `frames`. */
type Frames = unknown[]
const frameOf = (frames: Frames, value: unknown) =>
  Uint8Array.of(frames.push(value) - 1)
const framed = (frames: Frames, frame: Uint8Array) => frames[frame[0] ?? -1]

/** The bytes the fake adapter seals `field` to. */
const leafOf = (field: string) => new TextEncoder().encode(`c:${field}`)
/** The bytes of the fake adapter's term for `output` of `field`. */
const termOf = (field: string, output: string) =>
  new TextEncoder().encode(`${output}:${field}`)

/** The tree the fake adapter returns for one source record. */
function recordTree(
  plan: Record<string, Entry>,
  source: Record<string, unknown>,
  frames: Frames,
): CipherTextNode {
  const node = (field: string, output: string): CipherTextNode =>
    output === 'c'
      ? { kind: 'sealed', leaf: leafOf(field) }
      : output === 'passthrough'
        ? { kind: 'passthrough', frame: frameOf(frames, source[field]) }
        : { kind: 'term', term: termOf(field, output) }
  const entries: [string, CipherTextNode][] = []
  for (const [field, entry] of Object.entries(plan)) {
    if (source[field] === null && entry.null === 'sql') {
      continue
    }
    entries.push([
      field,
      {
        kind: 'map',
        entries: entry.outputs.map((output) => [output, node(field, output)]),
      },
    ])
  }
  return { kind: 'map', entries }
}

/**
 * One output of a field in a tree that the package wrote for decrypt: a
 * ciphertext as its text, or a passthrough's frame.
 */
const written = (key: string) =>
  key === 'c'
    ? andThen(sealed, (leaf) =>
        ok<string | Uint8Array>(new TextDecoder().decode(leaf)),
      )
    : andThen(passthrough, (frame) => ok<string | Uint8Array>(frame))

/** The records of a tree that the package wrote: each field's outputs. */
const WRITTEN = sequenceOf(mapOf(() => mapOf(written)))

const FAILED = {
  ok: false,
  error: { code: 'stack_encrypt::plan', message: 'refused', fields: {} },
} as const

/**
 * A fake adapter. Its plan handle keeps the plan object. Its keyset makes
 * a tree from the source records. Its decrypt opens each ciphertext to the
 * text `opened:<field>`, and gives `null` for a missing field that takes a
 * SQL null.
 */
function fakeAdapter(options: { dropRow?: boolean } = {}) {
  const calls: { name: string; args: unknown[] }[] = []
  const frames: Frames = []
  const record =
    (name: string, result: (args: unknown[]) => unknown) =>
    (...args: unknown[]) => {
      calls.push({ name, args })
      return result(args)
    }
  const handle = (plan: Record<string, Entry>): unknown => ({
    plan,
    field: record('RecordPlan.field', ([name]) => ({
      ok: true,
      value: handle({ [String(name)]: plan[String(name)] as Entry }),
    })),
  })
  const read = record('RecordPlan.read', ([plan]) =>
    Object.values(plan as object).some((entry: Entry) => entry.type === 'bad')
      ? FAILED
      : { ok: true, value: handle(plan as Record<string, Entry>) },
  )
  const encryptRecord = record('encryptRecord', ([source, given]) => {
    const { plan } = given as { plan: Record<string, Entry> }
    const elements = (source as Record<string, unknown>[])
      .slice(options.dropRow ? 1 : 0)
      .map((record) => recordTree(plan, record, frames))
    return Promise.resolve({
      ok: true,
      value: encodeCipherText({ kind: 'sequence', elements }).unwrap(),
    })
  })
  const decryptRecord = (name: string) =>
    record(name, ([tree, given]) => {
      const { plan } = given as { plan: Record<string, Entry> }
      const opened = (fields: Map<string, Map<string, string | Uint8Array>>) =>
        Object.fromEntries(
          Object.entries(plan).map(([field, entry]) => {
            const frame = fields.get(field)?.get('passthrough')
            if (frame instanceof Uint8Array) {
              return [field, framed(frames, frame)]
            }
            return [
              field,
              fields.has(field) || entry.null !== 'sql'
                ? `opened:${field}`
                : null,
            ]
          }),
        )
      const records = decodeCipherText(tree as Uint8Array, WRITTEN).unwrap()
      return Promise.resolve({
        ok: true,
        value: records.slice(options.dropRow ? 1 : 0).map(opened),
      })
    })
  class NativeKeyset {
    encryptRecord = encryptRecord
    decryptRecord = decryptRecord('keyset.decryptRecord')
  }
  class NativeCipher {
    defaultKeyset = () => new NativeKeyset()
    decryptRecord = decryptRecord('cipher.decryptRecord')
  }
  const adapter = {
    Cipher: {
      create: record('Cipher.create', () =>
        Promise.resolve({ ok: true, value: new NativeCipher() }),
      ),
    },
    RecordPlan: { read },
    passthroughFrame: (value: unknown) => ({
      ok: true,
      value: frameOf(frames, value),
    }),
    passthroughValue: (frame: Uint8Array) => ({
      ok: true,
      value: framed(frames, frame),
    }),
  }
  const named = (name: string) =>
    calls.filter((call) => call.name === name).map((call) => call.args)
  return { adapter, named, frames }
}

/** The package's classes and record module over `loaded`, imported fresh. */
async function over(loaded: unknown): Promise<Cipher & RecordModule> {
  vi.resetModules()
  vi.doMock('../adapter', () => ({ adapter: loaded }))
  return {
    ...(await import('../cipher')),
    ...(await import('./index')),
  }
}

afterEach(() => {
  vi.doUnmock('../adapter')
})

/** A cipher and the user record, over a fresh fake adapter. */
async function setUp(options: { dropRow?: boolean } = {}) {
  const fake = fakeAdapter(options)
  const module = await over(ok(fake.adapter))
  const { ciphertext, passthrough, record } = module
  const UserRecord = record('users', {
    id: passthrough<bigint>(),
    email: ciphertext(kinds.string, { index: ['equality'] }),
    age: ciphertext(kinds.int32, { index: ['equality', 'ore'] }),
    notes: ciphertext(kinds.string, { null: 'sql' }),
  })
  const cipher = (await module.Cipher.create()).unwrap()
  return { ...fake, module, UserRecord, cipher, keyset: cipher.defaultKeyset() }
}

const user = { id: 1n, email: 'ada@example.com', age: 36n, notes: 'n' }

describe('a declaration', () => {
  it('becomes a plan of its fields, read once', async () => {
    const { UserRecord, keyset, named } = await setUp()
    await keyset.encrypt(user, { record: UserRecord })
    await keyset.encrypt(user, { record: UserRecord })
    expect(named('RecordPlan.read')).toEqual([
      [
        {
          id: { context: ['users', 'id'], outputs: ['passthrough'] },
          email: {
            context: ['users', 'email'],
            outputs: ['c', 'eq'],
            type: 'string',
          },
          age: {
            context: ['users', 'age'],
            outputs: ['c', 'eq', 'ore'],
            type: 'int32',
          },
          notes: {
            context: ['users', 'notes'],
            outputs: ['c'],
            type: 'string',
            null: 'sql',
          },
        },
      ],
    ])
  })

  it('that is not frozen is read again at each call', async () => {
    const { keyset, named } = await setUp()
    const loose = {
      type: 'record',
      name: 'loose',
      fields: { email: { type: 'ciphertext', kind: kinds.string, index: [] } },
    } as const
    await keyset.encrypt({ email: 'a' }, { record: loose })
    await keyset.encrypt({ email: 'b' }, { record: loose })
    expect(named('RecordPlan.read')).toHaveLength(2)
  })

  it('names the declaration when stack-encrypt refuses its plan', async () => {
    const { module, keyset } = await setUp()
    const bad = module.record('bad', {
      x: module.ciphertext({ name: 'bad' } as never),
    })
    const refused = await keyset.encrypt({ x: 'a' } as never, { record: bad })
    expect(refused.err()?.code).toBe('stack_encrypt::plan')
    expect(refused.err()?.record).toBe('bad')
    const checked = module.checkDeclarations([bad])
    expect(checked.err()?.record).toBe('bad')
    expect(module.checkDeclarations([]).isOk()).toBe(true)
  })

  it('of the wrong shape is refused with the field it names', async () => {
    const { module } = await setUp()
    const cases: [unknown, string | undefined][] = [
      [{ type: 'table', name: 't', fields: {} }, undefined],
      [{ type: 'record', name: 7, fields: {} }, undefined],
      [{ type: 'record', name: 't', fields: { a: { type: 'hashed' } } }, 'a'],
      [
        {
          type: 'record',
          name: 't',
          fields: { a: { type: 'ciphertext', kind: nullable(kinds.int64) } },
        },
        'a',
      ],
      [
        {
          type: 'record',
          name: 't',
          fields: {
            a: { type: 'ciphertext', kind: kinds.string, index: ['hash'] },
          },
        },
        'a',
      ],
      [
        {
          type: 'record',
          name: 't',
          fields: {
            a: { type: 'ciphertext', kind: kinds.string, index: ['toString'] },
          },
        },
        'a',
      ],
    ]
    for (const [declaration, field] of cases) {
      const refused = module.checkDeclarations([declaration as never])
      expect(refused.err()?.code).toBe('recipher_js::declaration')
      expect(refused.err()?.field).toBe(field)
    }
  })

  it('is checked by Cipher.create before it looks for credentials', async () => {
    const { module, named } = await setUp()
    const bad = module.record('bad', {
      x: module.ciphertext({ name: 'bad' } as never),
    })
    const before = named('Cipher.create').length
    const made = await module.Cipher.create({ records: [bad] })
    expect(made.err()?.record).toBe('bad')
    expect(named('Cipher.create')).toHaveLength(before)
    const refused = await module.Cipher.create({ other: 1 } as never)
    expect(refused.err()?.code).toBe('recipher_js::options')
  })
})

describe('a record', () => {
  it('reaches the adapter whole, as a batch of one', async () => {
    const { UserRecord, keyset, named } = await setUp()
    await keyset.encrypt(user, { record: UserRecord })
    const [source] = named('encryptRecord')[0] ?? []
    expect(source).toEqual([user])
  })

  it('becomes a encrypted record of each output, with its passthrough value', async () => {
    const { UserRecord, keyset } = await setUp()
    const encrypted = (
      await keyset.encrypt({ ...user, notes: null }, { record: UserRecord })
    ).unwrap()
    expect(Object.keys(encrypted)).toEqual(['id', 'email', 'age', 'notes'])
    expect(encrypted).toEqual({
      id: 1n,
      email: { ciphertext: leafOf('email'), equality: termOf('email', 'eq') },
      age: {
        ciphertext: leafOf('age'),
        equality: termOf('age', 'eq'),
        ore: termOf('age', 'ore'),
      },
      notes: null,
    })
  })

  it('in an array is one call, and an empty array is none', async () => {
    const { UserRecord, keyset, named } = await setUp()
    const encrypted = (
      await keyset.encrypt([user, { ...user, id: 2n }], { record: UserRecord })
    ).unwrap()
    expect(encrypted.map((record) => record.id)).toEqual([1n, 2n])
    expect(named('encryptRecord')).toHaveLength(1)
    expect((await keyset.encrypt([], { record: UserRecord })).unwrap()).toEqual(
      [],
    )
    expect(named('encryptRecord')).toHaveLength(1)
  })

  it('is refused when the tree has another number of records', async () => {
    const { UserRecord, keyset, cipher } = await setUp({ dropRow: true })
    const refused = await keyset.encrypt([user, user], { record: UserRecord })
    expect(refused.err()?.code).toBe('recipher_js::unsupported_shape')
    expect(refused.err()?.record).toBe('users')
    const encrypted = {
      id: 1n,
      email: { ciphertext: leafOf('email'), equality: termOf('email', 'eq') },
      age: {
        ciphertext: leafOf('age'),
        equality: termOf('age', 'eq'),
        ore: termOf('age', 'ore'),
      },
      notes: null,
    }
    const opened = await cipher.decrypt([encrypted, encrypted], {
      record: UserRecord,
    })
    expect(opened.err()?.code).toBe('recipher_js::unsupported_shape')
  })
})

describe('a field name', () => {
  it('that a plain object reads from its prototype is refused', async () => {
    const { module } = await setUp()
    for (const name of ['__proto__', 'constructor', 'prototype']) {
      for (const field of [
        module.ciphertext(kinds.string),
        module.passthrough<string>(),
      ]) {
        const fields = Object.defineProperty({}, name, {
          value: field,
          enumerable: true,
        })
        const refused = module.checkDeclarations([module.record('odd', fields)])
        expect(refused.err()?.code).toBe('recipher_js::declaration')
        expect(refused.err()?.field).toBe(name)
      }
    }
  })

  it('that Object.prototype has is null when its value is SQL null', async () => {
    const { module, cipher } = await setUp()
    const Odd = module.record('odd', {
      toString: module.ciphertext(kinds.string, { null: 'sql' }),
      valueOf: module.ciphertext(kinds.string, { null: 'sql' }),
    })
    const record = await cipher.decrypt(
      { toString: null, valueOf: { ciphertext: leafOf('valueOf') } },
      { record: Odd },
    )
    expect(record.unwrap()).toEqual({
      toString: null,
      valueOf: 'opened:valueOf',
    })
    expect(Object.hasOwn(record.unwrap(), 'toString')).toBe(true)
    const field = await cipher.decrypt(null, { record: Odd, field: 'toString' })
    expect(field.unwrap()).toBeNull()
  })
})

describe('the plan cache', () => {
  it('reads again a declaration whose kind is not frozen', async () => {
    const { module, keyset, named } = await setUp()
    const kind = { ...kinds.string }
    const Loose = module.record('loose', {
      a: module.ciphertext(kind as never),
    })
    await keyset.encrypt({ a: 'x' } as never, { record: Loose })
    await keyset.encrypt({ a: 'x' } as never, { record: Loose })
    expect(named('RecordPlan.read')).toHaveLength(2)
  })

  it('reads again a declaration with a getter', async () => {
    const { module, keyset, named } = await setUp()
    const field = module.ciphertext(kinds.string)
    const fields = Object.freeze(
      Object.defineProperty({}, 'a', { get: () => field, enumerable: true }),
    )
    const Getter = Object.freeze({ type: 'record', name: 'getter', fields })
    await keyset.encrypt({ a: 'x' } as never, { record: Getter as never })
    await keyset.encrypt({ a: 'x' } as never, { record: Getter as never })
    expect(named('RecordPlan.read')).toHaveLength(2)
  })
})

describe('the options of a record call', () => {
  it('are { record } or { record, field }, and nothing else', async () => {
    const { UserRecord, keyset, cipher } = await setUp()
    const cases = [
      { record: UserRecord, kind: kinds.string },
      { record: UserRecord, context: 'tenant' },
      { record: UserRecord, field: 'id' },
      { record: UserRecord, field: 'missing' },
      { record: UserRecord, field: 7 },
    ]
    for (const options of cases) {
      const refused = await keyset.encrypt('x', options as never)
      expect(refused.err()?.code).toBe('recipher_js::options')
      const opened = await cipher.decrypt('x' as never, options as never)
      expect(opened.err()?.code).toBe('recipher_js::options')
    }
  })
})

describe('one field', () => {
  it('encrypts with the plan of that field alone, made once', async () => {
    const { UserRecord, keyset, named } = await setUp()
    await keyset.encrypt('z', { record: UserRecord, field: 'email' })
    const encrypted = (
      await keyset.encrypt(['a', 'b'], { record: UserRecord, field: 'email' })
    ).unwrap()
    expect(named('RecordPlan.field')).toEqual([['email']])
    expect(encrypted).toEqual([
      { ciphertext: leafOf('email'), equality: termOf('email', 'eq') },
      { ciphertext: leafOf('email'), equality: termOf('email', 'eq') },
    ])
    const [source, plan] = named('encryptRecord')[1] ?? []
    expect(Object.keys((plan as { plan: object }).plan)).toEqual(['email'])
    expect(source).toEqual([{ email: 'a' }, { email: 'b' }])
  })

  it('decrypts from its encrypted value, and a SQL null is null', async () => {
    const { UserRecord, cipher, named } = await setUp()
    const email = await cipher.decrypt(
      { ciphertext: leafOf('email'), equality: termOf('email', 'eq') },
      { record: UserRecord, field: 'email' },
    )
    expect(email.unwrap()).toBe('opened:email')
    const notes = await cipher.decrypt(null, {
      record: UserRecord,
      field: 'notes',
    })
    expect(notes.unwrap()).toBeNull()
    expect(named('cipher.decryptRecord')).toHaveLength(2)
  })
})

describe('a encrypted record', () => {
  const encrypted = {
    id: 1n,
    email: { ciphertext: leafOf('email'), equality: termOf('email', 'eq') },
    age: {
      ciphertext: leafOf('age'),
      equality: termOf('age', 'eq'),
      ore: termOf('age', 'ore'),
    },
    notes: null,
  }

  it('reaches the adapter as each ciphertext and passthrough, without terms', async () => {
    const { UserRecord, cipher, named, frames } = await setUp()
    const opened = (
      await cipher.decrypt({ ...encrypted, extra: 'ignored' } as never, {
        record: UserRecord,
      })
    ).unwrap()
    const [tree] = named('cipher.decryptRecord')[0] ?? []
    const [written] = decodeCipherText(tree as Uint8Array, WRITTEN).unwrap()
    expect(
      [...(written ?? [])].map(([field, outputs]) => [
        field,
        [...outputs.keys()],
      ]),
    ).toEqual([
      ['id', ['passthrough']],
      ['email', ['c']],
      ['age', ['c']],
    ])
    expect(written?.get('email')?.get('c')).toBe('c:email')
    expect(frames).toContain(1n)
    expect(opened).toEqual({
      id: 1n,
      email: 'opened:email',
      age: 'opened:age',
      notes: null,
    })
  })

  it('decrypts through the keyset, confined to it', async () => {
    const { UserRecord, keyset, named } = await setUp()
    const opened = await keyset.decrypt([encrypted, encrypted], {
      record: UserRecord,
    })
    expect(opened.unwrap()).toHaveLength(2)
    expect(named('keyset.decryptRecord')).toHaveLength(1)
  })

  it('hides its decrypted values from inspect, but not from JSON', async () => {
    const { UserRecord, cipher } = await setUp()
    const opened = (
      await cipher.decrypt(encrypted, { record: UserRecord })
    ).unwrap()
    expect(inspect(opened)).toBe(
      'users { id: [hidden], email: [hidden], age: [hidden], notes: [hidden] }',
    )
    expect(JSON.stringify({ ...opened, id: String(opened.id) })).toContain(
      'opened:email',
    )
  })

  it('whose encrypted field has no ciphertext bytes is refused before the adapter', async () => {
    const { UserRecord, cipher, named } = await setUp()
    const getter = Object.defineProperty({ ...encrypted }, 'email', {
      enumerable: true,
      get() {
        throw new Error('ada@example.com')
      },
    })
    const cases: [unknown, string | undefined][] = [
      [{ ...encrypted, email: { ciphertext: 'c:email' } }, 'email'],
      [{ ...encrypted, age: {} }, 'age'],
      [{ ...encrypted, age: 7 }, 'age'],
      [getter, undefined],
    ]
    for (const [record, field] of cases) {
      const refused = await cipher.decrypt(record as never, {
        record: UserRecord,
      })
      expect(refused.err()?.code).toBe('recipher_js::encrypted_record')
      expect(refused.err()?.record).toBe('users')
      expect(refused.err()?.field).toBe(field)
      expect(refused.err()?.message).not.toContain('ada')
    }
    expect(named('cipher.decryptRecord')).toHaveLength(0)
  })

  it('leaves out a field it lacks, for stack-encrypt to decide', async () => {
    const { UserRecord, cipher, named } = await setUp()
    const { id: _, ...noId } = encrypted
    await cipher.decrypt({ ...noId, email: null } as never, {
      record: UserRecord,
    })
    const [tree] = named('cipher.decryptRecord')[0] ?? []
    const [written] = decodeCipherText(tree as Uint8Array, WRITTEN).unwrap()
    expect([...(written ?? []).keys()]).toEqual(['age'])
  })
})

describe('the record calls when the adapter did not load', () => {
  it('return the load error', async () => {
    const error = new RecipherError({
      code: 'recipher_js::load',
      message: 'did not load',
    })
    const module = await over(err(error))
    const UserRecord = module.record('users', {
      email: module.ciphertext(kinds.string),
    })
    expect(module.checkDeclarations([UserRecord]).err()).toBe(error)
  })
})
