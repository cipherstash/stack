/**
 * The package's record calls on stack-encrypt, through the test cipher:
 * whole rows, batches, single fields and nulls, and what stack-encrypt
 * refuses.
 */
import { inspect } from 'node:util'
import { describe, expect, it } from 'vitest'
import {
  checkDeclarations,
  encrypt,
  kinds,
  passthrough,
  record,
  type Stored,
} from '../../src/index'
import { testCipher } from '../../src/testing'

const UserRecord = record('users', {
  id: passthrough<bigint>(),
  email: encrypt(kinds.string, { index: ['equality'] }),
  name: encrypt(kinds.string, { index: ['match'] }),
  age: encrypt(kinds.int32, { index: ['equality', 'ore'] }),
  rank: encrypt(kinds.int16, { index: ['equality'], null: 'sealed' }),
  notes: encrypt(kinds.string, { null: 'sql' }),
})

const user = {
  id: 1n,
  email: 'ada@example.com',
  name: 'Ada Lovelace',
  age: 36n,
  rank: 1n,
  notes: 'wrote the first program',
}

async function keyset() {
  const cipher = (await testCipher()).unwrap()
  return { cipher, keyset: cipher.defaultKeyset() }
}

describe('a row', () => {
  it('encrypts to its stored row and decrypts back', async () => {
    const { cipher, keyset: k } = await keyset()
    const stored = (await k.encrypt(user, { record: UserRecord })).unwrap()
    expect(stored.id).toBe(1n)
    expect(Object.keys(stored.email)).toEqual(['ciphertext', 'equality'])
    expect(Object.keys(stored.name)).toEqual(['ciphertext', 'match'])
    expect(Object.keys(stored.age)).toEqual(['ciphertext', 'equality', 'ore'])
    expect(Object.keys(stored.rank)).toEqual(['ciphertext', 'equality'])
    expect(Object.keys(stored.notes ?? {})).toEqual(['ciphertext'])
    for (const field of [stored.email, stored.name, stored.age]) {
      for (const bytes of Object.values(field)) {
        expect(bytes).toBeInstanceOf(Uint8Array)
      }
    }
    const opened = (
      await cipher.decrypt(stored, { record: UserRecord })
    ).unwrap()
    expect(opened).toEqual(user)
    expect(inspect(opened)).not.toContain('ada')
    const confined = await k.decrypt(stored, { record: UserRecord })
    expect(confined.unwrap()).toEqual(user)
  })

  it('in a batch encrypts and decrypts in order', async () => {
    const { cipher, keyset: k } = await keyset()
    const rows = [user, { ...user, id: 2n, email: 'grace@example.com' }]
    const stored = (await k.encrypt(rows, { record: UserRecord })).unwrap()
    expect(stored).toHaveLength(2)
    const opened = (
      await cipher.decrypt(stored, { record: UserRecord })
    ).unwrap()
    expect(opened).toEqual(rows)
  })

  it('gives equal emails equal equality terms', async () => {
    const { keyset: k } = await keyset()
    const [a, b, c] = (
      await k.encrypt(
        [user, { ...user, id: 2n }, { ...user, email: 'other@example.com' }],
        { record: UserRecord },
      )
    ).unwrap()
    expect(a?.email.equality).toEqual(b?.email.equality)
    expect(a?.email.equality).not.toEqual(c?.email.equality)
    expect(a?.email.ciphertext).not.toEqual(b?.email.ciphertext)
  })

  it('stores a sealed null as a ciphertext and a SQL null as null', async () => {
    const { cipher, keyset: k } = await keyset()
    const row = { ...user, rank: null, notes: null }
    const stored = (await k.encrypt(row, { record: UserRecord })).unwrap()
    expect(stored.rank.ciphertext).toBeInstanceOf(Uint8Array)
    expect(stored.notes).toBeNull()
    const opened = (
      await cipher.decrypt(stored, { record: UserRecord })
    ).unwrap()
    expect(opened).toEqual(row)
  })

  it('decrypts a row whose encrypted fields are all SQL null', async () => {
    const { cipher } = await keyset()
    const Notes = record('notes', {
      id: passthrough<bigint>(),
      body: encrypt(kinds.string, { null: 'sql' }),
    })
    const opened = await cipher.decrypt(
      { id: 1n, body: null },
      { record: Notes },
    )
    expect(opened.unwrap()).toEqual({ id: 1n, body: null })
    const alone = await cipher.decrypt(null, { record: Notes, field: 'body' })
    expect(alone.unwrap()).toBeNull()
  })

  it('refuses a null in a field that takes none', async () => {
    const { keyset: k } = await keyset()
    const refused = await k.encrypt({ ...user, email: null } as never, {
      record: UserRecord,
    })
    expect(refused.isErr()).toBe(true)
    expect(refused.err()?.record).toBe('users')
  })
})

describe('one field', () => {
  it('encrypts alone, and decrypts alone or in its row', async () => {
    const { cipher, keyset: k } = await keyset()
    const email = (
      await k.encrypt('grace@example.com', {
        record: UserRecord,
        field: 'email',
      })
    ).unwrap()
    const row = (await k.encrypt(user, { record: UserRecord })).unwrap()
    expect(email.equality).not.toEqual(row.email.equality)
    const alone = await cipher.decrypt(email, {
      record: UserRecord,
      field: 'email',
    })
    expect(alone.unwrap()).toBe('grace@example.com')
    const inRow = await cipher.decrypt(
      { ...row, email },
      { record: UserRecord },
    )
    expect(inRow.unwrap().email).toBe('grace@example.com')
    const fromRow = await cipher.decrypt(row.age, {
      record: UserRecord,
      field: 'age',
    })
    expect(fromRow.unwrap()).toBe(36n)
  })

  it('in an array encrypts and decrypts in order', async () => {
    const { cipher, keyset: k } = await keyset()
    const stored = (
      await k.encrypt([1n, 2n, 3n], { record: UserRecord, field: 'age' })
    ).unwrap()
    const opened = await cipher.decrypt(stored, {
      record: UserRecord,
      field: 'age',
    })
    expect(opened.unwrap()).toEqual([1n, 2n, 3n])
  })
})

describe('a stored row', () => {
  it('whose ciphertexts were moved between fields does not decrypt', async () => {
    const { cipher, keyset: k } = await keyset()
    const stored = (await k.encrypt(user, { record: UserRecord })).unwrap()
    const moved: Stored<typeof UserRecord> = {
      ...stored,
      email: { ...stored.email, ciphertext: stored.name.ciphertext },
    }
    const opened = await cipher.decrypt(moved, { record: UserRecord })
    expect(opened.isErr()).toBe(true)
    expect(opened.err()?.record).toBe('users')
    expect(opened.err()?.message).not.toContain('Ada')
  })

  it('of another record does not decrypt', async () => {
    const { cipher, keyset: k } = await keyset()
    const Other = record('others', {
      id: passthrough<bigint>(),
      email: encrypt(kinds.string, { index: ['equality'] }),
      name: encrypt(kinds.string, { index: ['match'] }),
      age: encrypt(kinds.int32, { index: ['equality', 'ore'] }),
      rank: encrypt(kinds.int16, { index: ['equality'], null: 'sealed' }),
      notes: encrypt(kinds.string, { null: 'sql' }),
    })
    const stored = (await k.encrypt(user, { record: UserRecord })).unwrap()
    const opened = await cipher.decrypt(stored, { record: Other })
    expect(opened.isErr()).toBe(true)
  })
})

describe('a declaration', () => {
  it('that stack-encrypt refuses is an Err that names the record', () => {
    const Bad = record('flags', {
      on: encrypt(kinds.boolean, { index: ['ore'] }),
    })
    const refused = checkDeclarations([Bad])
    expect(refused.err()?.record).toBe('flags')
    expect(refused.err()?.code).toMatch(/^stack_encrypt::/)
    expect(checkDeclarations([UserRecord]).isOk()).toBe(true)
  })

  it('that stack-encrypt refuses stops Cipher.create first', async () => {
    const { Cipher } = await import('../../src/index')
    const Bad = record('flags', {
      on: encrypt(kinds.boolean, { index: ['ore'] }),
    })
    const made = await Cipher.create({ records: [Bad] })
    expect(made.err()?.record).toBe('flags')
  })
})
