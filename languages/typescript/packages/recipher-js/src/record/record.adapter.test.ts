/**
 * The package's record calls on stack-encrypt, through the test cipher:
 * whole records, batches, single fields and nulls, and what stack-encrypt
 * refuses.
 */
import { inspect } from 'node:util'
import { describe, expect, it } from 'vitest'
import {
  checkDeclarations,
  ciphertext,
  type Encrypted,
  kinds,
  passthrough,
  record,
} from '../index'
import { testCipher } from '../testing'

const UserRecord = record('users', {
  id: passthrough<bigint>(),
  email: ciphertext(kinds.string, { index: ['equality'] }),
  name: ciphertext(kinds.string, { index: ['match'] }),
  age: ciphertext(kinds.int32, { index: ['equality', 'ore'] }),
  rank: ciphertext(kinds.int16, { index: ['equality'], null: 'sealed' }),
  notes: ciphertext(kinds.string, { null: 'sql' }),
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

describe('a record', () => {
  it('encrypts to its encrypted record and decrypts back', async () => {
    const { cipher, keyset: k } = await keyset()
    const encrypted = (await k.encrypt(user, { record: UserRecord })).unwrap()
    expect(encrypted.id).toBe(1n)
    expect(Object.keys(encrypted.email)).toEqual(['ciphertext', 'equality'])
    expect(Object.keys(encrypted.name)).toEqual(['ciphertext', 'match'])
    expect(Object.keys(encrypted.age)).toEqual([
      'ciphertext',
      'equality',
      'ore',
    ])
    expect(Object.keys(encrypted.rank)).toEqual(['ciphertext', 'equality'])
    expect(Object.keys(encrypted.notes ?? {})).toEqual(['ciphertext'])
    for (const field of [encrypted.email, encrypted.name, encrypted.age]) {
      for (const bytes of Object.values(field)) {
        expect(bytes).toBeInstanceOf(Uint8Array)
      }
    }
    const opened = (
      await cipher.decrypt(encrypted, { record: UserRecord })
    ).unwrap()
    expect(opened).toEqual(user)
    expect(inspect(opened)).not.toContain('ada')
    const confined = await k.decrypt(encrypted, { record: UserRecord })
    expect(confined.unwrap()).toEqual(user)
  })

  it('in a batch encrypts and decrypts in order', async () => {
    const { cipher, keyset: k } = await keyset()
    const users = [user, { ...user, id: 2n, email: 'grace@example.com' }]
    const encrypted = (await k.encrypt(users, { record: UserRecord })).unwrap()
    expect(encrypted).toHaveLength(2)
    const opened = (
      await cipher.decrypt(encrypted, { record: UserRecord })
    ).unwrap()
    expect(opened).toEqual(users)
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
    const withNulls = { ...user, rank: null, notes: null }
    const encrypted = (
      await k.encrypt(withNulls, { record: UserRecord })
    ).unwrap()
    expect(encrypted.rank.ciphertext).toBeInstanceOf(Uint8Array)
    expect(encrypted.notes).toBeNull()
    const opened = (
      await cipher.decrypt(encrypted, { record: UserRecord })
    ).unwrap()
    expect(opened).toEqual(withNulls)
  })

  it('decrypts a record whose encrypted fields are all SQL null', async () => {
    const { cipher } = await keyset()
    const Notes = record('notes', {
      id: passthrough<bigint>(),
      body: ciphertext(kinds.string, { null: 'sql' }),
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
  it('encrypts alone, and decrypts alone or in its record', async () => {
    const { cipher, keyset: k } = await keyset()
    const email = (
      await k.encrypt('grace@example.com', {
        record: UserRecord,
        field: 'email',
      })
    ).unwrap()
    const encryptedUser = (
      await k.encrypt(user, { record: UserRecord })
    ).unwrap()
    expect(email.equality).not.toEqual(encryptedUser.email.equality)
    const alone = await cipher.decrypt(email, {
      record: UserRecord,
      field: 'email',
    })
    expect(alone.unwrap()).toBe('grace@example.com')
    const inRecord = await cipher.decrypt(
      { ...encryptedUser, email },
      { record: UserRecord },
    )
    expect(inRecord.unwrap().email).toBe('grace@example.com')
    const fromRecord = await cipher.decrypt(encryptedUser.age, {
      record: UserRecord,
      field: 'age',
    })
    expect(fromRecord.unwrap()).toBe(36n)
  })

  it('in an array encrypts and decrypts in order', async () => {
    const { cipher, keyset: k } = await keyset()
    const encrypted = (
      await k.encrypt([1n, 2n, 3n], { record: UserRecord, field: 'age' })
    ).unwrap()
    const opened = await cipher.decrypt(encrypted, {
      record: UserRecord,
      field: 'age',
    })
    expect(opened.unwrap()).toEqual([1n, 2n, 3n])
  })
})

describe('an encrypted record', () => {
  it('whose ciphertexts were moved between fields does not decrypt', async () => {
    const { cipher, keyset: k } = await keyset()
    const encrypted = (await k.encrypt(user, { record: UserRecord })).unwrap()
    const moved: Encrypted<typeof UserRecord> = {
      ...encrypted,
      email: { ...encrypted.email, ciphertext: encrypted.name.ciphertext },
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
      email: ciphertext(kinds.string, { index: ['equality'] }),
      name: ciphertext(kinds.string, { index: ['match'] }),
      age: ciphertext(kinds.int32, { index: ['equality', 'ore'] }),
      rank: ciphertext(kinds.int16, { index: ['equality'], null: 'sealed' }),
      notes: ciphertext(kinds.string, { null: 'sql' }),
    })
    const encrypted = (await k.encrypt(user, { record: UserRecord })).unwrap()
    const opened = await cipher.decrypt(encrypted, { record: Other })
    expect(opened.isErr()).toBe(true)
  })
})

describe('a declaration', () => {
  it('that stack-encrypt refuses is an Err that names the declaration', () => {
    const Bad = record('flags', {
      on: ciphertext(kinds.boolean, { index: ['ore'] }),
    })
    const refused = checkDeclarations([Bad])
    expect(refused.err()?.record).toBe('flags')
    expect(refused.err()?.code).toMatch(/^stack_encrypt::/)
    expect(checkDeclarations([UserRecord]).isOk()).toBe(true)
  })

  it('that stack-encrypt refuses stops Cipher.create first', async () => {
    const { Cipher } = await import('../index')
    const Bad = record('flags', {
      on: ciphertext(kinds.boolean, { index: ['ore'] }),
    })
    const made = await Cipher.create({ records: [Bad] })
    expect(made.err()?.record).toBe('flags')
  })
})
