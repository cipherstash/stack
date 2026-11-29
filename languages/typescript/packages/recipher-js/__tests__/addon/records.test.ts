import { inspect } from 'node:util'
import { describe, expect, it } from 'vitest'
import {
  Cipher,
  checkDeclarations,
  encrypt,
  kinds,
  nullable,
  type Plaintext,
  passthrough,
  RcDate,
  RcDecimal,
  RcUuid,
  record,
} from '../../src/index'
import { testCipher } from '../../src/testing'

const UserRecord = record('users', {
  id: passthrough<bigint>(),
  email: encrypt(kinds.string, { index: ['equality'] }),
  name: encrypt(kinds.string, { index: ['match'] }),
  age: encrypt(kinds.int32, { index: ['equality'], null: 'sealed' }),
  score: encrypt(kinds.float64, { index: ['ore'] }),
  notes: encrypt(kinds.string, { null: 'sql' }),
})

const user: Plaintext<typeof UserRecord> = {
  id: 7n,
  email: 'ada@example.com',
  name: 'Ada Lovelace',
  age: 36n,
  score: 99.5,
  notes: null,
}

async function cipher(): Promise<Cipher> {
  return (await testCipher()).unwrap()
}

describe('a record', () => {
  it('round-trips one row', async () => {
    const c = await cipher()
    const stored = (
      await c.defaultKeyset().encrypt(user, { record: UserRecord })
    ).unwrap()
    expect((await c.decrypt(stored, { record: UserRecord })).unwrap()).toEqual(
      user,
    )
    expect(
      (
        await c.defaultKeyset().decrypt(stored, { record: UserRecord })
      ).unwrap(),
    ).toEqual(user)
  })

  it('stores a ciphertext and the declared terms for each sealed field', async () => {
    const c = await cipher()
    const stored = (
      await c.defaultKeyset().encrypt(user, { record: UserRecord })
    ).unwrap()
    expect(stored.id).toBe(7n)
    expect(Object.keys(stored.email).sort()).toEqual(['ciphertext', 'equality'])
    expect(Object.keys(stored.name).sort()).toEqual(['ciphertext', 'match'])
    expect(Object.keys(stored.age).sort()).toEqual(['ciphertext', 'equality'])
    expect(Object.keys(stored.score).sort()).toEqual(['ciphertext', 'ore'])
    expect(stored.email.ciphertext).toBeInstanceOf(Uint8Array)
    expect(stored.email.equality).toBeInstanceOf(Uint8Array)
    // A field stored as SQL NULL is null when the value is absent.
    expect(stored.notes).toBeNull()
  })

  it('derives the same equality term for the same value', async () => {
    const c = await cipher()
    const keyset = c.defaultKeyset()
    const [a, b] = (
      await keyset.encrypt([user, user], { record: UserRecord })
    ).unwrap()
    expect(Buffer.from(a?.email.equality ?? [])).toEqual(
      Buffer.from(b?.email.equality ?? []),
    )
    expect(Buffer.from(a?.email.ciphertext ?? [])).not.toEqual(
      Buffer.from(b?.email.ciphertext ?? []),
    )
  })

  it('takes a null where the field declares one', async () => {
    const c = await cipher()
    const row = { ...user, age: null, notes: 'present' }
    const stored = (
      await c.defaultKeyset().encrypt(row, { record: UserRecord })
    ).unwrap()
    // A sealed null is stored like a value.
    expect(stored.age).not.toBeNull()
    expect((await c.decrypt(stored, { record: UserRecord })).unwrap()).toEqual(
      row,
    )
  })

  it('round-trips an array of rows, in order', async () => {
    const c = await cipher()
    const rows = [
      user,
      { ...user, id: 8n, email: 'grace@example.com', age: 45n },
    ]
    const stored = (
      await c.defaultKeyset().encrypt(rows, { record: UserRecord })
    ).unwrap()
    expect(stored).toHaveLength(2)
    expect((await c.decrypt(stored, { record: UserRecord })).unwrap()).toEqual(
      rows,
    )
  })

  it('holds every kind', async () => {
    const everything = record('everything', {
      text: encrypt(kinds.string),
      flag: encrypt(kinds.boolean),
      small: encrypt(kinds.uint8),
      big: encrypt(kinds.int128),
      real: encrypt(kinds.float32),
      price: encrypt(kinds.decimal),
      day: encrypt(kinds.date),
      at: encrypt(kinds.timestamp),
      blob: encrypt(kinds.bytes),
    })
    const row: Plaintext<typeof everything> = {
      text: 'x',
      flag: true,
      small: 255n,
      big: -(2n ** 100n),
      real: 1.5,
      price: RcDecimal.from('1.50').unwrap(),
      day: RcDate.from('2026-11-23').unwrap(),
      at: new Date('2026-11-23T01:02:03.456Z'),
      blob: new Uint8Array([1, 2, 3]),
    }
    const c = await cipher()
    const stored = (
      await c.defaultKeyset().encrypt(row, { record: everything })
    ).unwrap()
    const opened = (await c.decrypt(stored, { record: everything })).unwrap()
    expect(opened.text).toBe('x')
    expect(opened.flag).toBe(true)
    expect(opened.small).toBe(255n)
    expect(opened.big).toBe(-(2n ** 100n))
    expect(opened.real).toBe(1.5)
    expect((opened.price as RcDecimal).value).toBe('1.50')
    expect((opened.day as RcDate).value).toBe('2026-11-23')
    expect((opened.at as Date).getTime()).toBe(
      row.at instanceof Date ? row.at.getTime() : 0,
    )
    expect(Buffer.from(opened.blob)).toEqual(Buffer.from([1, 2, 3]))
  })
})

describe('a UUID field', () => {
  const DeviceRecord = record('devices', {
    id: encrypt(kinds.uuid, { index: ['equality'] }),
    name: encrypt(kinds.string),
  })
  const text = '123e4567-e89b-12d3-a456-426614174000'

  it('is stored, found by equality, and read back as an RcUuid', async () => {
    const c = await cipher()
    const keyset = c.defaultKeyset()
    const row = { id: RcUuid.from(text).unwrap(), name: 'sensor' }
    const stored = (
      await keyset.encrypt(row, { record: DeviceRecord })
    ).unwrap()
    expect(Object.keys(stored.id).sort()).toEqual(['ciphertext', 'equality'])

    // A query term for the same UUID matches the stored term. A query term
    // for another UUID does not.
    const same = (
      await keyset.encrypt(RcUuid.from(text).unwrap(), {
        record: DeviceRecord,
        field: 'id',
      })
    ).unwrap()
    const other = (
      await keyset.encrypt(
        RcUuid.from('123e4567-e89b-12d3-a456-426614174001').unwrap(),
        { record: DeviceRecord, field: 'id' },
      )
    ).unwrap()
    expect(Buffer.from(same.equality)).toEqual(Buffer.from(stored.id.equality))
    expect(Buffer.from(other.equality)).not.toEqual(
      Buffer.from(stored.id.equality),
    )

    const opened = (await c.decrypt(stored, { record: DeviceRecord })).unwrap()
    expect(opened.id).toBeInstanceOf(RcUuid)
    expect(opened.id.value).toBe(text)
    expect(opened.name).toBe('sensor')
  })

  it('refuses UUID text that is not hyphenated hex, naming the field', async () => {
    const keyset = (await cipher()).defaultKeyset()
    for (const bad of [
      '123e4567-e89b-12d3-a456-42661417400',
      '{123e4567-e89b-12d3-a456-426614174000}',
      '123e4567-e89b-12d3-a456-42661417400g',
    ]) {
      // `from` refuses the text, so no `RcUuid` holds it.
      expect(RcUuid.from(bad).err()?.code, bad).toBe('ERR_INVALID_UUID')
      // An object made without the constructor still passes `instanceof`,
      // so the field's text is checked again when the row is encrypted.
      const forged: RcUuid = Object.create(RcUuid.prototype)
      Object.defineProperty(forged, 'value', { value: bad, enumerable: true })
      const result = await keyset.encrypt(
        {
          id: forged,
          name: 'sensor',
        },
        { record: DeviceRecord },
      )
      expect(result.isErr(), bad).toBe(true)
      expect(result.err()?.code, bad).toBe('ERR_INVALID_UUID')
      expect(result.err()?.field, bad).toBe('id')
      expect(result.err()?.record, bad).toBe('devices')
    }
  })

  it('stores and decrypts a null under each null setting, and refuses one by default', async () => {
    const NullableDeviceRecord = record('nullable_devices', {
      sealed: encrypt(kinds.uuid, { index: ['equality'], null: 'sealed' }),
      sql: encrypt(kinds.uuid, { null: 'sql' }),
      required: encrypt(kinds.uuid),
    })
    const c = await cipher()
    const keyset = c.defaultKeyset()
    const id = RcUuid.from(text).unwrap()

    const empty = { sealed: null, sql: null, required: id }
    const stored = (
      await keyset.encrypt(empty, { record: NullableDeviceRecord })
    ).unwrap()
    // A sealed null is stored like a value, padded to a value's length.
    // A SQL null is stored as null.
    const full = (
      await keyset.encrypt(
        { sealed: id, sql: id, required: id },
        { record: NullableDeviceRecord },
      )
    ).unwrap()
    expect(stored.sealed).not.toBeNull()
    expect(stored.sealed.ciphertext.length).toBe(full.sealed.ciphertext.length)
    expect(Buffer.from(stored.sealed.equality)).not.toEqual(
      Buffer.from(full.sealed.equality),
    )
    expect(stored.sql).toBeNull()

    const opened = (
      await c.decrypt(stored, { record: NullableDeviceRecord })
    ).unwrap()
    expect(opened.sealed).toBeNull()
    expect(opened.sql).toBeNull()
    expect(opened.required.value).toBe(text)

    // A field with the default null setting accepts no null.
    const row = { sealed: id, sql: id, required: null }
    // @ts-expect-error: `required` has no null setting, so it accepts no null.
    const refused = await keyset.encrypt(row, { record: NullableDeviceRecord })
    expect(refused.err()?.code).toBe('stack_encrypt::dynamic_source')
    expect(refused.err()?.field).toBe('required')
    expect(refused.err()?.record).toBe('nullable_devices')
  })

  it('refuses the UUID as a string', async () => {
    const keyset = (await cipher()).defaultKeyset()
    const result = await keyset.encrypt(
      {
        // @ts-expect-error: a UUID field accepts an RcUuid, not its text.
        id: text,
        name: 'sensor',
      },
      { record: DeviceRecord },
    )
    expect(result.isErr()).toBe(true)
    expect(result.err()?.code).toBe('recipher_js::field_type')
    expect(result.err()?.field).toBe('id')
    expect(result.err()?.record).toBe('devices')
  })

  it('refuses an order index when the declaration is checked', async () => {
    for (const index of ['ore', 'ope'] as const) {
      const ordered = record('devices', {
        id: encrypt(kinds.uuid, { index: [index] }),
      })
      const checked = checkDeclarations([ordered])
      expect(checked.err()?.code).toBe('stack_encrypt::dynamic_plan')
      expect(checked.err()?.fields.reason).toBe('index_not_admitted')
      expect(checked.err()?.field).toBe('id')
      expect(checked.err()?.record).toBe('devices')

      const result = await Cipher.create({ records: [ordered] })
      expect(result.err()?.fields.reason).toBe('index_not_admitted')
    }
  })
})

describe('one field', () => {
  it('encrypts alone to the form it has in a whole row', async () => {
    const c = await cipher()
    const keyset = c.defaultKeyset()
    const email = (
      await keyset.encrypt('new@example.com', {
        record: UserRecord,
        field: 'email',
      })
    ).unwrap()
    expect(Object.keys(email).sort()).toEqual(['ciphertext', 'equality'])
    expect(
      (await c.decrypt(email, { record: UserRecord, field: 'email' })).unwrap(),
    ).toBe('new@example.com')

    // The field's equality term is the term that a whole row stores for the
    // value.
    const row = (
      await keyset.encrypt(
        { ...user, email: 'new@example.com' },
        { record: UserRecord },
      )
    ).unwrap()
    expect(Buffer.from(email.equality)).toEqual(Buffer.from(row.email.equality))

    // A whole row accepts the field in place of its own field.
    const updated = { ...row, email }
    expect(
      (await c.decrypt(updated, { record: UserRecord })).unwrap().email,
    ).toBe('new@example.com')
  })

  it("opens alone from a whole row's stored field", async () => {
    const c = await cipher()
    const row = (
      await c.defaultKeyset().encrypt(user, { record: UserRecord })
    ).unwrap()
    expect(
      (
        await c
          .defaultKeyset()
          .decrypt(row.name, { record: UserRecord, field: 'name' })
      ).unwrap(),
    ).toBe('Ada Lovelace')
  })

  it('refuses a field opened as another field of the same shape: each is sealed under its own path', async () => {
    const pair = record('pair', {
      a: encrypt(kinds.string, { index: ['equality'] }),
      b: encrypt(kinds.string, { index: ['equality'] }),
    })
    const c = await cipher()
    const row = (
      await c.defaultKeyset().encrypt({ a: 'x', b: 'y' }, { record: pair })
    ).unwrap()
    // The two fields have the same shape, so this compiles and the engine
    // reads it. Only the context differs. The key service refuses the key.
    // The key service binds a key to the field path that the value was
    // encrypted under.
    const result = await c.decrypt(row.b, { record: pair, field: 'a' })
    expect(result.err()?.code).toBe('stack_kms::retrieve_key_failed')

    // A row decrypted under a record of another name is refused the same
    // way.
    const other = record('other', pair.fields)
    const moved = await c.decrypt(row, { record: other })
    expect(moved.err()?.code).toBe('stack_kms::retrieve_key_failed')
    expect(moved.err()?.record).toBe('other')
  })

  it('encrypts and decrypts an array of one field in one call', async () => {
    const c = await cipher()
    const keyset = c.defaultKeyset()
    const emails = (
      await keyset.encrypt(['a@example.com', 'b@example.com'], {
        record: UserRecord,
        field: 'email',
      })
    ).unwrap()
    expect(emails).toHaveLength(2)
    expect(
      (
        await c.decrypt(emails, { record: UserRecord, field: 'email' })
      ).unwrap(),
    ).toEqual(['a@example.com', 'b@example.com'])
  })

  it('stores a SQL null field alone as null', async () => {
    const c = await cipher()
    const notes = (
      await c
        .defaultKeyset()
        .encrypt(null, { record: UserRecord, field: 'notes' })
    ).unwrap()
    expect(notes).toBeNull()
    expect(
      (await c.decrypt(notes, { record: UserRecord, field: 'notes' })).unwrap(),
    ).toBeNull()
  })

  it('refuses a field the record passes through or does not declare, naming it', async () => {
    const keyset = (await cipher()).defaultKeyset()
    // @ts-expect-error: id is passed through.
    const passed = await keyset.encrypt(1n, { record: UserRecord, field: 'id' })
    expect(passed.err()?.code).toBe('recipher_js::no_field')
    expect(passed.err()?.field).toBe('id')
    expect(passed.err()?.record).toBe('users')
    // @ts-expect-error: no such field.
    const missing = await keyset.encrypt('x', {
      record: UserRecord,
      field: 'missing',
    })
    expect(missing.err()?.field).toBe('missing')
  })
})

describe('a decrypted row', () => {
  it('names its fields and hides their values when inspected', async () => {
    const c = await cipher()
    const stored = (
      await c.defaultKeyset().encrypt(user, { record: UserRecord })
    ).unwrap()
    const opened = (await c.decrypt(stored, { record: UserRecord })).unwrap()
    const shown = inspect(opened)
    expect(shown).toContain('email: [hidden]')
    expect(shown).not.toContain('ada@example.com')
    expect(shown).not.toContain('Lovelace')
    // The fields themselves are as they were.
    expect(opened.email).toBe('ada@example.com')
    expect(Object.keys(opened)).toEqual(Object.keys(user))
    expect({ ...opened }).toEqual(user)
  })
})

describe('refusals', () => {
  it('an integer outside its field, naming the field', async () => {
    const c = await cipher()
    const result = await c
      .defaultKeyset()
      .encrypt({ ...user, age: 2n ** 40n }, { record: UserRecord })
    expect(result.err()?.code).toBe('recipher_js::field_type')
    expect(result.err()?.field).toBe('age')
    expect(result.err()?.record).toBe('users')
  })

  it('a bigint outside 128 bits, naming the field', async () => {
    const c = await cipher()
    const result = await c
      .defaultKeyset()
      .encrypt({ ...user, age: 2n ** 128n }, { record: UserRecord })
    expect(result.err()?.code).toBe('ERR_INTEGER_RANGE')
    expect(result.err()?.field).toBe('age')
  })

  it('a null where the field takes none', async () => {
    const keyset = (await cipher()).defaultKeyset()
    const row = { ...user, email: null }
    // @ts-expect-error: email takes no null.
    const result = await keyset.encrypt(row, { record: UserRecord })
    expect(result.isErr()).toBe(true)
  })

  it('a row with a field the record does not declare', async () => {
    const c = await cipher()
    const row = { ...user, extra: 'x' }
    // A row widened past the record's type, as untyped input would be.
    const result = await c
      .defaultKeyset()
      .encrypt(row as Plaintext<typeof UserRecord>, { record: UserRecord })
    expect(result.isErr()).toBe(true)
  })

  it('a declaration the engine refuses, naming the field', async () => {
    const bad = record('bad', {
      n: encrypt(kinds.int32, { index: ['match'] }),
    })
    const checked = checkDeclarations([bad])
    expect(checked.err()?.code).toBe('stack_encrypt::dynamic_plan')
    expect(checked.err()?.field).toBe('n')
    expect(checked.err()?.record).toBe('bad')

    const c = await cipher()
    const result = await c.defaultKeyset().encrypt({ n: 1n }, { record: bad })
    expect(result.err()?.code).toBe('stack_encrypt::dynamic_plan')
  })

  it('Cipher.create refuses a bad declaration before it looks for credentials', async () => {
    const bad = record('bad', {
      flag: encrypt(kinds.boolean, { index: ['ore'] }),
    })
    const result = await Cipher.create({ records: [UserRecord, bad] })
    expect(result.err()?.code).toBe('stack_encrypt::dynamic_plan')
    expect(result.err()?.record).toBe('bad')
  })

  it('a record name that is not a plain segment, blaming the record', () => {
    for (const name of ['a/b', '']) {
      const checked = checkDeclarations([
        record(name, { x: encrypt(kinds.string) }),
      ])
      expect(checked.err()?.code).toBe('recipher_js::record_name')
      expect(checked.err()?.record).toBe(name)
      expect(checked.err()?.field).toBeUndefined()
      expect(checked.err()?.message).toContain('record name')
    }
  })

  it('a field of a nullable(..) kind, naming the field and the null modes', () => {
    const checked = checkDeclarations([
      // @ts-expect-error: a field's null mode says whether it takes a null.
      record('r', { age: encrypt(nullable(kinds.int64)) }),
    ])
    expect(checked.err()?.code).toBe('recipher_js::nullable_field')
    expect(checked.err()?.field).toBe('age')
    expect(checked.err()?.help).toContain("null: 'sealed'")
  })

  it('a field name the engine reserves, naming the field', () => {
    for (const name of ['bind', 'context_field']) {
      const checked = checkDeclarations([
        record('r', { [name]: encrypt(kinds.string) }),
      ])
      expect(checked.err()?.code).toBe('recipher_js::reserved_field')
      expect(checked.err()?.field).toBe(name)
    }
  })

  it('a row with a record that is not a declaration', async () => {
    const keyset = (await cipher()).defaultKeyset()
    // @ts-expect-error: the record is not a declaration.
    const result = await keyset.encrypt(user, { record: { name: 'users' } })
    expect(result.err()?.code).toBe('recipher_js::not_a_record')
  })

  it('a stored row with a term of an index the field does not declare, naming the field', async () => {
    const c = await cipher()
    const stored = (
      await c.defaultKeyset().encrypt(user, { record: UserRecord })
    ).unwrap()
    const stray = {
      ...stored,
      email: { ...stored.email, match: new Uint8Array([1, 2, 3]) },
    }
    const result = await c.decrypt(stray, { record: UserRecord })
    expect(result.err()?.code).toBe('recipher_js::not_a_stored_row')
    expect(result.err()?.field).toBe('email')
  })

  it('a stored row altered in storage does not open', async () => {
    const c = await cipher()
    const stored = (
      await c.defaultKeyset().encrypt(user, { record: UserRecord })
    ).unwrap()
    const ciphertext = Uint8Array.from(stored.email.ciphertext)
    const last = ciphertext.length - 1
    ciphertext[last] = (ciphertext[last] ?? 0) ^ 1
    const result = await c.decrypt(
      {
        ...stored,
        email: { ...stored.email, ciphertext },
      },
      { record: UserRecord },
    )
    expect(result.err()?.code).toBe('stack_encrypt::aead')
  })
})

describe('the options name what the first argument is', () => {
  // A row and its record, as the README writes them.
  const UserRow = record('users', {
    id: passthrough<bigint>(),
    email: encrypt(kinds.string, { index: ['equality'] }),
    age: encrypt(kinds.int32, { index: ['equality'], null: 'sealed' }),
  })

  it('runs the README example as written', async () => {
    const c = await cipher()
    const keyset = c.defaultKeyset()
    const UserRecord = UserRow
    const user = { id: 1n, email: 'ada@example.com', age: 36n }

    const stored = (await keyset.encrypt(user, { record: UserRecord })).unwrap()
    const opened = (await c.decrypt(stored, { record: UserRecord })).unwrap()
    expect(opened).toEqual(user)

    const email = (
      await keyset.encrypt('ada@example.com', {
        record: UserRecord,
        field: 'email',
      })
    ).unwrap()
    expect(
      (await c.decrypt(email, { record: UserRecord, field: 'email' })).unwrap(),
    ).toBe('ada@example.com')

    const age = (await keyset.encrypt(34n, { kind: kinds.uint64 })).unwrap()
    expect((await c.decrypt(age)).unwrap()).toBe(34n)
  })

  it('refuses kind and record together, saying what to pass', async () => {
    const c = await cipher()
    const keyset = c.defaultKeyset()
    const user = { id: 1n, email: 'ada@example.com', age: 36n }
    for (const call of [
      // @ts-expect-error: kind and record together.
      keyset.encrypt(user, { record: UserRow, kind: kinds.string }),
      // @ts-expect-error: kind and record together, for one field.
      keyset.encrypt('x', {
        record: UserRow,
        field: 'email',
        kind: kinds.string,
      }),
      // @ts-expect-error: kind and record together, to decrypt.
      c.decrypt(user, { record: UserRow, kind: kinds.string }),
    ]) {
      const error = (await call).err()
      expect(error?.code).toBe('recipher_js::options')
      expect(error?.help).toContain('`kind` for one value')
      expect(error?.help).toContain('`record` for a row')
    }
  })

  it('refuses field without record, saying what to pass', async () => {
    const c = await cipher()
    const keyset = c.defaultKeyset()
    for (const call of [
      // @ts-expect-error: field without record.
      keyset.encrypt('x', { field: 'email' }),
      // @ts-expect-error: field without record, with a kind.
      keyset.encrypt('x', { kind: kinds.string, field: 'email' }),
      // @ts-expect-error: field without record, to decrypt.
      c.decrypt('x', { field: 'email' }),
    ]) {
      const error = (await call).err()
      expect(error?.code).toBe('recipher_js::options')
      expect(error?.help).toContain("{ record: UserRecord, field: 'email' }")
    }
  })

  it('refuses a plain object with no record, saying to pass its record', async () => {
    const keyset = (await cipher()).defaultKeyset()
    const user = { id: 1n, email: 'ada@example.com', age: 36n }
    for (const call of [
      // @ts-expect-error: a plain object is not a value.
      keyset.encrypt(user),
      // @ts-expect-error: a plain object is not a value of a kind.
      keyset.encrypt(user, { kind: kinds.string }),
      // @ts-expect-error: an array of plain objects is not an array of values.
      keyset.encrypt([user]),
    ]) {
      const error = (await call).err()
      expect(error?.code).toBe('recipher_js::plain_object')
      expect(error?.help).toContain('{ record: UserRecord }')
      expect(error?.help).toContain('json(..)')
      // The error does not quote the row.
      expect(JSON.stringify(error)).not.toContain('ada@example.com')
    }
    // Options with none of the keys are refused as options.
    // @ts-expect-error: the options have no key.
    const empty = await keyset.encrypt(user, {})
    expect(empty.err()?.code).toBe('recipher_js::options')
    expect(empty.err()?.help).toContain('{ record: UserRecord }')
  })

  it('refuses a record declaration given first, saying where it goes', async () => {
    const c = await cipher()
    const keyset = c.defaultKeyset()
    const user = { id: 1n, email: 'ada@example.com', age: 36n }
    const stored = (await keyset.encrypt(user, { record: UserRow })).unwrap()
    for (const call of [
      // @ts-expect-error: the record goes in the options.
      keyset.encrypt(UserRow, user),
      // @ts-expect-error: the record goes in the options.
      c.decrypt(UserRow, stored),
      // @ts-expect-error: the record goes in the options.
      keyset.decrypt(UserRow, stored),
    ]) {
      const error = (await call).err()
      expect(error?.code).toBe('recipher_js::options')
      expect(error?.help).toContain(
        'keyset.encrypt(user, { record: UserRecord })',
      )
      expect(JSON.stringify(error)).not.toContain('ada@example.com')
    }
  })

  it('refuses a kind given to decrypt, and keys that no call takes', async () => {
    const c = await cipher()
    const keyset = c.defaultKeyset()
    const sealed = (await keyset.encrypt('x')).unwrap()
    // @ts-expect-error: decrypt takes no kind.
    const kind = await c.decrypt(sealed, { kind: kinds.string })
    expect(kind.err()?.code).toBe('recipher_js::options')
    expect(kind.err()?.help).toContain('Ciphertext.fromBytes')
    const user = { id: 1n, email: 'ada@example.com', age: 36n }
    // A context will be a key of its own later. Today it is refused.
    // @ts-expect-error: the options take no context yet.
    const context = await keyset.encrypt(user, {
      record: UserRow,
      context: 'tenant',
    })
    expect(context.err()?.code).toBe('recipher_js::options')
    for (const options of [null, 'x', 0, [UserRow], { record: null }]) {
      // @ts-expect-error: not options.
      const result = await c.decrypt(sealed, options)
      expect(result.err()?.code).toBe('recipher_js::options')
    }
  })

  it('reads a key whose value is undefined as absent', async () => {
    const c = await cipher()
    const keyset = c.defaultKeyset()
    const user = { id: 1n, email: 'ada@example.com', age: 36n }
    // The package's types are compiled with `exactOptionalPropertyTypes`,
    // so TypeScript refuses these keys. JavaScript can still pass them.
    const rowOptions = { record: UserRow, field: undefined }
    // @ts-expect-error: an absent key is left out, not set to undefined.
    const stored = (await keyset.encrypt(user, rowOptions)).unwrap()
    expect(
      // @ts-expect-error: an absent key is left out, not set to undefined.
      (await c.decrypt(stored, { record: UserRow, kind: undefined })).unwrap(),
    ).toEqual(user)
  })

  it('reads no option from a polluted prototype', async () => {
    const keyset = (await cipher()).defaultKeyset()
    // An object whose `record` is on its prototype, not its own.
    const options = Object.create({ record: UserRow }) as never
    const result = await keyset.encrypt(
      { id: 1n, email: 'ada@example.com', age: 36n },
      options,
    )
    expect(result.err()?.code).toBe('recipher_js::options')
  })
})
