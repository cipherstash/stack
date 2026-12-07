/**
 * The `Cipher`, `Keyset`, and `Ciphertext` classes.
 *
 * `Cipher` and `Keyset` are TypeScript classes over the adapter's
 * native handles. Each holds its handle in a private field, calls the language
 * adapter, and turns the adapter's `Native.Result` into a `Result`. A
 * ciphertext is the adapter's own object, because it is an opaque
 * handle with nothing to shape. `Ciphertext` here gives it its static
 * `fromBytes` and its `instanceof`.
 *
 * When the adapter did not load, every call resolves to the `Err`
 * that says why. `instanceof Ciphertext` is then false for every value.
 */
import type * as Native from '../native'
import { adapter } from './adapter'
import type { RecipherError } from './error'
import type { Declared, EncryptOptions, Kind, OpenedAs, ReadAs } from './kinds'
import { settled } from './native-result'
import {
  type CipherOptions,
  type CiphertextFieldName,
  checkCipherOptions,
  decryptRecord,
  type Encrypted,
  encryptRecord,
  type FieldOptions,
  isRecordCall,
  type Plaintext,
  type RecordDeclaration,
  type RecordOptions,
} from './record'
import { err, hasBrand, type Result } from './result'
import type { Encryptable, Opened, OpenedScalar, Value } from './value-types'

/**
 * One encrypted value: opaque bytes, encrypted with a data key of its own.
 *
 * `T` is the type the ciphertext decrypts to. For example,
 * `keyset.encrypt('..')` returns a `Ciphertext<string>`.
 *
 * A kind names the type that a stored ciphertext decrypts to, such as
 * `kinds.string`. A ciphertext read from stored bytes with no kind decrypts
 * to whatever type was encrypted. So its type allows any scalar. A scalar is
 * a single value, not a JSON document.
 */
export interface Ciphertext<T = OpenedScalar> {
  /** Stores `T` for the type checker. The property never exists at run time. */
  readonly [opens]?: T
  /**
   * Returns the bytes to store. They are a copy, so changing them does not
   * change any ciphertext.
   */
  toBytes(): Uint8Array
  /** Returns the type's name, and hides the bytes. */
  toString(): string
}

declare const opens: unique symbol

/** The token that only this module holds. The constructors require it. */
const MAKE: unique symbol = Symbol('make')

/**
 * The brands that `instanceof` checks, the same in both builds. Each
 * instance has its brand as its own property, so an object made from the
 * prototype alone, as `Object.create(Cipher.prototype)` makes, has none.
 */
const CIPHER_BRAND = Symbol.for('@cipherstash/recipher.Cipher')
const KEYSET_BRAND = Symbol.for('@cipherstash/recipher.Keyset')

/** Gives `instance` its brand, and freezes it. */
function brand(instance: object, symbol: symbol): void {
  Object.defineProperty(instance, symbol, { value: true })
  Object.freeze(instance)
}

/** Throws the `TypeError` for `new` called on a class with no constructor. */
function noConstructor(name: string, make: string): never {
  throw new TypeError(
    `${name} has no public constructor. Make one with ${make}, which returns a Result.`,
  )
}

/** The `Result` of a promised `Native.Result`, with its value made into `T`. */
function settle<N, T>(
  pending: Promise<Native.Result<N>>,
  make: (value: N) => T,
): Promise<Result<T, RecipherError>> {
  return pending.then((result) => settled(result).map(make))
}

let makeCipher: (native: Native.Cipher) => Cipher
let makeKeyset: (native: Native.Keyset) => Keyset

/**
 * A cipher: Stack Encrypt, and the keysets it can use. A keyset is a group
 * of keys in ZeroKMS, CipherStash's key service.
 *
 * Make a cipher with `Cipher.create()`. In a test, make one with
 * `testCipher()` from `@cipherstash/recipher/testing`. The class has no
 * constructor.
 *
 * Call each method on its cipher. A method taken off its cipher, as in
 * `stored.map(cipher.decrypt)`, throws a `TypeError` when it is called.
 * Write `stored.map((ciphertext) => cipher.decrypt(ciphertext))` instead.
 */
export class Cipher {
  readonly #native: Native.Cipher

  private constructor(token: typeof MAKE, native: Native.Cipher) {
    if (token !== MAKE) {
      noConstructor('Cipher', 'Cipher.create()')
    }
    this.#native = native
    brand(this, CIPHER_BRAND)
  }

  static {
    makeCipher = (native) => new Cipher(MAKE, native)
  }

  /** Whether `value` is a `Cipher`, from either build of this package. */
  static [Symbol.hasInstance](value: unknown): value is Cipher {
    return hasBrand(value, CIPHER_BRAND)
  }

  /**
   * Makes a cipher that gets its keys from ZeroKMS. Stack Encrypt looks
   * for credentials in the `CS_*` environment variables first, then in
   * the profile that `stash auth login` writes.
   *
   * The promise resolves to an `Err` in these cases:
   *
   * - there are no credentials;
   * - the credentials are refused;
   * - ZeroKMS refuses to load the default keyset.
   *
   * `{ records }` checks each record declaration first, before the cipher
   * looks for credentials. A declaration that stack-encrypt refuses is the
   * `Err`, and names the record. Without this option, the `Err` comes from
   * the first call that uses the declaration.
   *
   * The promise does not reject.
   */
  static create(
    options?: CipherOptions,
  ): Promise<Result<Cipher, RecipherError>> {
    if (adapter.isErr()) {
      return Promise.resolve(err(adapter.error))
    }
    const checked = checkCipherOptions(options)
    if (checked.isErr()) {
      return Promise.resolve(err(checked.error))
    }
    return settle(adapter.value.Cipher.create(), makeCipher)
  }

  /**
   * Returns the client's default keyset: the keyset that a ZeroKMS
   * administrator set for this client. Encrypting needs a keyset.
   */
  defaultKeyset(): Keyset {
    return makeKeyset(this.#native.defaultKeyset())
  }

  /**
   * Decrypts a ciphertext made under any of this cipher's keysets. The
   * value decrypts as the type it was encrypted as.
   *
   * An array of ciphertexts returns an array of values, in the same
   * order. The cipher makes one key request for each keyset the
   * ciphertexts were made under.
   *
   * Resolves to an `Err` with the code `recipher_js::not_a_ciphertext`
   * when the argument, or an element of the array, is not a
   * `Ciphertext`. The promise does not reject.
   *
   * `{ record }` decrypts an encrypted record, or an array of them, as
   * `keyset.encrypt` returned them. `{ record, field }` decrypts the
   * encrypted value of one field, or an array of them. The call reads only
   * the fields that the declaration declares. Node's `console.log` of a
   * decrypted record names its fields and hides their values.
   */
  decrypt<T>(ciphertext: Ciphertext<T>): Promise<Result<T, RecipherError>>
  decrypt<T>(
    ciphertexts: readonly Ciphertext<T>[],
  ): Promise<Result<T[], RecipherError>>
  decrypt<R extends RecordDeclaration>(
    encrypted: NoInfer<Encrypted<R>>,
    options: RecordOptions<R>,
  ): Promise<Result<Plaintext<R>, RecipherError>>
  decrypt<R extends RecordDeclaration>(
    encrypted: readonly NoInfer<Encrypted<R>>[],
    options: RecordOptions<R>,
  ): Promise<Result<Plaintext<R>[], RecipherError>>
  decrypt<R extends RecordDeclaration, const F extends CiphertextFieldName<R>>(
    encrypted: NoInfer<Encrypted<R>[F]>,
    options: FieldOptions<R, F>,
  ): Promise<Result<Plaintext<R>[F], RecipherError>>
  decrypt<R extends RecordDeclaration, const F extends CiphertextFieldName<R>>(
    encrypted: readonly NoInfer<Encrypted<R>[F]>[],
    options: FieldOptions<R, F>,
  ): Promise<Result<Plaintext<R>[F][], RecipherError>>
  decrypt(
    ciphertexts: unknown,
    ...options: [unknown?]
  ): Promise<Result<unknown, RecipherError>> {
    const native = this.#native
    const [first] = options
    if (options.length === 1 && isRecordCall(first)) {
      return decryptRecord(native, ciphertexts, first as object)
    }
    // The overloads let only ciphertexts reach this call. The adapter
    // checks each one at run time.
    return settle(
      native.decrypt(
        ciphertexts as Native.Ciphertext | readonly Native.Ciphertext[],
      ),
      (value) => value,
    )
  }

  /** Returns the type's name. */
  toString(): string {
    return 'Cipher'
  }
}

/**
 * One keyset of a cipher. A data key is the key that encrypts one value.
 * Each data key is made under one keyset. A ciphertext names the keyset
 * it was made under.
 *
 * Get a keyset from `cipher.defaultKeyset()`. The class has no
 * constructor.
 *
 * Call each method on its keyset. A method taken off its keyset, as in
 * `values.map(keyset.encrypt)`, throws a `TypeError` when it is called.
 */
export class Keyset {
  readonly #native: Native.Keyset

  private constructor(token: typeof MAKE, native: Native.Keyset) {
    if (token !== MAKE) {
      noConstructor('Keyset', 'cipher.defaultKeyset()')
    }
    this.#native = native
    brand(this, KEYSET_BRAND)
  }

  static {
    makeKeyset = (native) => new Keyset(MAKE, native)
  }

  /** Whether `value` is a `Keyset`, from either build of this package. */
  static [Symbol.hasInstance](value: unknown): value is Keyset {
    return hasBrand(value, KEYSET_BRAND)
  }

  /**
   * Encrypts a value as one ciphertext with its own data key, with no
   * context. A context is a value that a ciphertext is bound to, and
   * decrypting needs the same context.
   *
   * An array of values returns an array of ciphertexts, in the same
   * order. The keyset makes one key request for the whole array, however
   * long it is. A key request is one request to ZeroKMS for data keys. If
   * any value is refused, the whole array fails, before any request.
   *
   * With no options, a value's type sets how it is encrypted. The
   * package's README lists the mapping of JavaScript types. A `Json` from
   * `json(..)` is encrypted as a JSON document.
   *
   * `{ kind }` declares the kind of the value, such as
   * `{ kind: kinds.uint64 }`. The value is stored as that kind, and its
   * ciphertext decrypts as that kind. A number converts to the kind when
   * the conversion is exact, as it does for a record's field: `34`
   * declared as `uint64` decrypts as `34n`. A value that does not convert
   * exactly is refused. For an integer kind, a whole `number` outside the
   * safe range is refused with the code `recipher_js::unsafe_integer`.
   * The safe range is 2^53 - 1 either side of zero. Pass a `bigint`
   * instead. For an array of values, the kind applies to each value.
   * Options that are not `{ kind }`, `null` included, are an `Err` with
   * the code `recipher_js::options`.
   *
   * `{ kind: nullable(..) }` declares a kind that also takes `null`, such
   * as `{ kind: nullable(kinds.int64) }`. A value that is not `null`
   * encrypts as the plain kind would. A `null` of a fixed-width kind is
   * given to Stack Encrypt as a typed null of that kind. Stack Encrypt
   * does not encrypt a typed null as one value yet, so today that `null`
   * is an `Err` with the code `recipher_js::null_value`.
   *
   * A value that cannot be encrypted resolves to an `Err`. For example, a
   * plain object is an `Err` with the code `recipher_js::plain_object`.
   * `null` with no kind, with a kind that is not `nullable(..)`, or with
   * `nullable(..)` of a variable-width kind such as `kinds.string`, is an
   * `Err` with the code `recipher_js::null_value`. Store a value that is
   * not there as a database `NULL`. The promise does not reject.
   *
   * `{ record }` encrypts a record, or an array of records, and returns
   * the encrypted record. The encrypted record has one object for each
   * encrypted field: its `ciphertext`, and a term for each index the field
   * declares, all as `Uint8Array`s. A passthrough field keeps its value.
   * That value never reaches stack-encrypt.
   *
   * A record is an `Err` with the code `recipher_js::record` when it has a
   * field that its declaration does not declare. So is a record with no
   * passthrough value.
   *
   * `{ record, field }` encrypts a value of one encrypted field, or an
   * array of them, and returns its encrypted value. A field encrypted alone
   * has the same context as in a whole record, so either call decrypts it.
   */
  encrypt<R extends RecordDeclaration>(
    record: NoInfer<Plaintext<R>>,
    options: RecordOptions<R>,
  ): Promise<Result<Encrypted<R>, RecipherError>>
  encrypt<R extends RecordDeclaration>(
    records: readonly NoInfer<Plaintext<R>>[],
    options: RecordOptions<R>,
  ): Promise<Result<Encrypted<R>[], RecipherError>>
  encrypt<R extends RecordDeclaration, const F extends CiphertextFieldName<R>>(
    value: NoInfer<Plaintext<R>[F]>,
    options: FieldOptions<R, F>,
  ): Promise<Result<Encrypted<R>[F], RecipherError>>
  encrypt<R extends RecordDeclaration, const F extends CiphertextFieldName<R>>(
    values: readonly NoInfer<Plaintext<R>[F]>[],
    options: FieldOptions<R, F>,
  ): Promise<Result<Encrypted<R>[F][], RecipherError>>
  encrypt<V extends Value>(
    value: V,
  ): Promise<Result<Ciphertext<Opened<V>>, RecipherError>>
  encrypt<V extends Value>(
    values: readonly V[],
  ): Promise<Result<Ciphertext<Opened<V>>[], RecipherError>>
  encrypt<K extends Kind, V extends Declared<K>>(
    value: V,
    options: EncryptOptions<K>,
  ): Promise<Result<Ciphertext<OpenedAs<K, V>>, RecipherError>>
  encrypt<K extends Kind, V extends Declared<K>>(
    values: readonly V[],
    options: EncryptOptions<K>,
  ): Promise<Result<Ciphertext<OpenedAs<K, V>>[], RecipherError>>
  encrypt(
    values: unknown,
    ...options: [unknown?]
  ): Promise<Result<unknown, RecipherError>> {
    const native = this.#native
    const [first] = options
    if (options.length === 1 && isRecordCall(first)) {
      return encryptRecord(native, values, first as object)
    }
    // The overloads let only values and their options reach this call. The
    // adapter checks each argument at run time. It tells no options from
    // options given as `undefined`, so only the arguments the caller gave
    // are passed on.
    return settle(
      native.encrypt(
        values as Encryptable | readonly Encryptable[],
        ...(options as [EncryptOptions?]),
      ),
      (value) => value,
    )
  }

  /**
   * Decrypts a ciphertext made under this keyset, or an array of them. A
   * ciphertext of another keyset fails with the code
   * `stack_encrypt::foreign_keyset`, before any key is requested. The
   * promise does not reject.
   *
   * `{ record }` and `{ record, field }` decrypt encrypted records and
   * encrypted fields made under this keyset, as `cipher.decrypt` does.
   */
  decrypt<T>(ciphertext: Ciphertext<T>): Promise<Result<T, RecipherError>>
  decrypt<T>(
    ciphertexts: readonly Ciphertext<T>[],
  ): Promise<Result<T[], RecipherError>>
  decrypt<R extends RecordDeclaration>(
    encrypted: NoInfer<Encrypted<R>>,
    options: RecordOptions<R>,
  ): Promise<Result<Plaintext<R>, RecipherError>>
  decrypt<R extends RecordDeclaration>(
    encrypted: readonly NoInfer<Encrypted<R>>[],
    options: RecordOptions<R>,
  ): Promise<Result<Plaintext<R>[], RecipherError>>
  decrypt<R extends RecordDeclaration, const F extends CiphertextFieldName<R>>(
    encrypted: NoInfer<Encrypted<R>[F]>,
    options: FieldOptions<R, F>,
  ): Promise<Result<Plaintext<R>[F], RecipherError>>
  decrypt<R extends RecordDeclaration, const F extends CiphertextFieldName<R>>(
    encrypted: readonly NoInfer<Encrypted<R>[F]>[],
    options: FieldOptions<R, F>,
  ): Promise<Result<Plaintext<R>[F][], RecipherError>>
  decrypt(
    ciphertexts: unknown,
    ...options: [unknown?]
  ): Promise<Result<unknown, RecipherError>> {
    const native = this.#native
    const [first] = options
    if (options.length === 1 && isRecordCall(first)) {
      return decryptRecord(native, ciphertexts, first as object)
    }
    // The overloads let only ciphertexts reach this call. The adapter
    // checks each one at run time.
    return settle(
      native.decrypt(
        ciphertexts as Native.Ciphertext | readonly Native.Ciphertext[],
      ),
      (value) => value,
    )
  }

  /** Returns the type's name. */
  toString(): string {
    return 'Keyset'
  }
}

for (const cls of [Cipher, Keyset]) {
  Object.freeze(cls.prototype)
  Object.freeze(cls)
}

/** The `Cipher` class's type. */
export type CipherClass = typeof Cipher
/** The `Keyset` class's type. */
export type KeysetClass = typeof Keyset

/**
 * The `Ciphertext` class's type. A ciphertext is the adapter's own
 * object, so the class has only its static side: `fromBytes` and `instanceof`.
 */
export interface CiphertextClass {
  /** The class's name, `'Ciphertext'`. */
  readonly name: string
  /**
   * Reads a ciphertext from stored bytes. The bytes are a `Uint8Array`
   * or a `Buffer`. This method checks only the format of the bytes.
   * Decrypting checks that the bytes are authentic. A failure does not
   * quote the bytes.
   *
   * A kind names the type that a ciphertext decrypts to. To decrypt the
   * value as one kind, pass that kind, such as `kinds.string`. `decrypt`
   * then refuses a value that was encrypted as another type.
   * `kinds.json` decrypts a JSON document. A kind from `kinds` refuses a
   * stored null, with the code `recipher_js::opened_null`. To read a
   * value that may be absent, pass `nullable(..)` of the kind, such as
   * `nullable(kinds.int64)`. A stored null then decrypts as `null`.
   *
   * With no kind, the value decrypts as the type it was encrypted as. A
   * JSON document then decrypts as its JSON text. `JSON.parse` of that
   * text loses the digits of an integer outside a `number`'s safe range.
   *
   * This method does not throw. The method returns an `Err` with one of
   * two codes:
   *
   * - `recipher_js::not_bytes`, when the bytes are not a `Uint8Array`;
   * - `recipher_js::not_a_kind`, when the kind is not one of `kinds`, or
   *   `nullable(..)` of one.
   */
  fromBytes<K extends Kind>(
    bytes: Uint8Array,
    kind: K,
  ): Result<Ciphertext<ReadAs<K>>, RecipherError>
  fromBytes(bytes: Uint8Array): Result<Ciphertext, RecipherError>
  /** Whether `value` is a ciphertext, from either build of this package. */
  [Symbol.hasInstance](value: unknown): value is Ciphertext
}

function fromBytes<K extends Kind>(
  bytes: Uint8Array,
  kind: K,
): Result<Ciphertext<ReadAs<K>>, RecipherError>
function fromBytes(bytes: Uint8Array): Result<Ciphertext, RecipherError>
function fromBytes(
  bytes: Uint8Array,
  ...kind: [Kind?]
): Result<Ciphertext, RecipherError> {
  if (adapter.isErr()) {
    return err(adapter.error)
  }
  return settled(adapter.value.Ciphertext.fromBytes(bytes, ...kind))
}

/** A ciphertext of any type. The class below shadows the name `Ciphertext`. */
type AnyCiphertext = Ciphertext

/**
 * The `Ciphertext` class: `Ciphertext.fromBytes` and `instanceof`. It is a
 * class with no instances of its own, so `typeof Ciphertext` is
 * `'function'`, and `new` throws a `TypeError`.
 */
const CiphertextClassValue = class Ciphertext {
  private constructor() {
    noConstructor(
      'Ciphertext',
      'keyset.encrypt(..) or Ciphertext.fromBytes(..)',
    )
  }

  static readonly fromBytes = fromBytes

  static [Symbol.hasInstance](value: unknown): value is AnyCiphertext {
    return adapter.isOk() && value instanceof adapter.value.Ciphertext
  }
}
// Frozen after the class is made. The built package adds `fromBytes` to
// the class after the class body runs, so a freeze in the body refuses it.
Object.freeze(CiphertextClassValue.prototype)
Object.freeze(CiphertextClassValue)
export const Ciphertext: CiphertextClass = CiphertextClassValue

/**
 * Makes a test cipher from a 32-byte seed. `testCipher()` from
 * `@cipherstash/recipher/testing` calls this. The package does not export
 * it.
 */
export function createTesting(
  seed: Uint8Array,
): Promise<Result<Cipher, RecipherError>> {
  if (adapter.isErr()) {
    return Promise.resolve(err(adapter.error))
  }
  return settle(adapter.value.createTesting(seed), makeCipher)
}
