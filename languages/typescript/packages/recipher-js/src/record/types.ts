/**
 * The types of record declarations, records, encrypted records, and the
 * options of `Cipher.create`.
 *
 * A record is an object of named fields. Its declaration says how each
 * field is encrypted. An encrypted record is what `encrypt` returns for a
 * record.
 *
 * This module contains types only, and imports types only.
 */
import type { Kind, ValueOf } from '../kinds'
import type { Plain } from '../value-types'

/**
 * An index of an encrypted field. An index gives the field index terms
 * beside its ciphertext: bytes that a search can compare without
 * decrypting the field.
 */
export type Index = 'equality' | 'match' | 'ore' | 'ope'

/**
 * How a field encrypts a missing value.
 *
 * - `sealed`: stack-encrypt encrypts the null like a value, to the same
 *   length as a value. The encrypted record does not show which records
 *   have no value. This mode is only for a field of fixed width whose only
 *   index is `equality`. The fixed-width fields are a boolean, a number, a
 *   date, a timestamp, and a decimal.
 * - `sql`: the encrypted record has `null` for the field. A database
 *   stores it as SQL `NULL`.
 */
export type NullMode = 'sealed' | 'sql'

/**
 * Declares an encrypted field. stack-encrypt encrypts the field's value to
 * a ciphertext. It also derives a term for each index the declaration
 * names. Make one with `ciphertext(..)`.
 */
export interface CiphertextDeclaration<
  K extends Kind = Kind,
  I extends readonly Index[] = readonly Index[],
  N extends NullMode | undefined = NullMode | undefined,
> {
  readonly type: 'ciphertext'
  readonly kind: K
  readonly index: I
  readonly null?: N
}

/**
 * Declares a field that is kept as it is: **not encrypted and not
 * authenticated.** Make one with `passthrough()`.
 *
 * Anyone with the encrypted record can read the field, change it, or
 * remove it. The encrypted fields still decrypt after that. Use a
 * passthrough field only for values that are not secret. Treat the value
 * read back as untrusted.
 *
 * A passthrough value is plain data: a string, a number, a date, bytes, or
 * an array or plain object of them. An instance of a class is refused.
 */
export interface PassthroughDeclaration<T extends Plain = Plain> {
  readonly type: 'passthrough'
  /** Stores `T` for the type checker. The property never exists at run time. */
  readonly __value?: T
}

/** The declaration of a field of a record. */
export type FieldDeclaration = CiphertextDeclaration | PassthroughDeclaration

/** Options for an encrypted field. */
export interface CiphertextOptions<
  I extends readonly Index[],
  N extends NullMode | undefined,
> {
  /** The indexes the field stores. */
  index?: I
  /**
   * How the field encrypts a null. Without this option, every record needs
   * a value for the field.
   */
  null?: N
}

/** A record declaration: a plain, frozen object, made by `record(..)`. */
export interface RecordDeclaration<
  Name extends string = string,
  F extends { readonly [field: string]: FieldDeclaration } = {
    readonly [field: string]: FieldDeclaration
  },
> {
  /**
   * Marks the object as a declaration. Every copy of the package reads this
   * marker, including the ECMAScript module (ESM) build and the CommonJS
   * build.
   */
  readonly type: 'record'
  /** The declaration's name: the first part of each field's context. */
  readonly name: Name
  /** The fields, each with its declaration. */
  readonly fields: F
}

/**
 * A record of the declaration `R`, in plaintext. A field that accepts a
 * null can be `null`.
 */
export type Plaintext<R> =
  R extends RecordDeclaration<string, infer F>
    ? {
        -readonly [P in keyof F]: F[P] extends CiphertextDeclaration<
          infer K,
          readonly Index[],
          infer N
        >
          ? ValueOf<K> | (N extends NullMode ? null : never)
          : F[P] extends PassthroughDeclaration<infer T>
            ? T
            : never
      }
    : never

/** An encrypted field: its ciphertext and its index terms. */
export type EncryptedField<I extends readonly Index[] = readonly Index[]> = {
  readonly ciphertext: Uint8Array
} & { readonly [X in I[number]]: Uint8Array }

/**
 * An encrypted field of any declaration: its ciphertext and its index
 * terms, by name.
 */
export interface EncryptedOutputs {
  readonly ciphertext: Uint8Array
  readonly [name: string]: Uint8Array
}

/**
 * An encrypted value of one field of any declaration, or `null` for a
 * missing value of a field with the null mode `sql`.
 */
export type EncryptedValue = EncryptedOutputs | null

/**
 * An encrypted record of any declaration: each encrypted field's
 * `EncryptedValue`, and each passthrough field's value.
 */
export interface EncryptedRecord {
  readonly [field: string]: EncryptedValue | Plain
}

/** The options of a call for a whole record, as the call reads them. */
export interface RecordCall {
  readonly record: RecordDeclaration
  readonly field?: undefined
}

/** The options of a call for one field of a record, as the call reads them. */
export interface FieldCall {
  readonly record: RecordDeclaration
  readonly field: string
}

/**
 * An encrypted record of the declaration `R`. Each encrypted field has its
 * ciphertext and its index terms, each as opaque bytes. Each passthrough
 * field has its value. A field with the null mode `sql` is `null` when its
 * value is missing.
 */
export type Encrypted<R> =
  R extends RecordDeclaration<string, infer F>
    ? {
        readonly [P in keyof F]: F[P] extends CiphertextDeclaration<
          Kind,
          infer I,
          infer N
        >
          ? EncryptedField<I> | (N extends 'sql' ? null : never)
          : F[P] extends PassthroughDeclaration<infer T>
            ? T
            : never
      }
    : never

/** The names of the encrypted fields of the declaration `R`. */
export type CiphertextFieldName<R> =
  R extends RecordDeclaration<string, infer F>
    ? {
        [P in keyof F]: F[P] extends CiphertextDeclaration ? P : never
      }[keyof F] &
        string
    : never

/**
 * The options of `encrypt` and `decrypt` for a record, or an array of
 * records: `{ record: UserRecord }`.
 *
 * `kind` and `field` do not compile here. The declaration's fields declare
 * their own kinds. One field of a record takes `FieldOptions`.
 */
export interface RecordOptions<R extends RecordDeclaration> {
  /** The record's declaration, from `record(..)`. */
  readonly record: R
  /** A record has no kind of its own: each field declares one. */
  readonly kind?: never
  /** A whole record names no field. */
  readonly field?: never
}

/**
 * The options of `encrypt` and `decrypt` for one field of a record, or an
 * array of values of that field: `{ record: UserRecord, field: 'email' }`.
 *
 * The field is one of the declaration's encrypted fields. A passthrough
 * field has no ciphertext, so its name does not compile here.
 */
export interface FieldOptions<
  R extends RecordDeclaration,
  F extends CiphertextFieldName<R>,
> {
  /** The declaration of the field's record, from `record(..)`. */
  readonly record: R
  /** The name of one of the declaration's encrypted fields. */
  readonly field: F
  /** The field declares its own kind. */
  readonly kind?: never
}

/** Options for `Cipher.create`. */
export interface CipherOptions {
  /**
   * Record declarations to check when the cipher is created, before
   * `Cipher.create` looks for any credentials. If stack-encrypt refuses a declaration,
   * `Cipher.create` resolves to the `Err`. Without this option, the `Err`
   * comes from the first use of the declaration.
   */
  readonly records?: readonly RecordDeclaration[]
}
