/**
 * The types of record declarations, rows, stored rows, and the options of
 * `Cipher.create`.
 *
 * This module contains types only, and imports types only. The addon's
 * generated declarations (`native.d.ts`) name these types in their
 * signatures. If a module here loaded the addon, the declarations would
 * import themselves.
 */
import type { Kind, ValueOf } from './kinds'

/**
 * An index that an encrypted field stores beside its ciphertext. An index
 * stores index terms: bytes that a search can compare without decrypting the
 * field.
 */
export type Index = 'equality' | 'match' | 'ore' | 'ope'

/**
 * How a field stores a missing value.
 *
 * - `sealed`: the engine encrypts the null like a value, to the same length
 *   as a value. The stored row does not show which rows have no value. This
 *   mode is only for a field of fixed width whose only index is `equality`.
 *   The fixed-width fields are a boolean, a number, a date, a timestamp, and
 *   a decimal.
 * - `sql`: the stored row has `null` for the field, as SQL `NULL` does.
 */
export type NullMode = 'sealed' | 'sql'

/**
 * A field that is encrypted, and indexed if it names indexes. The code calls
 * an encrypted field a sealed field.
 */
export interface SealedField<
  K extends Kind = Kind,
  I extends readonly Index[] = readonly Index[],
  N extends NullMode | undefined = NullMode | undefined,
> {
  readonly type: 'sealed'
  readonly kind: K
  readonly index: I
  readonly null?: N
}

/**
 * A field stored as it is: **not encrypted and not authenticated.** Anyone
 * with the stored row can read the field, change it, or remove it. The
 * encrypted fields still decrypt after that. Use a passthrough field only
 * for values that are not secret. Treat the value read back as untrusted.
 */
export interface PassthroughField<T = unknown> {
  readonly type: 'passthrough'
  /** Stores `T` for the type checker. The property never exists at run time. */
  readonly __value?: T
}

/** A field of a record. */
export type Field = SealedField | PassthroughField

/** Options for an encrypted field. */
export interface SealedOptions<
  I extends readonly Index[],
  N extends NullMode | undefined,
> {
  /** The indexes the field stores. */
  index?: I
  /**
   * How the field stores a null. Without this option, every row needs a
   * value for the field.
   */
  null?: N
}

/** A record's declaration: a plain, frozen object. */
export interface RecordDeclaration<
  Name extends string = string,
  F extends { readonly [field: string]: Field } = {
    readonly [field: string]: Field
  },
> {
  /**
   * Marks the object as a declaration. Every copy of the package reads this
   * marker, including the ECMAScript module (ESM) build and the CommonJS
   * build.
   */
  readonly type: 'record'
  /** The record's name: the first part of each field's context. */
  readonly name: Name
  /** The fields, each with its declaration. */
  readonly fields: F
}

/**
 * The plaintext row of a record. A field that accepts a null can be `null`.
 */
export type Plaintext<R> =
  R extends RecordDeclaration<string, infer F>
    ? {
        -readonly [P in keyof F]: F[P] extends SealedField<
          infer K,
          readonly Index[],
          infer N
        >
          ? ValueOf<K> | (N extends NullMode ? null : never)
          : F[P] extends PassthroughField<infer T>
            ? T
            : never
      }
    : never

/** An encrypted field as it is stored: its ciphertext and its index terms. */
export type StoredField<I extends readonly Index[] = readonly Index[]> = {
  readonly ciphertext: Uint8Array
} & { readonly [X in I[number]]: Uint8Array }

/**
 * The stored row of a record. Each encrypted field has its ciphertext and
 * its index terms, each as opaque bytes. Each passthrough field has its
 * value. A field that stores a null as SQL `NULL` is `null` when its value
 * is missing.
 */
export type Stored<R> =
  R extends RecordDeclaration<string, infer F>
    ? {
        readonly [P in keyof F]: F[P] extends SealedField<
          Kind,
          infer I,
          infer N
        >
          ? StoredField<I> | (N extends 'sql' ? null : never)
          : F[P] extends PassthroughField<infer T>
            ? T
            : never
      }
    : never

/** The names of a record's encrypted fields. */
export type SealedFieldName<R> =
  R extends RecordDeclaration<string, infer F>
    ? {
        [P in keyof F]: F[P] extends SealedField ? P : never
      }[keyof F] &
        string
    : never

/**
 * The options of `encrypt` and `decrypt` for a row of a record, or an array
 * of rows: `{ record: UserRecord }`.
 *
 * `kind` and `field` do not compile here. A record's fields declare their
 * own kinds. One field of a row takes `FieldOptions`.
 */
export interface RecordOptions<R extends RecordDeclaration> {
  /** The row's record declaration, from `record(..)`. */
  readonly record: R
  /** A row has no kind of its own: each field declares one. */
  readonly kind?: never
  /** A whole row names no field. */
  readonly field?: never
}

/**
 * The options of `encrypt` and `decrypt` for one field of a row, or an
 * array of values of that field: `{ record: UserRecord, field: 'email' }`.
 *
 * The field is one of the record's encrypted fields. A passthrough field
 * has no ciphertext, so its name does not compile here.
 */
export interface FieldOptions<
  R extends RecordDeclaration,
  F extends SealedFieldName<R>,
> {
  /** The record declaration that declares the field, from `record(..)`. */
  readonly record: R
  /** The name of one of the record's encrypted fields. */
  readonly field: F
  /** The field declares its own kind. */
  readonly kind?: never
}

/** Options for `Cipher.create`. */
export interface CipherOptions {
  /**
   * Records to check when the cipher is created, before `Cipher.create`
   * looks for any credentials. If the engine refuses a declaration,
   * `Cipher.create` resolves to the `Err`. Without this option, the `Err`
   * comes from the first use of the declaration.
   */
  records?: readonly RecordDeclaration[]
}
