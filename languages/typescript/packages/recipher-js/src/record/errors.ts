/**
 * The error codes of the record module, and the errors it makes.
 *
 * stack-encrypt refuses a record that does not fit its declaration, with
 * its own codes. This module's codes are for what only the package reads:
 * a declaration, a call's options, and the shape of an encrypted field.
 *
 * An error's `record` is the name of the record declaration at fault. Its
 * `field` is the name of the field at fault, where there is one.
 */
import { RecipherError } from '../error'

/** A declaration that is not one: a field of an unknown type, say. */
export const DECLARATION = 'recipher_js::declaration'

/** Options of a record call that are not `{ record }` or `{ record, field }`. */
export const OPTIONS = 'recipher_js::options'

/** An encrypted field that is not an object with its `ciphertext`. */
export const ENCRYPTED_RECORD = 'recipher_js::encrypted_record'

/**
 * Returns a function that names `record` as the declaration at fault in an
 * error, unless the error names one already.
 */
export function inRecord(
  record: string,
): (error: RecipherError) => RecipherError {
  return (error) =>
    error.record !== undefined
      ? error
      : new RecipherError({
          code: error.code,
          message: error.message,
          severity: error.severity,
          fields: { ...error.fields },
          causes: [...error.causes],
          record,
          ...(error.help === undefined ? {} : { help: error.help }),
          ...(error.url === undefined ? {} : { url: error.url }),
          ...(error.field === undefined ? {} : { field: error.field }),
        })
}

/** An error of this module, naming the declaration and the field. */
export function refusal(
  code: string,
  message: string,
  record?: string,
  field?: string,
): RecipherError {
  return new RecipherError({
    code,
    message,
    ...(record === undefined ? {} : { record }),
    ...(field === undefined ? {} : { field }),
  })
}
