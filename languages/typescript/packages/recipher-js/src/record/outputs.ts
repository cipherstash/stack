/**
 * The keys of a field's outputs in stack-encrypt's plan and tree, and the
 * name each one has in a declaration and in an encrypted record.
 *
 * Rust and Go use the same keys. A declaration says `equality`, and an
 * encrypted field has `ciphertext`, as they do in Rust and Go.
 */

/** The key of a field's ciphertext. */
export const CIPHERTEXT = 'c'

/** The key of a passthrough field's value. */
export const PASSTHROUGH = 'passthrough'

/** Each output's key, and its name in an encrypted field. */
const NAMES: readonly (readonly [key: string, name: string])[] = [
  [CIPHERTEXT, 'ciphertext'],
  ['eq', 'equality'],
  ['match', 'match'],
  ['ore', 'ore'],
  ['ope', 'ope'],
]

const BY_KEY: ReadonlyMap<string, string> = new Map(NAMES)
const BY_NAME: ReadonlyMap<string, string> = new Map(
  NAMES.map(([key, name]) => [name, key]),
)

/** The name, in an encrypted field, of the output with the key `key`. */
export function outputName(key: string): string | undefined {
  return BY_KEY.get(key)
}

/** The key of the index that a declaration names `name`. */
export function outputKey(name: string): string | undefined {
  return name === 'ciphertext' ? undefined : BY_NAME.get(name)
}
