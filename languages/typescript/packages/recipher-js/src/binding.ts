/**
 * Loads the language adapter: the compiled Rust code that Node loads from
 * `recipher.node`. The language adapter is written with napi-rs, a Rust
 * framework. napi-rs writes the language adapter's declarations to
 * `native.d.ts`. Those declarations are internal to the package.
 *
 * The language adapter has native handles and plain calls on them. Each call
 * that can fail returns a `Native.Result`, a plain object that `settled` in
 * `./native-result` turns into a `Result`. The classes an application uses are
 * the TypeScript classes in `./cipher`, over those handles.
 *
 * The language adapter needs one thing from this module: the factory that the
 * wrapper classes' static `from(text)` calls (`installWrapperFrom`). Node
 * loads the language adapter once per process, and the ECMAScript module (ESM)
 * build and the CommonJS build of this package share it. The first build
 * to load installs its factory, and the language adapter keeps it.
 *
 * The language adapter is loaded when this module is imported. If it does not
 * load, every call returns an `Err` and none throws. The same happens when the
 * language adapter reports a binding interface version other than this
 * TypeScript's. The binding interface version is a number that the language
 * adapter and this TypeScript both state. The two numbers must match.
 */
import { createRequire } from 'node:module'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import type * as Native from '../native'
import { type RecipherError, sdkError } from './error'
import { settled } from './native-result'
import { err, ok, type Result } from './result'

/**
 * The binding interface version of this TypeScript. The language adapter must
 * report the same number, `BINDING_INTERFACE` in `crate/src/lib.rs`. So `load`
 * refuses a language adapter built from older or newer code, instead of calling
 * a method whose arguments or result changed shape.
 *
 * After a release, add 1 to the number here and in the crate when the
 * language adapter changes shape. A changed class, method or returned value
 * is a change of shape. A change between releases needs no new number,
 * because no language adapter was released with the old shape.
 */
export const BINDING_INTERFACE = 1

/** The language adapter's exports, as `native.d.ts` declares them. */
export type Binding = typeof Native

/** The exports that `load` checks the language adapter has. */
const EXPORTS = [
  'Cipher',
  'Keyset',
  'Ciphertext',
  'RecordPlan',
  'Json',
  'bindingInterface',
  'createTesting',
  'installWrapperFrom',
  'wrapperFrom',
  'json',
  'RcDate',
  'RcTimestamp',
  'RcDecimal',
  'RcUuid',
] as const

/**
 * Load the language adapter at `path` with `require`. Then check that this
 * TypeScript can call it: the language adapter must export every name in
 * `EXPORTS`, and report the binding interface version `BINDING_INTERFACE`. Then
 * give the language adapter the factory for the wrapper classes, and freeze its
 * classes.
 */
export function load(
  require: (path: string) => unknown,
  path: string,
): Result<Binding, RecipherError> {
  let exported: unknown
  try {
    exported = require(path)
  } catch {
    return err(
      sdkError(
        'recipher_js::load',
        `the native build of @cipherstash/recipher did not load from ${path}. ` +
          'Build it with `pnpm --filter @cipherstash/recipher build:debug`.',
      ),
    )
  }
  if (
    typeof exported !== 'object' ||
    exported === null ||
    !EXPORTS.every(
      (name) => typeof Reflect.get(exported as object, name) === 'function',
    )
  ) {
    return err(
      sdkError(
        'recipher_js::load',
        'the native build of @cipherstash/recipher does not export its classes',
      ),
    )
  }
  // The check above found a function for every name in `EXPORTS`, as
  // `Binding` declares.
  const binding = exported as Binding
  let version: unknown
  try {
    version = binding.bindingInterface()
  } catch {
    version = undefined
  }
  if (version !== BINDING_INTERFACE) {
    return err(
      sdkError(
        'recipher_js::binding_interface',
        `the native build implements binding interface ${String(version)}, ` +
          `and this TypeScript needs ${BINDING_INTERFACE}`,
      ),
    )
  }
  try {
    binding.installWrapperFrom((name, text) =>
      settled(binding.wrapperFrom(name, text)),
    )
  } catch {
    return err(
      sdkError(
        'recipher_js::load',
        'the native build of @cipherstash/recipher refused the factory for the wrapper classes',
      ),
    )
  }
  for (const cls of [
    binding.Cipher,
    binding.Keyset,
    binding.Ciphertext,
    binding.RecordPlan,
    binding.Json,
  ]) {
    Object.freeze(cls.prototype)
    Object.freeze(cls)
  }
  return ok(binding)
}

/**
 * This package's language adapter, loaded once, when this module is
 * imported.
 */
export const binding: Result<Binding, RecipherError> = load(
  createRequire(import.meta.url),
  join(dirname(fileURLToPath(import.meta.url)), '..', 'recipher.node'),
)
