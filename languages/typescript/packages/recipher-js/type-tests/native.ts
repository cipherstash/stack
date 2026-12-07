// Compile-time tests: `pnpm run typecheck` compiles this file and nothing runs
// it. `Cipher` and `Keyset` are TypeScript classes over the adapter,
// whose own declarations napi-rs generates in `native.d.ts`. These check that
// the exported signatures say what the API promises, and that none of the
// adapter's `Native.Result` types reaches them. Each `@ts-expect-error` is a line
// that must not compile.
import type * as Native from '../native'
import {
  Cipher,
  Ciphertext,
  type CiphertextClass,
  type Json,
  type JsonValue,
  type json,
  type Keyset,
  type kinds,
  type OpenedScalar,
  type RecipherError,
  type Result,
} from '../src/index'

function check<_ extends true>(): void {}

type Equal<A, B> =
  (<X>() => X extends A ? 1 : 2) extends <X>() => X extends B ? 1 : 2
    ? true
    : false

// The public types are the package's own, not the adapter's.
check<Equal<Cipher, Native.Cipher> extends true ? false : true>()
check<Equal<Keyset, Native.Keyset> extends true ? false : true>()
// The adapter's ciphertext is a public `Ciphertext`, of any type.
declare const native: Native.Ciphertext
const asPublic: Ciphertext<number> = native
void asPublic
check<Equal<typeof json, (document: JsonValue) => Json>>()
// A ciphertext with no type named, as one read from stored bytes with no
// kind, decrypts to any scalar.
check<Equal<Ciphertext, Ciphertext<OpenedScalar>>>()

// Reading stored bytes returns a `Result`, typed by the kind.
declare const stored: Uint8Array
check<
  Equal<
    ReturnType<CiphertextClass['fromBytes']>,
    Result<Ciphertext, RecipherError>
  >
>()
check<
  Equal<
    ReturnType<typeof Ciphertext.fromBytes<typeof kinds.string>>,
    Result<Ciphertext<string>, RecipherError>
  >
>()
void Ciphertext.fromBytes(stored)
check<
  Equal<
    ReturnType<typeof Cipher.create>,
    Promise<Result<Cipher, RecipherError>>
  >
>()

// A ciphertext's type parameter is kept: one that decrypts to a number is
// not one that decrypts to a string.
declare const number: Ciphertext<number>
// @ts-expect-error: a `Ciphertext<number>` is not a `Ciphertext<string>`.
const text: Ciphertext<string> = number
void text

// Decrypting gives the ciphertext's type, from a cipher or a keyset.
declare const cipher: Cipher
declare const keyset: Keyset
async function decrypts(): Promise<void> {
  const opened: Result<number, RecipherError> = await cipher.decrypt(number)
  const fromKeyset: Result<number, RecipherError> = await keyset.decrypt(number)
  // @ts-expect-error: a `Ciphertext<number>` does not decrypt to a string.
  const wrong: Result<string, RecipherError> = await cipher.decrypt(number)
  void opened
  void fromKeyset
  void wrong
  const sealed = await keyset.encrypt('x')
  if (sealed.isOk()) {
    const value: Ciphertext<string> = sealed.value
    void value
  }
}
void decrypts

// The classes have no constructor: a cipher, a keyset and a ciphertext come
// from the calls that make them.
// @ts-expect-error: `Cipher` has no constructor.
void new Cipher()
// @ts-expect-error: `Keyset` is a type, with no class to construct.
void new Keyset()
// @ts-expect-error: `Ciphertext` has no constructor.
void new Ciphertext()

// `instanceof` narrows to the class's instances.
declare const value: unknown
if (value instanceof Ciphertext) {
  const bytes: Uint8Array = value.toBytes()
  void bytes
}
