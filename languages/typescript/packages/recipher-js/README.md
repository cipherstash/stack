# @cipherstash/recipher

`@cipherstash/recipher` is the TypeScript SDK for the Stack Encrypt engine.
Stack Encrypt is CipherStash's encryption engine, written in Rust.
The package encrypts each value with a data key of its own.
The data keys come from ZeroKMS, CipherStash's key service.
The package contains no database code.

> **Not released.** This package is private. The package is not published to npm.
> No build of this package promises that a later build can decrypt the values it stored.

## Encrypt and decrypt one value

A `Cipher` uses ZeroKMS to get data keys.
`Cipher.create()` looks for credentials in the `CS_*` environment variables, then in the profile that `stash auth login` writes.
A keyset is a group of keys in ZeroKMS.
Every data key is made under one keyset.
`cipher.defaultKeyset()` returns the keyset that a ZeroKMS administrator set as the default for your client.

```ts
import { Cipher } from '@cipherstash/recipher'

const cipher = (await Cipher.create()).unwrap()
const keyset = cipher.defaultKeyset()

const sealed = await keyset.encrypt('a secret message')
if (sealed.isErr()) {
  return sealed // a RecipherError, as a value
}

const stored = sealed.value.toBytes() // a Uint8Array to keep

const opened = await cipher.decrypt(sealed.value)
```

- `encrypt` returns a `Ciphertext`. A ciphertext is one encrypted value.
- Encrypting needs a keyset. Decrypting does not.
- `cipher.decrypt` decrypts a value from any of the cipher's keysets.
  `keyset.decrypt` refuses a value from another keyset.
- `Ciphertext.fromBytes(bytes)` reads stored bytes back as a ciphertext.
  Each ciphertext has its own data key.
- The stored bytes use the engine's format.
  Rust code that calls `keyset.decrypt::<String>` decrypts what this package encrypts.
  This package decrypts what Rust encrypted.
- You cannot make a `Cipher`, a `Keyset`, or a `Ciphertext` with a constructor.
  Get a cipher from `Cipher.create()`, a keyset from `cipher.defaultKeyset()`, and a ciphertext from `encrypt` or `Ciphertext.fromBytes`.

## Values

A value's type decides how it is encrypted.
The value bridge defines the mapping.
The value bridge is the `recipher-value-napi` crate, in `value-napi/`.
The value bridge converts JavaScript values in both directions:

| Value | Encrypted as | Decrypts as |
|---|---|---|
| `string` | text | `string` |
| `boolean` | a boolean | `boolean` |
| `number` | a 64-bit float | `number` |
| `bigint` | an integer, at the narrowest width that fits it | `bigint` |
| `Uint8Array`, `Buffer` | bytes | `Uint8Array` |
| `Date` | a timestamp | `Date` |
| an `RcTimestamp`, from `RcTimestamp.from('2026-11-23T01:02:03.000000001Z')` | a timestamp, in nanoseconds | `Date` when it is whole milliseconds, else `RcTimestamp` |
| an `RcDate`, from `RcDate.from('2026-11-23')` | a calendar date | `RcDate` |
| an `RcDecimal`, from `RcDecimal.from('1.50')` | a decimal, with its scale | `RcDecimal` |
| an `RcUuid`, from `RcUuid.from('123e4567-e89b-12d3-a456-426614174000')` | a universally unique identifier (UUID) | `RcUuid` |
| `null` | refused: see [A declared kind](#a-declared-kind) | `null`, for a null stored another way, read with no kind or with `nullable(..)` |
| `json(value)` | a JSON document, as its JSON text | the document, from the `Ciphertext` that `encrypt` returned or one read with `kinds.json` |

- `RcTimestamp`, `RcDate`, `RcDecimal`, and `RcUuid` are wrapper classes.
  A wrapper class represents a type that JavaScript does not have.
  Make an instance with the class's static `from`.
  `from` takes the value as text, and returns a `Result`.
  `from` checks the text with the rule that `encrypt` uses, so an instance that exists is always valid.
  Text that is not a value of the class, or an argument that is not a string, is an `Err`.
  The code is the value bridge's, such as `ERR_INVALID_DATE`.

  ```ts
  import { RcDate } from '@cipherstash/recipher'

  const born = RcDate.from('1815-12-10')
  if (born.isErr()) {
    return born // ERR_INVALID_DATE for text that is not a date
  }
  const sealed = await keyset.encrypt(born.value)
  ```
- Integers are a `bigint`.
  A `number` is a float.
  The `number` `5` does not equal the integer `5n`.
- A ciphertext contains one value, and `null` is the absence of a value.
  So `encrypt` refuses a `null` with no kind, and an array that contains one.
  A stored null still decrypts as `null`: one in an older ciphertext, or one that Rust's `encrypt_tree` wrote.
  To read one with a kind, use `nullable(..)`: see [Stored bytes](#stored-bytes).
- A plain object is refused, because an object has no single stored form.
  You choose the form.
  `{ record }` in the options encrypts the object as a row of a record: see [Records](#records).
  `json(..)` encrypts the object as a JSON document.
  `opaque(..)`, for a whole object in the engine's own format, is not built yet.
- A UUID is an `RcUuid`, not a string.
  A string that contains a UUID is encrypted as text.
  The text of an `RcUuid` must be hyphenated hex, in upper or lower case.
  `RcUuid.from` refuses other text, such as text in braces, with an `Err` with the code `ERR_INVALID_UUID`.
  A decrypted `RcUuid` contains lowercase hyphenated hex, whatever case it was built with.
- The value bridge refuses each of these values, with an error code for each:
  - a `Map` or a `Set`;
  - a class instance;
  - a sparse array;
  - a typed array other than a `Uint8Array`;
  - a string with an unpaired surrogate;
  - a property named `__proto__`, `constructor`, or `prototype`.

If you encrypt an array, you get back an array of ciphertexts in the same order.
The whole array needs one key request to ZeroKMS, however long it is:

```ts
const sealed = await keyset.encrypt(['first secret', 'second secret'])
const opened = await cipher.decrypt(sealed.unwrap())
```

### A declared kind

`encrypt` takes a kind in its options, as in `{ kind: kinds.uint64 }`.
The value is stored as that kind, and its ciphertext decrypts as that kind.
For an array of values, the kind applies to each value.

```ts
import { kinds } from '@cipherstash/recipher'

const age = (await keyset.encrypt(34, { kind: kinds.uint64 })).unwrap()
const opened = (await cipher.decrypt(age)).unwrap()
// 34n
```

- A value converts to the declared kind only when the conversion is exact.
  A record field converts a value by the same rules.
  `34` declared as `uint64` is stored as the integer `34`.
  `34.5` declared as `uint64` is refused.
- A whole `number` outside the safe range, 2^53 - 1 either side of zero, is refused for an integer kind.
  A `number` that large may not keep the digits you wrote: `12345678901234567890` is the `number` `12345678901234567168`.
  Pass a `bigint` instead.
  The refusal is an `Err` with the code `recipher_js::unsafe_integer`.
  TypeScript cannot check the range, so the refusal comes when `encrypt` runs.
- A value declared as `kinds.json` must be a `json(..)` value.
  A `json(..)` value declared as another kind is refused.
  Each is an `Err` with the code `recipher_js::json_kind`.
- For one value, the options take only `kind`.
  `record` and `field` are for a row: see [Records](#records).
  Any other key is an `Err` with the code `recipher_js::options`, so an option that this version does not have is never ignored.
  `null` as the options is refused with the same code.
- A kind from `kinds` takes no `null`, as a Rust type that is not an `Option` takes no `None`.
  `nullable(kind)` is the kind that also takes `null`, as Rust's `Option<T>` is.
  A value that is not `null` encrypts with `nullable(kind)` as it does with `kind`.
- A lone `null` is an `Err` with the code `recipher_js::null_value` today, with any kind or with none.
  Store a value that is not there as a database `NULL`.
  TypeScript refuses `encrypt(null)` and `encrypt(null, { kind: kinds.int64 })` before the code runs.
- Once the engine encrypts a typed null as one value, a `null` declared as `nullable(..)` of a fixed-width kind will encrypt.
  A fixed-width kind is a boolean, an integer, a float, a decimal, a date, a timestamp, or a UUID.
  The engine will encrypt the `null` padded to the size of a value, as a record field with `"null": "sealed"` stores one.
  Issue #2023 makes that engine change, and it has not merged yet.
  TypeScript already takes `encrypt(null, { kind: nullable(kinds.int64) })`.
  The SDK gives the engine a typed null of the kind, and the engine refuses it when the call runs.
- A `null` of a variable-width kind, such as `nullable(kinds.string)` or `nullable(kinds.bytes)`, is always refused.
  A value of that kind has no fixed size, so a null cannot be padded to look like a value.
  TypeScript refuses the call before the code runs.

```ts
import { kinds, nullable } from '@cipherstash/recipher'

const age = (await keyset.encrypt(34, { kind: nullable(kinds.uint64) })).unwrap()
// stored as the uint64 34, the same as with kinds.uint64
```

### JSON documents

`json(value)` encrypts a whole document as one ciphertext.
The document is encrypted as its JSON text, as the engine's `JsonPlaintext` type does.
Rust code that calls `keyset.decrypt::<JsonPlaintext>` decrypts it.

```ts
import { json } from '@cipherstash/recipher'

const profile = json({ name: 'Ada', visits: 3, id: 2n ** 64n - 1n })
const sealed = (await keyset.encrypt(profile)).unwrap()

const opened = (await cipher.decrypt(sealed)).unwrap()
// { id: 18446744073709551615n, name: 'Ada', visits: 3 }
```

A document is a plain object, an array, a string, a number, a `bigint`, a boolean, or `null`.
A document can nest 127 levels of arrays and objects.

These rules decide how a number is stored and decrypted:

| In the document | Stored as | Decrypts as |
|---|---|---|
| a whole `number` within 2^53 - 1 of zero, such as `5000000000` | the integer `5000000000` | `number` |
| a whole `number` from 2^53 up to 2^64, or from -2^53 down to -2^63 | refused: pass a `bigint` | not applicable |
| a whole `number` below -2^63 and above -2^64 | refused: no exact form | not applicable |
| any other `number`, such as `1.5` or `1e20` | a float | `number` |
| a `bigint` within 2^53 - 1 of zero, such as `5n` | the integer `5` | `number` |
| any other `bigint` from `-(2n ** 63n)` to `2n ** 64n - 1n` | an integer, with its exact digits | `bigint` |
| a `bigint` outside that range | refused | not applicable |

- A whole `number` is stored as an integer, as `JSON.stringify` writes it.
  A millisecond timestamp from `Date.now()`, such as `1764288000000`, is stored as `1764288000000`.
  The timestamp is never stored as `1764288000000.0`.
  Code in Rust or Go refuses that form for an integer field.
- A whole `number` from 2^53 up to 2^64, or from -2^53 down to -2^63, is refused.
  A `number` that large may not keep the digits you wrote.
  Use a `bigint` instead.
- A whole `number` below -2^63 and above -2^64 is refused too.
  An integer in that range has no exact form in a document, because a `bigint` that size is refused as well.
- A `bigint` must be in the 64-bit range that the engine's parser reads.
- An integer decrypts as a `number` when it is within 2^53 - 1 of zero, and as a `bigint` otherwise.
  So no digit is lost, and `json({ a: 5n })` decrypts as `{ a: 5 }`.
- The engine stores the members of an object sorted by key.
  A decrypted object lists its members in that order, not in the order you wrote them.
- `undefined`, `NaN`, the infinities, bytes, a `Date`, and the wrapper classes have no JSON form.
  Each is an `Err` with the code `recipher_js::not_json`.
  The package does not call a `toJSON` method.
- A document nested deeper than 127 levels is an `Err` with the code `recipher_js::too_deep`.
- The same rules apply to a document as to any value.
  A `Map`, a class instance, a sparse array, and a string with an unpaired surrogate are refused.
- A property named `__proto__`, `constructor`, or `prototype` cannot be encrypted.
  Another SDK can write a document with one of these properties.
  Decrypting that document here gives an `Err` with the code `recipher_js::reserved_key`.
  The reason is that the value bridge does not build those properties in JavaScript.
- **Read a stored document back with `kinds.json`.**
  A kind names the type that a stored ciphertext decrypts to.
  The bytes do not record that a value is JSON.
  `Ciphertext.fromBytes(bytes, kinds.json)` decrypts to the document.
  With no kind, the document decrypts to its JSON text.
  `JSON.parse` of that text loses the digits of a large integer.

### Stored bytes

A kind names the type a stored ciphertext decrypts to, such as `kinds.string`.

`Ciphertext.fromBytes(bytes)` decrypts to whatever type was encrypted.
The ciphertext's TypeScript type allows any scalar: any type in the table above except a JSON document.

`Ciphertext.fromBytes(bytes, kinds.string)` has the kind's type.
Decrypting it refuses a value that was encrypted as another type.
An integer kind accepts an integer encrypted at any width, if the value fits the kind.

A kind from `kinds` refuses a stored null, as Rust's `decrypt::<i64>` refuses one.
The type of `Ciphertext.fromBytes(bytes, kinds.int64)` is `Ciphertext<bigint>`.
Decrypting a stored null with it is an `Err` with the code `recipher_js::opened_null`.

If the value may be absent, read it with `nullable(..)`, as Rust reads an `Option<i64>`:

```ts
import { Ciphertext, kinds, nullable } from '@cipherstash/recipher'

const stored = Ciphertext.fromBytes(bytes, nullable(kinds.int64)).unwrap()
const age = (await cipher.decrypt(stored)).unwrap() // bigint | null
```

`nullable(..)` works with every kind when you read.
A stored null can exist for a value of any type: Rust's `encrypt_tree(None::<String>)` writes one.

## Records

A record declares each field of a row once.
A field is encrypted, encrypted with indexes, or passed through unencrypted.

```ts
import { Cipher, encrypt, kinds, passthrough, record } from '@cipherstash/recipher'

export const UserRecord = record('users', {
  id: passthrough<bigint>(),
  email: encrypt(kinds.string, { index: ['equality'] }),
  age: encrypt(kinds.int32, { index: ['equality'], null: 'sealed' }),
})

const cipher = (await Cipher.create({ records: [UserRecord] })).unwrap()
const keyset = cipher.defaultKeyset()

const user = { id: 1n, email: 'ada@example.com', age: 36n }

// One row, or an array of rows in one key request.
const stored = (await keyset.encrypt(user, { record: UserRecord })).unwrap()
const opened = (await cipher.decrypt(stored, { record: UserRecord })).unwrap()

// One field of a row.
const email = (await keyset.encrypt('ada@example.com', { record: UserRecord, field: 'email' })).unwrap()
const sameEmail = (await cipher.decrypt(email, { record: UserRecord, field: 'email' })).unwrap()
```

- The first argument is the thing to encrypt, or the stored thing to decrypt.
  The second argument is always an options object.
  `{ kind }` is for one value.
  `{ record }` is for a row.
  `{ record, field }` is for one field of a row.
- `kind` and `record` together do not compile.
  `field` without `record` does not compile, and a plain object with no `record` does not compile either.
  When the code runs anyway, each is an `Err` whose help says what to pass.
  The code is `recipher_js::options`, or `recipher_js::plain_object` for the plain object.
  Any other key in the options is refused with `recipher_js::options` too.
- `keyset.encrypt(user, { record: UserRecord })` returns a stored row.
  A stored row is the encrypted form of a row.
- A declaration is named for what it is, such as `UserRecord`.
  A row gets the plain name, such as `user`.
- A declaration is a plain, frozen object: `{ type: 'record', name, fields }`.
  A library can read the record's name, its fields, and each field's declaration from it.
- The package has an ECMAScript module (ESM) build and a CommonJS build.
  A declaration made by either build works with a cipher from the other.
- Each encrypted field names its kind, by the engine's name for it.
  The kinds are `kinds.string`, `kinds.boolean`, `kinds.int8` to `kinds.int128`, `kinds.uint8` to `kinds.uint128`, `kinds.float32`, `kinds.float64`, `kinds.decimal`, `kinds.date`, `kinds.timestamp`, `kinds.bytes`, and `kinds.uuid`.
- An integer field accepts a `bigint` at every width.
  The field refuses a `bigint` outside its range.
- A context is data that a ciphertext is bound to.
  The ciphertext decrypts only under the same context.
  A field's context is its field path: the record's name, then the field's name.
  The engine's typed Rust API decrypts the stored `email` field's ciphertext under `("users", "email")`.
- An index stores extra bytes, called index terms, beside a field's ciphertext.
  A search can compare index terms without decrypting the field.
  `equality` finds exact matches.
  `match` finds text matches.
  `ore` and `ope` compare order.
  A field's kind decides which indexes the field accepts.
  For example, a `kinds.uuid` field accepts `equality` only.
  When the engine checks the declaration, it refuses any other index on that field.
  The refusal has the reason `index_not_admitted` in `error.fields`.
- The stored row has one object for each encrypted field.
  The object has a `ciphertext` property.
  The object also has one property for each index the field declares: `equality`, `match`, `ore`, or `ope`.
  Each property is opaque bytes.
- A passthrough field keeps its value in the stored row.
- A field with `null: 'sealed'` encrypts a missing value like any other value.
  A field with `null: 'sql'` is `null` in the stored row when the value is missing.
- A field with a null mode takes `null`, and decrypts as `T | null`.
  A field with no null mode takes no `null`, and decrypts as `T`.
  So the null mode does for a field what `nullable(..)` does for one value.
  A field's kind is one of `kinds`.
  `encrypt(nullable(kinds.int64))` does not compile.
  When the code runs anyway, it is an `Err` with the code `recipher_js::nullable_field`.
- `Plaintext<typeof UserRecord>` is the type of a row.
  `Stored<typeof UserRecord>` is the type of a stored row.
  A row of another shape does not compile.
  `stored.email.match` does not compile either, because `email` declares only the `equality` index.
- A passthrough field is **not encrypted and not authenticated.**
  Anyone with the stored row can read it, change it, or remove it.
  Use a passthrough field only for values that are not secret.
  Treat the value read back as untrusted.
- The engine checks a declaration the first time a cipher uses it.
  The engine then keeps the plan it built from the declaration.
- `Cipher.create({ records })` checks the declarations before it looks for credentials.
  `checkDeclarations(records)` checks them with no credentials.
  A refusal names the record in `error.record`.
  Where there is a field at fault, the refusal names it in `error.field`.
- Node's `inspect` shows a decrypted row's field names and hides their values.
  `console.log` uses `inspect`, so it hides the values too.
  The values are ordinary properties.
  `JSON.stringify` or a spread still shows them.

To update one field of a stored row, encrypt that field on its own, with `{ record, field }`.
An array of values gives an array of stored fields, with one key request:

```ts
const emails = (
  await keyset.encrypt(['a@example.com', 'b@example.com'], { record: UserRecord, field: 'email' })
).unwrap()
```

The stored field has the same form as that field in a whole stored row.
A passthrough field has no ciphertext, so its name is refused as a `field`.

## Results, not exceptions

Every call returns, or resolves to, a `Result`.
No promise rejects.
A `Result` has the methods of Rust's `Result`, in camelCase:

- `isOk`, `isErr`, `ok`, and `err`;
- `map`, `mapErr`, and `mapOr`;
- `and`, `andThen`, `or`, and `orElse`;
- `unwrapOr`, `unwrapOrElse`, `unwrap`, and `expect`.

Only `unwrap` and `expect` throw.
The other calls return an `Err` in these cases too:

- an argument of the wrong type, or a missing argument;
- a native addon that did not load.
  The native addon is the compiled Rust code that Node loads.

Two kinds of call throw.

The first is a method called without its object.
`ciphertexts.map(cipher.decrypt)` passes `decrypt` on its own, without its cipher.
The JavaScript engine throws a `TypeError` when it is called, before any of the package's code runs.
Call the method on its object instead:

```ts
const opened = await Promise.all(
  ciphertexts.map((ciphertext) => cipher.decrypt(ciphertext)),
)
```

A static method, such as `Ciphertext.fromBytes` or `RcDate.from`, works on its own.

The second is `new` on a class whose type has no constructor.
Those classes are `Cipher`, `Keyset`, `Ciphertext`, and the wrapper classes, such as `RcDate`.
TypeScript refuses `new RcDate('2026-11-23')` before the code runs.
Called from JavaScript, or past a cast, `new` throws.
For a wrapper class, it throws a `TypeError` that names the way in, such as `RcDate.from(text)`.
Make each one the way [Encrypt and decrypt one value](#encrypt-and-decrypt-one-value) and [Values](#values) describe.

A `RecipherError` is an error report that a call returns as a value.
Most errors come from the engine.
The SDK's own errors have a code that starts with `recipher_js::`.
Switch on `code`:

```ts
const opened = await cipher.decrypt(damaged)
if (opened.isErr()) {
  opened.error.code // 'stack_encrypt::aead'
  opened.error.message // 'AEAD operation failed (wrong key, AAD mismatch, or malformed ciphertext)'
  opened.error.help // 'Open the value under the context it was sealed with. ...'
}
```

| Property | What it contains |
| --- | --- |
| `code` | The code to switch on. It is stable. It is the engine's code (`stack_encrypt::aead`), the value bridge's code for a scalar it refused (`ERR_INTEGER_RANGE`), or the SDK's own (`recipher_js::not_a_ciphertext`). |
| `message` | What went wrong, in one line. |
| `help` | What to do about the failure, when the error has that advice. |
| `url` | A documentation page for the error, where it has one. |
| `severity` | `error`, unless the engine's report states `warning` or `advice`. |
| `fields` | The error's structured fields, by `snake_case` name. Examples are a refused declaration's `reason` and a ZeroKMS failure's `request_kind`. |
| `field` | The field at fault, where one is known. |
| `record` | The record at fault, where there is one. |
| `causes` | The errors behind this one, outermost first. Each cause has a `message`, and an engine error also has a `code`. A cause from another library has a fixed message, never that library's own text. |

No error contains a plaintext, a key, a token, or a ciphertext.

## Tests without ZeroKMS

```ts
import { testCipher } from '@cipherstash/recipher/testing'

const cipher = (await testCipher()).unwrap()
```

A test cipher needs no credentials and makes no network requests.
The test cipher derives its keys from a public seed.
Never use a test cipher for data you keep.
Only the debug build of the addon has the test cipher.
The `build:debug` script makes that build.

## How it is built

The native addon is compiled Rust code that Node loads.
The classes are written in Rust, in the `recipher-js` crate in `crate/`.
The crate is a napi-rs 3 addon that calls the engine.
napi-rs is a Rust framework for writing Node addons.

The addon reads and builds JavaScript values only through the value bridge beside it.
The value bridge is the `recipher-value-napi` crate in `value-napi/`.

napi-rs's command-line tool builds the addon.
The tool also writes the addon's TypeScript declarations to `native.d.ts`.
Those declarations are the package's public types.
`native.d.ts` is committed.

Each method's signature is written in Rust, in the method's `ts_type`, `ts_args_type`, or `ts_return_type` attribute.
The tool copies the Rust documentation comments into the declarations.

`native-header.d.ts` is the start of `native.d.ts`.
The header does three things:

- it imports the TypeScript types that the signatures name;
- it gives `Ciphertext` its type parameter;
- it marks `Json` so that no other object type-checks as one.

The modules that the header imports types from never load the addon, so the declarations never import themselves.

Each native method returns a `Result` itself.
The package's TypeScript gives the addon the `Ok`, `Err`, and `RecipherError` classes when it loads the addon.
The package's TypeScript contains what Rust cannot provide: `Result`, `RecipherError`, the loader, and stand-in classes for when the addon did not load.

The package's `build` and `test` scripts never run cargo.

| Script | What it does |
|---|---|
| `build` | Builds the TypeScript, with tsup. |
| `test` | Runs the suites that need no addon, and the typecheck with the type tests. |
| `build:debug` | Builds the addon, with the test cipher, as `recipher.node`, and writes `native.d.ts`. Needs Rust. |
| `build:native` | Builds the release addon, without the test cipher. Needs Rust. |
| `test:addon` | Runs `build`, then the suites that load the addon. Run `build:debug` first. |
| `test:cargo` | Runs `cargo test`, `cargo fmt --check`, and clippy over the crate. |

The addon is loaded when the package is imported.
The ECMAScript module (ESM) build and the CommonJS build load the same addon, so the two builds share its classes.

## What is not here yet

These features are not built yet:

- `opaque(..)`, for a whole object;
- a `json` record field: this field needs `JsonSearch` from the Encrypt Query Language (EQL) extension for PostgreSQL;
- search terms;
- credentials passed in code;
- named keysets;
- audit metadata;
- cancellation;
- the WebAssembly (wasm) build;
- the platform packages.

The JavaScript engine keeps the plaintext strings it is given in memory.
No test can check what the JavaScript engine does with them.
